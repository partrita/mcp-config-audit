//! Discovery and parsing of MCP client configuration files (port of `config.py`).

use std::path::PathBuf;

use crate::json::{self, JsonValue};
use crate::models::ServerEntry;
use crate::pathutil::{
    abspath, current_dir, display_path, expanduser, is_dir, is_file, is_symlink, join, normcase,
    read_entries, relative_to,
};

/// Well-known per-user config locations. `~` is expanded at discovery time.
pub const USER_DISCOVERY_PATHS: &[&str] = &[
    "~/.claude.json",
    "~/.claude/settings.json",
    "~/.cursor/mcp.json",
    "~/.vscode/mcp.json",
    "~/.codeium/windsurf/mcp_config.json",
    "~/Library/Application Support/Claude/claude_desktop_config.json",
    "~/.config/Claude/claude_desktop_config.json",
    "~/AppData/Roaming/Claude/claude_desktop_config.json",
    "~/.config/Code/User/mcp.json",
    "~/.config/Code/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json",
    "~/.config/Code/User/globalStorage/rooveterinaryinc.roo-cline/settings/cline_mcp_settings.json",
];

/// Project-relative config locations searched from the current working directory.
pub const PROJECT_DISCOVERY_PATHS: &[&str] = &[
    ".mcp.json",
    ".cursor/mcp.json",
    ".vscode/mcp.json",
    ".claude/settings.json",
];

/// File names recognised when a directory is passed to `--path`.
pub const CONFIG_BASENAMES: &[&str] = &[
    ".mcp.json",
    "mcp.json",
    "mcp_config.json",
    "claude_desktop_config.json",
    "cline_mcp_settings.json",
    ".claude.json",
    "settings.json",
];

pub const SKIP_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "dist",
    "build",
    ".next",
    "target",
];

/// `[Errno N] <strerror>: '<filename>'` — CPython OSError text.
pub fn os_error_text(err: &std::io::Error, filename: &str) -> String {
    if let Some(code) = err.raw_os_error() {
        let text = match code {
            1 => "Operation not permitted",
            2 => "No such file or directory",
            5 => "Input/output error",
            13 => "Permission denied",
            20 => "Not a directory",
            21 => "Is a directory",
            24 => "Too many open files",
            36 => "File name too long",
            40 => "Too many levels of symbolic links",
            _ => "",
        };
        if !text.is_empty() {
            return format!(
                "[Errno {}] {}: {}",
                code,
                text,
                crate::pyval::py_repr_str(filename)
            );
        }
    }
    err.to_string()
}

fn utf8_error_text(bytes: &[u8]) -> String {
    // CPython UnicodeDecodeError wording: 'utf-8' codec can't decode byte 0xXX in position N: reason
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        let len = if b < 0x80 {
            1
        } else if (0xC2..=0xDF).contains(&b) {
            2
        } else if (0xE0..=0xEF).contains(&b) {
            3
        } else if (0xF0..=0xF4).contains(&b) {
            4
        } else {
            return format!(
                "'utf-8' codec can't decode byte 0x{:02x} in position {}: invalid start byte",
                b, i
            );
        };
        if b < 0x80 {
            i += 1;
            continue;
        }
        let end = i + len;
        if end > bytes.len() {
            return format!(
                "'utf-8' codec can't decode byte 0x{:02x} in position {}: unexpected end of data",
                b, i
            );
        }
        // Validate continuation bytes and overlong/surrogate ranges.
        for (k, j) in (i + 1..end).enumerate() {
            let c = bytes[j];
            let lo = 0x80;
            let hi = 0xBF;
            let valid = if k == 0 {
                match b {
                    0xE0 => (0xA0..=0xBF).contains(&c),
                    0xED => (0x80..=0x9F).contains(&c),
                    0xF0 => (0x90..=0xBF).contains(&c),
                    0xF4 => (0x80..=0x8F).contains(&c),
                    _ => (lo..=hi).contains(&c),
                }
            } else {
                (lo..=hi).contains(&c)
            };
            if !valid {
                return format!(
                    "'utf-8' codec can't decode byte 0x{:02x} in position {}: invalid continuation byte",
                    c, j
                );
            }
        }
        i = end;
    }
    "'utf-8' codec can't decode bytes: invalid start byte".to_string()
}

fn read_text_utf8_sig(path: &str) -> Result<String, String> {
    let bytes = std::fs::read(path).map_err(|err| os_error_text(&err, path))?;
    let bytes = if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        &bytes[3..]
    } else {
        &bytes[..]
    };
    match std::str::from_utf8(bytes) {
        Ok(text) => Ok(text.to_string()),
        Err(_) => Err(utf8_error_text(bytes)),
    }
}

/// `ConfigParseError` messages surfaced as `ScanError.message`.
pub type ConfigError = String;

struct Section {
    scope: String,
    section_label: String,
    block: Vec<(String, JsonValue)>,
}

/// Return (scope, section_label, servers) for every servers block.
fn server_sections(data: &JsonValue) -> Vec<Section> {
    let mut sections = Vec::new();
    for key in ["mcpServers", "servers"] {
        if let Some(JsonValue::Object(block)) = data.get(key) {
            sections.push(Section {
                scope: String::new(),
                section_label: key.to_string(),
                block: block.clone(),
            });
        }
    }
    if let Some(JsonValue::Object(projects)) = data.get("projects") {
        for (project_path, project) in projects {
            if !matches!(project, JsonValue::Object(_)) {
                continue;
            }
            for key in ["mcpServers", "servers"] {
                if let Some(JsonValue::Object(block)) = project.get(key) {
                    sections.push(Section {
                        scope: format!("projects[{}]", project_path),
                        section_label: format!("projects[{}].{}", project_path, key),
                        block: block.clone(),
                    });
                }
            }
        }
    }
    sections
}

/// Parse one config file into ServerEntry objects.
pub fn load_config_file(
    path: &str,
    display: Option<&str>,
) -> Result<(Vec<ServerEntry>, Vec<String>), ConfigError> {
    let label = display
        .map(|d| d.to_string())
        .unwrap_or_else(|| path.to_string());
    let text = read_text_utf8_sig(path).map_err(|msg| format!("cannot read file: {}", msg))?;
    let data = json::parse(&text).map_err(|exc| {
        format!(
            "invalid JSON at line {}, column {}: {}",
            exc.line, exc.col, exc.msg
        )
    })?;
    if !matches!(data, JsonValue::Object(_)) {
        return Err("top-level JSON value is not an object".to_string());
    }

    let mut entries = Vec::new();
    let mut warnings = Vec::new();
    for section in server_sections(&data) {
        for (name, raw) in section.block {
            if !matches!(raw, JsonValue::Object(_)) {
                warnings.push(format!(
                    "{}: servers.{} is not an object; skipped",
                    label, name
                ));
                continue;
            }
            let location = format!("{}.{}", section.section_label, name);
            entries.push(ServerEntry {
                name: name.clone(),
                scope: section.scope.clone(),
                location,
                file: label.clone(),
                file_path: PathBuf::from(path),
                raw,
            });
        }
    }
    Ok((entries, warnings))
}

fn dedupe(paths: Vec<String>) -> Vec<String> {
    let mut seen: Vec<String> = Vec::new();
    let mut result = Vec::new();
    for path in paths {
        let key = normcase(&abspath(&path));
        if seen.contains(&key) {
            continue;
        }
        seen.push(key);
        result.push(path);
    }
    result
}

/// Return existing config files in well-known user and project locations.
pub fn discover_with(home: &str, cwd: &str) -> Vec<String> {
    let mut candidates = Vec::new();
    for raw in USER_DISCOVERY_PATHS {
        if let Some(rest) = raw.strip_prefix("~/") {
            candidates.push(join(home, rest));
        } else {
            candidates.push(display_path(&expanduser(raw)));
        }
    }
    for raw in PROJECT_DISCOVERY_PATHS {
        candidates.push(join(cwd, raw));
    }
    let existing: Vec<String> = candidates.into_iter().filter(|p| is_file(p)).collect();
    dedupe(existing)
}

pub fn discover() -> Vec<String> {
    let home = expanduser("~");
    let cwd = current_dir();
    discover_with(&home, &cwd)
}

fn is_config_basename(filename: &str) -> bool {
    CONFIG_BASENAMES.contains(&filename) || filename.ends_with(".mcp.json")
}

/// Recursively find MCP config files under a directory (sorted walk, skipping
/// heavy folders like `os.walk` with pruned dirs).
pub fn collect_from_directory(directory: &str) -> Vec<String> {
    let mut found = Vec::new();
    collect_rec(directory, &mut found);
    dedupe(found)
}

fn collect_rec(dir: &str, found: &mut Vec<String>) {
    let (dirs, files) = read_entries(dir);
    let mut keep: Vec<String> = dirs
        .into_iter()
        .filter(|d| !SKIP_DIRS.contains(&d.as_str()))
        .collect();
    keep.sort();
    let mut files_sorted = files;
    files_sorted.sort();
    for filename in files_sorted {
        if is_config_basename(&filename) {
            found.push(join(dir, &filename));
        }
    }
    for name in keep {
        let full = join(dir, &name);
        if is_symlink(&full) {
            continue;
        }
        collect_rec(&full, found);
    }
}

/// Expand CLI paths into (file_path, display_label) pairs.
pub fn resolve_paths(
    raw_paths: &[String],
    use_discover: bool,
) -> (Vec<(String, String)>, Vec<String>) {
    let mut resolved: Vec<(String, String)> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    let mut seen: Vec<String> = Vec::new();
    let mut add = |path: String, display: String| {
        let key = normcase(&abspath(&path));
        if seen.contains(&key) {
            return;
        }
        seen.push(key);
        resolved.push((path, display));
    };

    let cwd = current_dir();
    for raw in raw_paths {
        let path = display_path(&expanduser(raw));
        if !crate::pathutil::exists(&path) {
            errors.push(format!("path not found: {}", raw));
            continue;
        }
        if is_dir(&path) {
            let matches = collect_from_directory(&path);
            if matches.is_empty() {
                errors.push(format!(
                    "no MCP config files found under directory: {}",
                    raw
                ));
                continue;
            }
            for m in matches {
                let display = match relative_to(&cwd, &m) {
                    Some(rel) => rel,
                    None => m.clone(),
                };
                add(m, display);
            }
        } else {
            add(path, raw.clone());
        }
    }

    if use_discover {
        for path in discover() {
            add(path.clone(), path);
        }
    }

    (resolved, errors)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    pub struct Tmp {
        pub path: PathBuf,
    }

    impl Tmp {
        pub fn new(tag: &str) -> Tmp {
            let n = COUNTER.fetch_add(1, Ordering::SeqCst);
            let path =
                std::env::temp_dir().join(format!("mcp_cfg_{}_{}_{}", std::process::id(), tag, n));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Tmp { path }
        }
        pub fn p(&self, rel: &str) -> String {
            self.path.join(rel).to_string_lossy().into_owned()
        }
        pub fn write(&self, rel: &str, content: &str) -> String {
            let target = self.path.join(rel);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(&target, content).unwrap();
            target.to_string_lossy().into_owned()
        }
    }

    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn discover_user_and_project_paths() {
        let tmp = Tmp::new("disc");
        let home = tmp.p("home");
        let project = tmp.p("project");
        tmp.write("home/.claude.json", "{}");
        tmp.write("home/.cursor/mcp.json", "{}");
        tmp.write("project/.mcp.json", "{}");
        tmp.write("project/.vscode/mcp.json", "{}");
        let found = discover_with(&home, &project);
        let rel: Vec<String> = found
            .iter()
            .map(|p| {
                p.strip_prefix(&tmp.p(""))
                    .unwrap_or(p)
                    .trim_start_matches('/')
                    .to_string()
            })
            .collect();
        assert_eq!(
            rel,
            vec![
                "home/.claude.json",
                "home/.cursor/mcp.json",
                "project/.mcp.json",
                "project/.vscode/mcp.json"
            ]
        );
        assert!(discover_with(&tmp.p("nohome"), &tmp.p("noproj")).is_empty());
    }

    #[test]
    fn collect_from_directory_skips_heavy_dirs() {
        let tmp = Tmp::new("collect");
        tmp.write("app/.vscode/mcp.json", "{}");
        tmp.write("app/custom.mcp.json", "{}");
        for skipped in ["node_modules", ".git", "__pycache__"] {
            tmp.write(&format!("{}/mcp.json", skipped), "{}");
        }
        let found = collect_from_directory(&tmp.p(""));
        let rel: Vec<String> = found
            .iter()
            .map(|p| {
                p.strip_prefix(&tmp.p(""))
                    .unwrap_or(p)
                    .trim_start_matches('/')
                    .to_string()
            })
            .collect();
        assert_eq!(rel, vec!["app/custom.mcp.json", "app/.vscode/mcp.json"]);
    }

    #[test]
    fn resolve_paths_file_dir_and_errors() {
        let tmp = Tmp::new("resolve");
        let config = tmp.write("my-mcp.json", "{}");
        tmp.write("dir/.mcp.json", "{}");
        fs::create_dir_all(tmp.path.join("empty")).unwrap();
        let (resolved, errors) = resolve_paths(
            &[
                config.clone(),
                tmp.p("dir"),
                tmp.p("missing"),
                tmp.p("empty"),
            ],
            false,
        );
        assert_eq!(resolved.len(), 2);
        assert_eq!(resolved[0], (config, tmp.p("my-mcp.json")));
        assert!(errors.iter().any(|e| e.contains("path not found")));
        assert!(errors
            .iter()
            .any(|e| e.contains("no MCP config files found")));
    }

    #[test]
    fn resolve_paths_dedupes() {
        let tmp = Tmp::new("dedupe");
        let config = tmp.write(".mcp.json", "{}");
        let (resolved, errors) = resolve_paths(&[config.clone(), config], false);
        assert_eq!(resolved.len(), 1);
        assert!(errors.is_empty());
    }

    #[test]
    fn invalid_json_reports_line_column() {
        let tmp = Tmp::new("badjson");
        let bad = tmp.write("bad.json", "{not json");
        let err = load_config_file(&bad, None).unwrap_err();
        assert!(
            err.starts_with("invalid JSON at line 1, column 2: "),
            "{}",
            err
        );
    }

    #[test]
    fn non_object_root_raises() {
        let tmp = Tmp::new("arr");
        let arr = tmp.write("arr.json", "[1, 2, 3]");
        assert_eq!(
            load_config_file(&arr, None).unwrap_err(),
            "top-level JSON value is not an object"
        );
    }

    #[test]
    fn bom_is_tolerated() {
        let tmp = Tmp::new("bom");
        let path = tmp.write(
            "bom.json",
            "\u{feff}{\"mcpServers\": {\"s\": {\"command\": \"srv\"}}}",
        );
        let (entries, warnings) = load_config_file(&path, None).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "s");
        assert!(warnings.is_empty());
    }

    #[test]
    fn vscode_servers_key_and_claude_projects() {
        let tmp = Tmp::new("sections");
        let vscode = tmp.write(
            ".vscode/mcp.json",
            r#"{"servers": {"fetch": {"type": "stdio", "command": "uvx", "args": ["mcp-server-fetch==1.0.0"]}}}"#,
        );
        let (entries, _) = load_config_file(&vscode, None).unwrap();
        assert_eq!(entries[0].name, "fetch");
        assert_eq!(entries[0].transport(), "stdio");

        let claude = tmp.write(
            ".claude.json",
            r#"{"mcpServers": {"global-srv": {"command": "uvx"}}, "projects": {"/home/dev/app": {"mcpServers": {"app-srv": {"command": "uvx"}}}}}"#,
        );
        let (entries, _) = load_config_file(&claude, None).unwrap();
        assert_eq!(entries[0].name, "global-srv");
        assert_eq!(entries[1].name, "app-srv");
        assert_eq!(entries[1].scope, "projects[/home/dev/app]");
        assert!(entries[1].location.starts_with("projects["));
    }

    #[test]
    fn non_object_server_entry_warns() {
        let tmp = Tmp::new("warn");
        let path = tmp.write(
            "mcp.json",
            r#"{"mcpServers": {"bad": "not-a-dict", "ok": {"command": "srv"}}}"#,
        );
        let (entries, warnings) = load_config_file(&path, None).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "ok");
        assert!(warnings[0].contains("bad"));
    }

    #[test]
    fn missing_file_error_message() {
        let tmp = Tmp::new("missing");
        let missing = tmp.p("nope.json");
        let err = load_config_file(&missing, None).unwrap_err();
        assert!(
            err.starts_with("cannot read file: [Errno 2] No such file or directory: "),
            "{}",
            err
        );
    }
}
