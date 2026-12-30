//! POSIX path helpers that mirror Python's `pathlib.Path` / `os.path` behaviour
//! for the operations the auditor relies on (display, abspath/normpath,
//! expanduser, relative_to and directory walking).

use std::fs;
use std::path::Path;

/// `str(Path(raw))` for POSIX paths: collapse `//`, drop `.` components, strip
/// trailing slashes. `..` is kept lexically.
pub fn display_path(raw: &str) -> String {
    if raw.is_empty() {
        return ".".to_string();
    }
    let (root, rest) = if let Some(rest) = raw.strip_prefix("//") {
        if rest.starts_with('/') {
            ("/", rest.trim_start_matches('/'))
        } else {
            ("//", rest)
        }
    } else if let Some(rest) = raw.strip_prefix('/') {
        ("/", rest)
    } else {
        ("", raw)
    };
    let parts: Vec<&str> = rest
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    if parts.is_empty() {
        if root.is_empty() {
            ".".to_string()
        } else {
            root.to_string()
        }
    } else {
        format!("{}{}", root, parts.join("/"))
    }
}

/// `posixpath.normpath`.
pub fn normpath(path: &str) -> String {
    if path.is_empty() {
        return ".".to_string();
    }
    let initial_slashes = if path.starts_with('/') {
        if path.starts_with("//") && !path.starts_with("///") {
            2
        } else {
            1
        }
    } else {
        0
    };
    let mut new_comps: Vec<&str> = Vec::new();
    for comp in path.split('/') {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp != ".."
            || (initial_slashes == 0 && new_comps.is_empty())
            || (!new_comps.is_empty() && *new_comps.last().unwrap() == "..")
        {
            new_comps.push(comp);
        } else if !new_comps.is_empty() {
            new_comps.pop();
        }
    }
    let joined = new_comps.join("/");
    let out = if initial_slashes > 0 {
        format!("{}{}", "/".repeat(initial_slashes), joined)
    } else {
        joined
    };
    if out.is_empty() {
        ".".to_string()
    } else {
        out
    }
}

pub fn current_dir() -> String {
    std::env::current_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| "/".to_string())
}

/// `os.path.abspath` (no symlink resolution).
pub fn abspath(path: &str) -> String {
    if path.starts_with('/') {
        normpath(path)
    } else {
        normpath(&format!("{}/{}", current_dir(), path))
    }
}

/// `os.path.normcase` on POSIX — identity.
pub fn normcase(path: &str) -> String {
    path.to_string()
}

/// `os.path.expanduser` for `~` / `~/...` using `$HOME`.
pub fn expanduser(raw: &str) -> String {
    if !raw.starts_with('~') {
        return raw.to_string();
    }
    let end = raw.find('/').unwrap_or(raw.len());
    if end == 1 {
        if let Ok(home) = std::env::var("HOME") {
            if !home.is_empty() {
                return format!("{}{}", home, &raw[1..]);
            }
        }
        return raw.to_string();
    }
    // `~user` lookups are not supported; Python leaves unknown users unchanged.
    raw.to_string()
}

/// `Path(a) / b`.
pub fn join(a: &str, b: &str) -> String {
    if b.starts_with('/') || a.is_empty() {
        display_path(b)
    } else {
        display_path(&format!("{}/{}", a, b))
    }
}

fn split_parts(path: &str) -> (String, Vec<String>) {
    let root = if let Some(rest) = path.strip_prefix("//") {
        if rest.starts_with('/') {
            "/".to_string()
        } else {
            "//".to_string()
        }
    } else if path.starts_with('/') {
        "/".to_string()
    } else {
        String::new()
    };
    let body = path.strip_prefix(&root).unwrap_or(path);
    let parts = body
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .map(|p| p.to_string())
        .collect();
    (root, parts)
}

/// `Path(target).relative_to(base)` → `Option<String>` (None = ValueError).
pub fn relative_to(base: &str, target: &str) -> Option<String> {
    let b = display_path(base);
    let t = display_path(target);
    let (b_root, b_parts) = split_parts(&b);
    let (t_root, t_parts) = split_parts(&t);
    if b_root != t_root {
        return None;
    }
    if t_parts.len() < b_parts.len() {
        return None;
    }
    if t_parts[..b_parts.len()] != b_parts[..] {
        return None;
    }
    let rest = &t_parts[b_parts.len()..];
    if rest.is_empty() {
        Some(".".to_string())
    } else {
        Some(rest.join("/"))
    }
}

/// `Path(p).is_symlink()` (does not follow links).
pub fn is_symlink(path: &str) -> bool {
    fs::symlink_metadata(Path::new(path))
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

/// `Path(p).exists()` (follows links; broken symlink → false).
pub fn exists(path: &str) -> bool {
    fs::metadata(Path::new(path)).is_ok()
}

/// `Path(p).is_dir()` (follows links).
pub fn is_dir(path: &str) -> bool {
    fs::metadata(Path::new(path))
        .map(|m| m.is_dir())
        .unwrap_or(false)
}

/// `Path(p).is_file()` (follows links).
pub fn is_file(path: &str) -> bool {
    fs::metadata(Path::new(path))
        .map(|m| m.is_file())
        .unwrap_or(false)
}

/// Directory entries classified the way `os.walk` does with `followlinks=False`:
/// `dirs` holds names that are directories when followed (including symlinks to
/// directories), `files` holds everything else.
pub fn read_entries(dir: &str) -> (Vec<String>, Vec<String>) {
    let mut dirs = Vec::new();
    let mut files = Vec::new();
    let Ok(rd) = fs::read_dir(Path::new(dir)) else {
        return (dirs, files);
    };
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let full = entry.path();
        let is_directory = fs::metadata(&full).map(|m| m.is_dir()).unwrap_or(false);
        if is_directory {
            dirs.push(name);
        } else {
            files.push(name);
        }
    }
    (dirs, files)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_path_normalizes_like_pathlib() {
        assert_eq!(display_path(""), ".");
        assert_eq!(display_path("."), ".");
        assert_eq!(display_path("./a"), "a");
        assert_eq!(display_path("a//b/./c/"), "a/b/c");
        assert_eq!(display_path("/"), "/");
        assert_eq!(display_path("//a/b"), "//a/b");
        assert_eq!(display_path("///a"), "/a");
        assert_eq!(display_path("a/../b"), "a/../b");
    }

    #[test]
    fn normpath_matches_posixpath() {
        assert_eq!(normpath(""), ".");
        assert_eq!(normpath("a//b/./c/.."), "a/b");
        assert_eq!(normpath("/../a"), "/a");
        assert_eq!(normpath("../a"), "../a");
        assert_eq!(normpath("//a//b"), "//a/b");
        assert_eq!(normpath("///a"), "/a");
    }

    #[test]
    fn abspath_joins_cwd() {
        let cwd = current_dir();
        assert_eq!(abspath("x/y"), format!("{}/x/y", cwd));
        assert_eq!(abspath("/a/./b"), "/a/b");
    }

    #[test]
    fn relative_to_lexical() {
        assert_eq!(relative_to("/a/b", "/a/b/c/d"), Some("c/d".to_string()));
        assert_eq!(relative_to("/a/b", "/a/b"), Some(".".to_string()));
        assert_eq!(relative_to("/a/b", "/a/c"), None);
        assert_eq!(relative_to("/a", "a"), None);
        assert_eq!(relative_to("a", "a/b"), Some("b".to_string()));
    }

    #[test]
    fn join_handles_absolute_rhs() {
        assert_eq!(join("a", "b"), "a/b");
        assert_eq!(join("a", "/b"), "/b");
        assert_eq!(join("/home/u", ".claude.json"), "/home/u/.claude.json");
        assert_eq!(
            join("/home/u", "Library/Application Support/Claude/x.json"),
            "/home/u/Library/Application Support/Claude/x.json"
        );
    }

    #[test]
    fn expanduser_uses_home() {
        std::env::set_var("HOME", "/home/tester");
        assert_eq!(expanduser("~/.claude.json"), "/home/tester/.claude.json");
        assert_eq!(expanduser("~"), "/home/tester");
        assert_eq!(expanduser("relative/x"), "relative/x");
        assert_eq!(expanduser("~other/x"), "~other/x");
    }
}
