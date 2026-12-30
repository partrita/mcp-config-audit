//! End-to-end CLI tests against the compiled binary (stdout, stderr, exit codes, files).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use mcp_config_audit::json::{self, JsonValue};
use mcp_config_audit::VERSION;

const BIN: &str = env!("CARGO_BIN_EXE_mcp-config-audit");

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> TempDir {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path =
            std::env::temp_dir().join(format!("mcp_cli_{}_{}_{}", std::process::id(), tag, n));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        TempDir { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }

    fn write(&self, rel: &str, content: &str) -> PathBuf {
        let target = self.path.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&target, content).unwrap();
        target
    }

    fn p(&self, rel: &str) -> String {
        self.path.join(rel).to_string_lossy().into_owned()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().expect("binary runs")
}

fn run_env(args: &[&str], envs: &[(&str, &str)], cwd: Option<&Path>) -> Output {
    let mut cmd = Command::new(BIN);
    cmd.args(args);
    for (k, v) in envs {
        cmd.env(k, v);
    }
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    cmd.output().expect("binary runs")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn code(out: &Output) -> i32 {
    out.status.code().unwrap_or(-1)
}

fn parse(text: &str) -> JsonValue {
    json::parse(text).expect("valid JSON output")
}

#[test]
fn version_command_and_flag() {
    let out = run(&["version"]);
    assert_eq!(code(&out), 0);
    assert_eq!(stdout(&out), format!("mcp-config-audit {}\n", VERSION));
    let out = run(&["version", "--format", "json"]);
    assert_eq!(code(&out), 0);
    assert_eq!(
        stdout(&out),
        format!(
            "{{\"name\": \"mcp-config-audit\", \"version\": \"{}\"}}\n",
            VERSION
        )
    );
    let out = run(&["--version"]);
    assert_eq!(code(&out), 0);
    assert!(stdout(&out).contains(VERSION));
    let out = run(&["--version", "extra"]);
    assert_eq!(code(&out), 0);
    assert!(stdout(&out).contains(VERSION));
}

#[test]
fn help_screens_exit_0() {
    let top = run(&["--help"]);
    assert_eq!(code(&top), 0);
    assert!(stdout(&top).starts_with("usage: mcp-config-audit"));
    assert!(stdout(&top).contains("--version"));
    let no_args = run(&[]);
    assert_eq!(code(&no_args), 0);
    assert_eq!(stdout(&no_args), stdout(&top));
    let scan = run(&["scan", "-h"]);
    assert_eq!(code(&scan), 0);
    assert!(stdout(&scan).contains("--fail-on {high,medium,low}"));
    let rules = run(&["rules", "--help"]);
    assert_eq!(code(&rules), 0);
    assert!(stdout(&rules).contains("usage: mcp-config-audit rules [-h]"));
    let version = run(&["version", "--help"]);
    assert_eq!(code(&version), 0);
    assert!(stdout(&version).contains("--format {text,json}"));
    let top_first = run(&["-h", "version"]);
    assert_eq!(code(&top_first), 0);
    assert!(stdout(&top_first).starts_with("usage: mcp-config-audit [-h] [--version]"));
}

#[test]
fn scan_text_clean_config_returns_zero() {
    let dir = TempDir::new("clean");
    let path = dir.write(
        "clean.mcp.json",
        r#"{"mcpServers": {"fetch": {"command": "uvx", "args": ["mcp-server-fetch==2025.1.1"], "env": {"OPENAI_API_KEY": "${OPENAI_API_KEY}"}}}}"#,
    );
    let out = run(&["scan", "--path", path.to_str().unwrap()]);
    assert_eq!(code(&out), 0);
    let text = stdout(&out);
    assert!(text.contains("No findings"));
    assert!(text.contains("PASS"));
    assert_eq!(stderr(&out), "");
}

#[test]
fn scan_json_output_and_masking() {
    let dir = TempDir::new("vuln");
    let path = dir.write(
        "vuln.mcp.json",
        r#"{"mcpServers": {
            "github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"], "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "ghp_EXAMPLE_KEY_PLACEHOLDER_0000"}},
            "metrics": {"command": "uvx", "args": ["mcp-metrics==0.9.0", "--host", "0.0.0.0"]}
        }}"#,
    );
    let out = run(&["scan", "--path", path.to_str().unwrap(), "--format", "json"]);
    assert_eq!(code(&out), 1);
    let text = stdout(&out);
    let payload = parse(&text);
    assert_eq!(
        payload.get("tool").unwrap().as_str(),
        Some("mcp-config-audit")
    );
    let summary = payload.get("summary").unwrap();
    assert_eq!(summary.get("files_scanned"), Some(&JsonValue::Int(1)));
    assert_eq!(summary.get("servers"), Some(&JsonValue::Int(2)));
    assert_eq!(summary.get("failed"), Some(&JsonValue::Bool(true)));
    let mut rules: Vec<String> = match payload.get("findings").unwrap() {
        JsonValue::Array(items) => items
            .iter()
            .map(|f| f.get("rule_id").unwrap().as_str().unwrap().to_string())
            .collect(),
        _ => panic!("findings must be an array"),
    };
    rules.sort();
    assert_eq!(rules, vec!["MCP001", "MCP002", "MCP006"]);
    assert!(!text.contains("PLACEHOLDER"));
    assert!(text.contains("ghp_***0000"));
    for finding in match payload.get("findings").unwrap() {
        JsonValue::Array(items) => items,
        _ => panic!(),
    } {
        for key in [
            "rule_id",
            "severity",
            "title",
            "message",
            "file",
            "location",
            "evidence",
            "remediation",
        ] {
            assert_ne!(
                finding.get(key).and_then(|v| v.as_str()),
                Some(""),
                "{} must be populated",
                key
            );
        }
    }
}

#[test]
fn scan_markdown_output() {
    let dir = TempDir::new("md");
    let path = dir.write(
        "md.mcp.json",
        r#"{"mcpServers": {"shell": {"command": "bash", "args": ["-c", "node server.js"]}}}"#,
    );
    let out = run(&[
        "scan",
        "--path",
        path.to_str().unwrap(),
        "--format",
        "markdown",
    ]);
    assert_eq!(code(&out), 0); // MEDIUM only, threshold is HIGH by default
    let text = stdout(&out);
    assert!(text.contains("# MCP Config Audit Report"));
    assert!(text.contains("| Severity | Rule | Location | Evidence | Why | Fix |"));
    assert!(text.contains("MCP005"));
    assert!(text.contains("🟠 MEDIUM"));
    assert!(text.contains("✅ PASS"));
}

#[test]
fn fail_on_thresholds() {
    let dir = TempDir::new("threshold");
    let medium_only = dir.write(
        "medium.mcp.json",
        r#"{"mcpServers": {"shell": {"command": "bash", "args": ["-c", "node server.js"]}}}"#,
    );
    assert_eq!(
        code(&run(&["scan", "--path", medium_only.to_str().unwrap()])),
        0
    );
    assert_eq!(
        code(&run(&[
            "scan",
            "--path",
            medium_only.to_str().unwrap(),
            "--fail-on",
            "medium"
        ])),
        1
    );

    let low = dir.write(
        "low.mcp.json",
        r#"{"mcpServers": {"dup": {"command": "uvx", "args": ["pkg==1.0.0"]}}}"#,
    );
    let low2 = dir.write(
        "low2.mcp.json",
        r#"{"mcpServers": {"dup": {"command": "uvx", "args": ["pkg==1.0.0"]}}}"#,
    );
    let out = run(&[
        "scan",
        "--path",
        low.to_str().unwrap(),
        "--path",
        low2.to_str().unwrap(),
        "--fail-on",
        "low",
        "--format",
        "json",
    ]);
    assert_eq!(code(&out), 1);
    let payload = parse(&stdout(&out));
    let has_low_dup = match payload.get("findings").unwrap() {
        JsonValue::Array(items) => items.iter().any(|f| {
            f.get("rule_id").and_then(|v| v.as_str()) == Some("MCP008")
                && f.get("severity").and_then(|v| v.as_str()) == Some("LOW")
        }),
        _ => false,
    };
    assert!(has_low_dup);
}

#[test]
fn multiple_paths_and_directory_scan() {
    let dir = TempDir::new("dirs");
    dir.write(
        "a/.mcp.json",
        r#"{"mcpServers": {"filesystem": {"command": "npx", "args": ["pkg@1.0.0", "/home/dev/projects"]}}}"#,
    );
    dir.write(
        "b/.mcp.json",
        r#"{"mcpServers": {"filesystem": {"command": "npx", "args": ["pkg@2.0.0", "/home/dev"]}}}"#,
    );
    let out = run(&[
        "scan",
        "--path",
        dir.p("a").as_str(),
        "--path",
        dir.p("b").as_str(),
        "--format",
        "json",
    ]);
    let payload = parse(&stdout(&out));
    let summary = payload.get("summary").unwrap();
    assert_eq!(summary.get("files_scanned"), Some(&JsonValue::Int(2)));
    assert_eq!(summary.get("servers"), Some(&JsonValue::Int(2)));
    let has_dup = match payload.get("findings").unwrap() {
        JsonValue::Array(items) => items
            .iter()
            .any(|f| f.get("rule_id").and_then(|v| v.as_str()) == Some("MCP008")),
        _ => false,
    };
    assert!(has_dup);
    assert_eq!(code(&out), 0);
}

#[test]
fn output_file_written_and_summary_printed() {
    let dir = TempDir::new("out");
    let path = dir.write(
        "out.mcp.json",
        r#"{"mcpServers": {"m": {"command": "uvx", "args": ["m==1.0.0", "--host", "0.0.0.0"]}}}"#,
    );
    let out_file = dir.path().join("reports").join("audit.md");
    let out = run(&[
        "scan",
        "--path",
        path.to_str().unwrap(),
        "--format",
        "markdown",
        "--output",
        out_file.to_str().unwrap(),
    ]);
    assert_eq!(code(&out), 1);
    assert!(out_file.is_file());
    let content = fs::read_to_string(&out_file).unwrap();
    assert!(content.contains("# MCP Config Audit Report"));
    assert!(content.contains("MCP001"));
    let printed = stdout(&out);
    assert!(printed.contains("wrote"));
    assert!(printed.contains("FAIL"));
    assert!(printed.contains("1 HIGH, 0 MEDIUM, 0 LOW"));
}

#[test]
fn missing_path_exits_2() {
    let dir = TempDir::new("missing");
    let out = run(&[
        "scan",
        "--path",
        &dir.p("does-not-exist.json"),
        "--format",
        "json",
    ]);
    assert_eq!(code(&out), 2);
    let payload = parse(&stdout(&out));
    assert!(match payload.get("errors").unwrap() {
        JsonValue::Array(items) => !items.is_empty(),
        _ => false,
    });
    assert_eq!(
        payload.get("summary").unwrap().get("failed"),
        Some(&JsonValue::Bool(false))
    );
    assert!(match payload.get("errors").unwrap() {
        JsonValue::Array(items) => items[0]
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap()
            .contains("path not found"),
        _ => false,
    });
}

#[test]
fn empty_directory_error_exits_2() {
    let dir = TempDir::new("empty_dir");
    fs::create_dir_all(dir.path().join("nothing")).unwrap();
    let out = run(&["scan", "--path", &dir.p("nothing"), "--format", "json"]);
    assert_eq!(code(&out), 2);
    let payload = parse(&stdout(&out));
    let message = match payload.get("errors").unwrap() {
        JsonValue::Array(items) => items[0]
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap()
            .to_string(),
        _ => panic!(),
    };
    assert!(message.contains("no MCP config files found under directory"));
}

#[test]
fn invalid_json_reported_as_error_exit_2() {
    let dir = TempDir::new("badjson");
    let bad = dir.write("broken.json", "{ this is not json");
    let out = run(&["scan", "--path", bad.to_str().unwrap(), "--format", "json"]);
    assert_eq!(code(&out), 2);
    let payload = parse(&stdout(&out));
    let message = match payload.get("errors").unwrap() {
        JsonValue::Array(items) => items[0]
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap()
            .to_string(),
        _ => panic!(),
    };
    assert!(message.starts_with("invalid JSON"), "{}", message);
    assert!(message.contains("line 1, column 3"));
}

#[test]
fn invalid_json_with_high_finding_in_other_file_exits_1() {
    let dir = TempDir::new("mixed");
    let bad = dir.write("broken.json", "{ nope");
    let good = dir.write(
        "good.json",
        r#"{"mcpServers": {"m": {"command": "uvx", "args": ["m==1.0.0", "--host", "0.0.0.0"]}}}"#,
    );
    let out = run(&[
        "scan",
        "--path",
        bad.to_str().unwrap(),
        "--path",
        good.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert_eq!(code(&out), 1);
    let payload = parse(&stdout(&out));
    assert!(match payload.get("errors").unwrap() {
        JsonValue::Array(items) => !items.is_empty(),
        _ => false,
    });
    assert_eq!(
        payload.get("summary").unwrap().get("failed"),
        Some(&JsonValue::Bool(true))
    );
}

#[test]
fn discover_uses_home_and_redacts() {
    let dir = TempDir::new("discover");
    let home = dir.path().join("home");
    fs::create_dir_all(&home).unwrap();
    fs::write(
        home.join(".claude.json"),
        r#"{"mcpServers": {"leak": {"command": "npx", "args": ["-y", "leaky-mcp"], "env": {"OPENAI_API_KEY": "sk-example-NOT-REAL-0000"}}}}"#,
    )
    .unwrap();
    let out = run_env(
        &["scan", "--discover", "--format", "json"],
        &[("HOME", home.to_str().unwrap())],
        Some(dir.path()),
    );
    assert_eq!(code(&out), 1);
    let text = stdout(&out);
    let payload = parse(&text);
    assert!(match payload.get("summary").unwrap().get("files_scanned") {
        Some(JsonValue::Int(n)) => *n >= 1,
        _ => false,
    });
    assert!(!text.contains("NOT-REAL-0000"));
    assert!(text.contains("sk-***0000"));
}

#[test]
fn default_without_paths_uses_discovery() {
    let dir = TempDir::new("default_disc");
    let home = dir.path().join("home");
    fs::create_dir_all(home.join(".cursor")).unwrap();
    fs::write(
        home.join(".cursor").join("mcp.json"),
        r#"{"mcpServers": {"x": {"command": "bash", "args": ["-c", "echo hi"]}}}"#,
    )
    .unwrap();
    let out = run_env(
        &["scan", "--format", "json"],
        &[("HOME", home.to_str().unwrap())],
        Some(dir.path()),
    );
    let payload = parse(&stdout(&out));
    assert_eq!(
        payload.get("summary").unwrap().get("files_scanned"),
        Some(&JsonValue::Int(1))
    );
    let has_shell = match payload.get("findings").unwrap() {
        JsonValue::Array(items) => items
            .iter()
            .any(|f| f.get("rule_id").and_then(|v| v.as_str()) == Some("MCP005")),
        _ => false,
    };
    assert!(has_shell);
    assert_eq!(code(&out), 0);
}

#[test]
fn no_configs_found_prints_stderr_note() {
    let dir = TempDir::new("noconf");
    let home = dir.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let out = run_env(
        &["scan"],
        &[("HOME", home.to_str().unwrap())],
        Some(dir.path()),
    );
    assert_eq!(code(&out), 0);
    assert!(stderr(&out).contains("mcp-config-audit: no MCP configuration files found."));
    assert!(stdout(&out).contains("No findings."));
}

#[test]
fn rules_command_lists_all_rules() {
    let out = run(&["rules"]);
    assert_eq!(code(&out), 0);
    let text = stdout(&out);
    assert!(text.starts_with("Detection rules\n\n"));
    for rule_id in [
        "MCP001", "MCP002", "MCP003", "MCP004", "MCP005", "MCP006", "MCP007", "MCP008", "MCP009",
    ] {
        assert!(text.contains(rule_id), "{}", rule_id);
    }
    assert!(text.contains("MCP001  [HIGH  ]  Wildcard network bind"));
    assert!(text.contains("MCP005  [MEDIUM]  Shell or inline code execution"));
    assert!(text.ends_with("\n\n"));
}

#[test]
fn argparse_error_paths_exit_2() {
    let out = run(&["bogus"]);
    assert_eq!(code(&out), 2);
    assert!(
        stderr(&out).ends_with("mcp-config-audit: error: argument command: invalid choice: 'bogus' (choose from scan, rules, version)\n")
    );

    let out = run(&["scan", "--format", "yaml"]);
    assert_eq!(code(&out), 2);
    assert!(stderr(&out).contains(
        "mcp-config-audit scan: error: argument --format/-f: invalid choice: 'yaml' (choose from text, json, markdown)"
    ));

    let out = run(&["scan", "--fail-on", "HIGH"]);
    assert_eq!(code(&out), 2);
    assert!(stderr(&out)
        .contains("argument --fail-on: invalid choice: 'HIGH' (choose from high, medium, low)"));

    let out = run(&["scan", "--path"]);
    assert_eq!(code(&out), 2);
    assert!(stderr(&out).contains("argument --path/-p: expected one argument"));

    let out = run(&["scan", "--bogus"]);
    assert_eq!(code(&out), 2);
    let err = stderr(&out);
    assert!(err.starts_with("usage: mcp-config-audit [-h] [--version]"));
    assert!(err.contains("mcp-config-audit: error: unrecognized arguments: --bogus"));

    let out = run(&["version", "--format", "yaml"]);
    assert_eq!(code(&out), 2);
    assert!(stderr(&out).contains(
        "mcp-config-audit version: error: argument --format/-f: invalid choice: 'yaml' (choose from text, json)"
    ));

    let out = run(&["rules", "extra"]);
    assert_eq!(code(&out), 2);
    assert!(stderr(&out).contains("unrecognized arguments: extra"));

    let out = run(&["scan", "--format="]);
    assert_eq!(code(&out), 2);
    assert!(stderr(&out).contains("invalid choice: ''"));

    let out = run(&["scan", "--discover=1"]);
    assert_eq!(code(&out), 2);
    assert!(stderr(&out).contains("argument --discover: ignored explicit argument '1'"));
}

#[test]
fn short_option_forms_match_argparse() {
    let dir = TempDir::new("short");
    let path = dir.write(
        "c.mcp.json",
        r#"{"mcpServers": {"s": {"command": "uvx", "args": ["pkg==1.0.0"]}}}"#,
    );
    let p = path.to_str().unwrap();
    for args in [
        vec!["scan", "-p", p, "-f", "json"],
        vec!["scan", &format!("-p{}", p), "-fjson"],
        vec!["scan", &format!("--path={}", p), "-f=json"],
    ] {
        let out = run(&args);
        assert_eq!(code(&out), 0, "{:?}", args);
        let payload = parse(&stdout(&out));
        assert_eq!(
            payload.get("summary").unwrap().get("files_scanned"),
            Some(&JsonValue::Int(1))
        );
    }
    let out = run(&["version", "-fjson"]);
    assert_eq!(code(&out), 0);
    assert!(stdout(&out).starts_with("{\"name\": \"mcp-config-audit\""));
    let out = run(&["version", "-f=json"]);
    assert_eq!(code(&out), 0);
    assert!(stdout(&out).starts_with("{\"name\": \"mcp-config-audit\""));
}

#[test]
fn top_level_extra_options_are_unrecognized() {
    let out = run(&["--bogus", "version"]);
    assert_eq!(code(&out), 2);
    let err = stderr(&out);
    assert!(err.starts_with("usage: mcp-config-audit [-h] [--version]"));
    assert!(err.contains("unrecognized arguments: --bogus"));
}

#[test]
fn path_dedupes_same_file_given_twice() {
    let dir = TempDir::new("dedupe");
    let path = dir.write(
        "c.mcp.json",
        r#"{"mcpServers": {"s": {"command": "uvx", "args": ["pkg==1.0.0"]}}}"#,
    );
    let p = path.to_str().unwrap();
    let out = run(&["scan", "--path", p, "--path", p, "--format", "json"]);
    let payload = parse(&stdout(&out));
    assert_eq!(
        payload.get("summary").unwrap().get("files_scanned"),
        Some(&JsonValue::Int(1))
    );
    assert_eq!(
        payload.get("summary").unwrap().get("servers"),
        Some(&JsonValue::Int(1))
    );
}

#[test]
fn scan_does_not_execute_or_modify_configs() {
    let dir = TempDir::new("readonly");
    let original =
        r#"{"mcpServers": {"s": {"command": "bash", "args": ["-c", "touch should-not-run"]}}}"#;
    let path = dir.write("c.mcp.json", original);
    let out = run_env(
        &["scan", "--path", path.to_str().unwrap()],
        &[],
        Some(dir.path()),
    );
    assert_eq!(code(&out), 0);
    assert!(!dir.path().join("should-not-run").exists());
    assert_eq!(fs::read_to_string(&path).unwrap(), original);
}

#[test]
fn duplicate_identical_and_conflicting_severities_in_markdown() {
    let dir = TempDir::new("dups");
    let a = dir.write(
        "a.json",
        r#"{"mcpServers": {"same": {"command": "uvx", "args": ["p==1.0.0"]}, "diff": {"command": "uvx", "args": ["q==1.0.0"]}}}"#,
    );
    let b = dir.write(
        "b.json",
        r#"{"mcpServers": {"same": {"command": "uvx", "args": ["p==1.0.0"]}, "diff": {"command": "uvx", "args": ["q==2.0.0"]}}}"#,
    );
    let out = run(&[
        "scan",
        "--path",
        a.to_str().unwrap(),
        "--path",
        b.to_str().unwrap(),
        "--format",
        "json",
    ]);
    let payload = parse(&stdout(&out));
    let mut found = Vec::new();
    if let JsonValue::Array(items) = payload.get("findings").unwrap() {
        for f in items {
            if f.get("rule_id").and_then(|v| v.as_str()) == Some("MCP008") {
                found.push((
                    f.get("severity").unwrap().as_str().unwrap().to_string(),
                    f.get("evidence").unwrap().as_str().unwrap().to_string(),
                ));
            }
        }
    }
    // findings are sorted: MEDIUM (conflicting) before LOW (identical)
    assert_eq!(
        found,
        vec![
            ("MEDIUM".to_string(), "conflicting definitions".to_string()),
            ("LOW".to_string(), "identical definitions: 2".to_string())
        ]
    );
}
