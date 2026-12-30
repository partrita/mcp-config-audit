//! Bundled demo checks: committed examples/ outputs must reproduce byte-for-byte
//! with the Rust binary and parse as valid JSON.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

use mcp_config_audit::json::JsonValue;
use mcp_config_audit::{json, VERSION};

const BIN: &str = env!("CARGO_BIN_EXE_mcp-config-audit");
const OUTPUTS: [&str; 4] = ["report.txt", "report.json", "report.md", "report-clean.txt"];

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn examples() -> PathBuf {
    root().join("examples")
}

#[test]
fn run_demo_reproduces_committed_examples() {
    let work = std::env::temp_dir().join(format!("mcp_demo_{}", std::process::id()));
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(&work).unwrap();
    let output = Command::new("bash")
        .arg(examples().join("run_demo.sh"))
        .env("MCP_CONFIG_AUDIT_BIN", BIN)
        .env("MCP_CONFIG_AUDIT_DEMO_OUT", &work)
        .output()
        .expect("bash available");
    let out = String::from_utf8_lossy(&output.stdout);
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "demo failed: {out}\n{err}");
    assert!(out.contains("ok version"));
    assert!(out.contains("examples regenerated"));
    for name in OUTPUTS {
        let fresh = fs::read_to_string(work.join(name)).unwrap();
        let committed = fs::read_to_string(examples().join(name)).unwrap();
        assert_eq!(
            fresh, committed,
            "{name} is stale — rerun examples/run_demo.sh"
        );
    }
    let _ = fs::remove_dir_all(&work);
}

#[test]
fn committed_report_json_is_valid_and_masked() {
    let text = fs::read_to_string(examples().join("report.json")).unwrap();
    assert!(!text.ends_with('\n'));
    let doc = json::parse(&text).unwrap();
    assert_eq!(doc.get("version").unwrap().as_str(), Some(VERSION));
    let summary = doc.get("summary").unwrap();
    assert_eq!(summary.get("files_scanned"), Some(&JsonValue::Int(3)));
    assert_eq!(summary.get("servers"), Some(&JsonValue::Int(12)));
    assert_eq!(summary.get("failed"), Some(&JsonValue::Bool(true)));
    let counts = summary.get("counts").unwrap();
    assert_eq!(counts.get("HIGH"), Some(&JsonValue::Int(9)));
    assert_eq!(counts.get("MEDIUM"), Some(&JsonValue::Int(7)));
    assert_eq!(counts.get("total"), Some(&JsonValue::Int(16)));
    assert!(!text.contains("EXAMPLE_KEY_PLACEHOLDER"));
    assert!(!text.contains("EXAMPLE_PASSWORD_PLACEHOLDER"));
    assert!(text.contains("ghp_***0000"));
    assert!(text.contains("Bearer ***LDER"));
    assert!(text.contains("sk-***0000"));
}

#[test]
fn committed_text_reports_have_version_and_verdicts() {
    let text = fs::read_to_string(examples().join("report.txt")).unwrap();
    assert!(text.starts_with(&format!("mcp-config-audit v{}\n", VERSION)));
    assert!(text.contains("Summary: 9 HIGH · 7 MEDIUM · 0 LOW (16 finding(s))"));
    assert!(text.contains("Result: FAIL (--fail-on HIGH)"));
    assert!(text.ends_with('\n'));
    let clean = fs::read_to_string(examples().join("report-clean.txt")).unwrap();
    assert!(clean.contains("No findings."));
    assert!(clean.contains("Result: PASS (--fail-on HIGH)"));
    assert!(!clean.contains("FAIL"));
}

#[test]
fn committed_markdown_report_has_table_rows() {
    let md = fs::read_to_string(examples().join("report.md")).unwrap();
    assert!(md.starts_with("# MCP Config Audit Report\n"));
    assert!(md.contains("| 🔴 HIGH | `MCP001` Wildcard network bind | `examples/vulnerable.mcp.json` › `mcpServers.metrics.args[2]` | `0.0.0.0` |"));
    assert!(md.contains("| 🟠 MEDIUM | `MCP008` Duplicate or conflicting server name |"));
    assert!(md.ends_with('\n'));
}

#[test]
fn version_command_matches_cargo_version() {
    let out = Command::new(BIN).arg("version").output().unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("mcp-config-audit {}\n", VERSION)
    );
}
