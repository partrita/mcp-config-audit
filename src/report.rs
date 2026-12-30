//! Render scan results as text, Markdown or JSON (port of `report.py`).

use crate::json::{dump_pretty, JsonValue};
use crate::models::{severity_rank, ScanResult, Severity};
use crate::{TOOL_NAME, VERSION};

pub const SEVERITY_ICON: [(&str, &str); 3] = [("HIGH", "🔴"), ("MEDIUM", "🟠"), ("LOW", "🟡")];

pub struct Summary {
    pub files_scanned: usize,
    pub servers: usize,
    pub errors: usize,
    pub counts: Vec<(&'static str, usize)>,
    pub fail_on: String,
    pub failed: bool,
}

impl Summary {
    pub fn count(&self, name: &str) -> usize {
        self.counts
            .iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| *v)
            .unwrap_or(0)
    }
}

pub fn summarize(result: &ScanResult, fail_on: &str) -> Summary {
    let counts = result.counts();
    let threshold = severity_rank(fail_on);
    let failed = result
        .findings
        .iter()
        .any(|f| f.severity.rank() >= threshold);
    Summary {
        files_scanned: result.files.len(),
        servers: result.server_count(),
        errors: result.errors.len(),
        counts,
        fail_on: fail_on.to_uppercase(),
        failed,
    }
}

pub fn exit_code_for(result: &ScanResult, fail_on: &str) -> i32 {
    let summary = summarize(result, fail_on);
    if summary.failed {
        return 1;
    }
    if !result.errors.is_empty() {
        return 2;
    }
    0
}

fn counts_json(counts: &[(&'static str, usize)]) -> JsonValue {
    JsonValue::Object(
        counts
            .iter()
            .map(|(k, v)| (k.to_string(), JsonValue::Int(*v as i64)))
            .collect(),
    )
}

pub fn render_json(result: &ScanResult, fail_on: &str) -> String {
    let summary = summarize(result, fail_on);
    let summary_json = JsonValue::obj(vec![
        (
            "files_scanned",
            JsonValue::Int(summary.files_scanned as i64),
        ),
        ("servers", JsonValue::Int(summary.servers as i64)),
        ("errors", JsonValue::Int(summary.errors as i64)),
        ("counts", counts_json(&summary.counts)),
        ("fail_on", JsonValue::str(&summary.fail_on)),
        ("failed", JsonValue::Bool(summary.failed)),
    ]);
    let files = JsonValue::Array(
        result
            .files
            .iter()
            .map(|f| {
                JsonValue::obj(vec![
                    ("path", JsonValue::str(&f.path)),
                    ("servers", JsonValue::Int(f.servers as i64)),
                ])
            })
            .collect(),
    );
    let findings = JsonValue::Array(result.findings.iter().map(|f| f.to_json()).collect());
    let errors = JsonValue::Array(result.errors.iter().map(|e| e.to_json()).collect());
    let payload = JsonValue::obj(vec![
        ("tool", JsonValue::str(TOOL_NAME)),
        ("version", JsonValue::str(VERSION)),
        ("summary", summary_json),
        ("files", files),
        ("findings", findings),
        ("errors", errors),
    ]);
    dump_pretty(&payload)
}

pub fn render_text(result: &ScanResult, fail_on: &str) -> String {
    let mut lines: Vec<String> = Vec::new();
    lines.push(format!("mcp-config-audit v{}", VERSION));
    lines.push(format!(
        "Scanned {} config file(s), {} server definition(s).",
        result.files.len(),
        result.server_count()
    ));
    if !result.files.is_empty() {
        for cfg in &result.files {
            lines.push(format!("  - {} ({} server(s))", cfg.path, cfg.servers));
        }
    }
    lines.push(String::new());
    if !result.findings.is_empty() {
        for finding in &result.findings {
            lines.push(format!(
                "[{}] {} · {}",
                finding.severity.value(),
                finding.rule_id,
                finding.title
            ));
            lines.push(format!("  where: {} › {}", finding.file, finding.location));
            lines.push(format!("  why:   {}", finding.message));
            if !finding.evidence.is_empty() {
                lines.push(format!("  value: {}", finding.evidence));
            }
            lines.push(format!("  fix:   {}", finding.remediation));
            lines.push(String::new());
        }
    } else {
        lines.push("No findings.".to_string());
        lines.push(String::new());
    }
    if !result.errors.is_empty() {
        lines.push("Errors:".to_string());
        for error in &result.errors {
            lines.push(format!("  - {}: {}", error.file, error.message));
        }
        lines.push(String::new());
    }
    let summary = summarize(result, fail_on);
    lines.push(format!(
        "Summary: {} HIGH · {} MEDIUM · {} LOW ({} finding(s))",
        summary.count("HIGH"),
        summary.count("MEDIUM"),
        summary.count("LOW"),
        summary.count("total")
    ));
    let verdict = if summary.failed { "FAIL" } else { "PASS" };
    lines.push(format!(
        "Result: {} (--fail-on {})",
        verdict, summary.fail_on
    ));
    lines.join("\n") + "\n"
}

fn escape_cell(text: &str) -> String {
    text.replace('|', "\\|").replace('\n', " ")
}

pub fn render_markdown(result: &ScanResult, fail_on: &str) -> String {
    let summary = summarize(result, fail_on);
    let verdict = if summary.failed {
        "❌ FAIL"
    } else {
        "✅ PASS"
    };
    let mut lines: Vec<String> = Vec::new();
    lines.push("# MCP Config Audit Report".to_string());
    lines.push(String::new());
    lines.push(format!(
        "**Verdict:** {} (threshold `{}`) · **Scanned:** {} file(s), {} server(s)",
        verdict,
        summary.fail_on,
        result.files.len(),
        result.server_count()
    ));
    lines.push(String::new());
    lines.push("| Severity | Count |".to_string());
    lines.push("|---|---:|".to_string());
    for name in ["HIGH", "MEDIUM", "LOW"] {
        let icon = SEVERITY_ICON
            .iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| *v)
            .unwrap_or("");
        lines.push(format!("| {} {} | {} |", icon, name, summary.count(name)));
    }
    lines.push(format!("| **Total** | **{}** |", summary.count("total")));
    lines.push(String::new());

    if !result.findings.is_empty() {
        lines.push("## Findings".to_string());
        lines.push(String::new());
        lines.push("| Severity | Rule | Location | Evidence | Why | Fix |".to_string());
        lines.push("|---|---|---|---|---|---|".to_string());
        for finding in &result.findings {
            let icon = SEVERITY_ICON
                .iter()
                .find(|(k, _)| *k == finding.severity.value())
                .map(|(_, v)| *v)
                .unwrap_or("");
            let cells = [
                format!("{} {}", icon, finding.severity.value()),
                format!("`{}` {}", finding.rule_id, escape_cell(&finding.title)),
                format!(
                    "`{}` › `{}`",
                    escape_cell(&finding.file),
                    escape_cell(&finding.location)
                ),
                if finding.evidence.is_empty() {
                    String::new()
                } else {
                    format!("`{}`", escape_cell(&finding.evidence))
                },
                escape_cell(&finding.message),
                escape_cell(&finding.remediation),
            ];
            lines.push(format!("| {} |", cells.join(" | ")));
        }
        lines.push(String::new());
    } else {
        lines.push("No findings. 🎉".to_string());
        lines.push(String::new());
    }

    if !result.errors.is_empty() {
        lines.push("## Errors".to_string());
        lines.push(String::new());
        for error in &result.errors {
            lines.push(format!("- `{}`: {}", error.file, error.message));
        }
        lines.push(String::new());
    }

    lines.push("## Scanned files".to_string());
    lines.push(String::new());
    for cfg in &result.files {
        lines.push(format!("- `{}` — {} server(s)", cfg.path, cfg.servers));
    }
    lines.push(String::new());
    lines.join("\n")
}

pub fn render(result: &ScanResult, fmt: &str, fail_on: &str) -> String {
    if fmt == "json" {
        return render_json(result, fail_on);
    }
    if fmt == "markdown" {
        return render_markdown(result, fail_on);
    }
    render_text(result, fail_on)
}

#[allow(dead_code)]
pub fn icon_for(severity: Severity) -> &'static str {
    SEVERITY_ICON
        .iter()
        .find(|(k, _)| *k == severity.value())
        .map(|(_, v)| *v)
        .unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{ConfigFile, Finding};

    fn sample_result() -> ScanResult {
        let mut result = ScanResult::default();
        result.files.push(ConfigFile {
            path: "a.json".to_string(),
            servers: 2,
        });
        result.findings.push(Finding {
            rule_id: "MCP002".to_string(),
            severity: Severity::High,
            title: "Hardcoded credential".to_string(),
            message: "has | pipe\nnewline".to_string(),
            file: "a.json".to_string(),
            location: "mcpServers.x".to_string(),
            evidence: "E=sk-***0000".to_string(),
            remediation: "fix it".to_string(),
        });
        result
    }

    #[test]
    fn text_rendering_contains_sections() {
        let result = sample_result();
        let text = render_text(&result, "high");
        assert!(text.starts_with(&format!("mcp-config-audit v{}\n", VERSION)));
        assert!(text.contains("Scanned 1 config file(s), 2 server definition(s)."));
        assert!(text.contains("[HIGH] MCP002 · Hardcoded credential"));
        assert!(text.contains("  where: a.json › mcpServers.x\n"));
        assert!(text.contains("Summary: 1 HIGH · 0 MEDIUM · 0 LOW (1 finding(s))"));
        assert!(text.contains("Result: FAIL (--fail-on HIGH)"));
        assert!(text.ends_with('\n'));
    }

    #[test]
    fn markdown_escapes_cells() {
        let result = sample_result();
        let md = render_markdown(&result, "high");
        assert!(md.starts_with("# MCP Config Audit Report\n"));
        assert!(md.contains("| 🔴 HIGH | `MCP002` Hardcoded credential |"));
        assert!(md.contains("has \\| pipe newline"));
        assert!(md.ends_with("\n"));
    }

    #[test]
    fn json_payload_has_summary_and_findings() {
        let result = sample_result();
        let json = render_json(&result, "medium");
        let parsed = crate::json::parse(&json).unwrap();
        assert_eq!(
            parsed.get("tool").and_then(|v| v.as_str()),
            Some("mcp-config-audit")
        );
        assert_eq!(
            parsed.get("version").and_then(|v| v.as_str()),
            Some(VERSION)
        );
        assert_eq!(
            parsed
                .get("summary")
                .and_then(|s| s.get("counts"))
                .and_then(|c| c.get("total")),
            Some(&crate::json::JsonValue::Int(1))
        );
        assert_eq!(
            parsed.get("summary").and_then(|s| s.get("failed")),
            Some(&crate::json::JsonValue::Bool(true))
        );
    }

    #[test]
    fn exit_codes_by_threshold_and_errors() {
        let mut result = ScanResult::default();
        result.errors.push(crate::models::ScanError {
            file: "<path>".to_string(),
            message: "path not found: x".to_string(),
        });
        assert_eq!(exit_code_for(&result, "high"), 2);
        let result = sample_result();
        assert_eq!(exit_code_for(&result, "high"), 1);
        let mut result = ScanResult::default();
        result.findings.push(Finding {
            rule_id: "MCP005".to_string(),
            severity: Severity::Medium,
            title: "t".to_string(),
            message: "m".to_string(),
            file: "f".to_string(),
            location: "l".to_string(),
            evidence: String::new(),
            remediation: "r".to_string(),
        });
        assert_eq!(exit_code_for(&result, "high"), 0);
        assert_eq!(exit_code_for(&result, "medium"), 1);
    }
}
