//! Data models shared across the auditor (port of `models.py`).

use std::path::PathBuf;

use crate::json::JsonValue;
use crate::pyval::{frozen, py_str, py_strip, py_truthy, Frozen};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn value(self) -> &'static str {
        match self {
            Severity::High => "HIGH",
            Severity::Medium => "MEDIUM",
            Severity::Low => "LOW",
        }
    }

    pub fn rank(self) -> i32 {
        match self {
            Severity::Low => 1,
            Severity::Medium => 2,
            Severity::High => 3,
        }
    }
}

/// `severity_rank("high" | "HIGH" | ...)`
pub fn severity_rank(severity: &str) -> i32 {
    match severity.to_uppercase().as_str() {
        "LOW" => 1,
        "MEDIUM" => 2,
        "HIGH" => 3,
        other => panic!("unknown severity: {}", other),
    }
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub rule_id: String,
    pub severity: Severity,
    pub title: String,
    pub message: String,
    pub file: String,
    pub location: String,
    pub evidence: String,
    pub remediation: String,
}

impl Finding {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("rule_id", JsonValue::str(&self.rule_id)),
            ("severity", JsonValue::str(self.severity.value())),
            ("title", JsonValue::str(&self.title)),
            ("message", JsonValue::str(&self.message)),
            ("file", JsonValue::str(&self.file)),
            ("location", JsonValue::str(&self.location)),
            ("evidence", JsonValue::str(&self.evidence)),
            ("remediation", JsonValue::str(&self.remediation)),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct ScanError {
    pub file: String,
    pub message: String,
}

impl ScanError {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("file", JsonValue::str(&self.file)),
            ("message", JsonValue::str(&self.message)),
        ])
    }
}

#[derive(Debug, Clone)]
pub struct ConfigFile {
    pub path: String,
    pub servers: usize,
}

#[derive(Debug, Clone, Default)]
pub struct ScanResult {
    pub files: Vec<ConfigFile>,
    pub findings: Vec<Finding>,
    pub errors: Vec<ScanError>,
}

impl ScanResult {
    pub fn server_count(&self) -> usize {
        self.files.iter().map(|f| f.servers).sum()
    }

    /// Counts in insertion order: HIGH, MEDIUM, LOW, total.
    pub fn counts(&self) -> Vec<(&'static str, usize)> {
        let mut high = 0usize;
        let mut medium = 0usize;
        let mut low = 0usize;
        for finding in &self.findings {
            match finding.severity {
                Severity::High => high += 1,
                Severity::Medium => medium += 1,
                Severity::Low => low += 1,
            }
        }
        vec![
            ("HIGH", high),
            ("MEDIUM", medium),
            ("LOW", low),
            ("total", self.findings.len()),
        ]
    }

    pub fn count_of(&self, name: &str) -> usize {
        self.counts()
            .into_iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v)
            .unwrap_or(0)
    }

    pub fn sort_findings(&mut self) {
        self.findings.sort_by(|a, b| {
            let ka = (-a.severity.rank(), &a.rule_id, &a.file, &a.location);
            let kb = (-b.severity.rank(), &b.rule_id, &b.file, &b.location);
            ka.cmp(&kb)
        });
    }
}

#[derive(Debug, Clone)]
pub struct ServerEntry {
    /// A single MCP server definition found inside a config file.
    pub name: String,
    pub scope: String,
    pub location: String,
    pub file: String,
    pub file_path: PathBuf,
    pub raw: JsonValue,
}

impl ServerEntry {
    fn raw_get(&self, key: &str) -> Option<&JsonValue> {
        self.raw.get(key)
    }

    pub fn command(&self) -> String {
        match self.raw_get("command") {
            Some(JsonValue::Str(s)) => s.clone(),
            _ => String::new(),
        }
    }

    pub fn args(&self) -> Vec<String> {
        match self.raw_get("args") {
            Some(JsonValue::Array(items)) => items.iter().map(py_str).collect(),
            _ => Vec::new(),
        }
    }

    fn string_map(&self, key: &str) -> Vec<(String, String)> {
        match self.raw_get(key) {
            Some(JsonValue::Object(entries)) => entries
                .iter()
                .map(|(k, v)| {
                    let value = match v {
                        JsonValue::Null => String::new(),
                        other => py_str(other),
                    };
                    (k.clone(), value)
                })
                .collect(),
            _ => Vec::new(),
        }
    }

    pub fn env(&self) -> Vec<(String, String)> {
        self.string_map("env")
    }

    pub fn headers(&self) -> Vec<(String, String)> {
        self.string_map("headers")
    }

    pub fn url(&self) -> String {
        for key in ["url", "serverUrl", "httpUrl"] {
            if let Some(JsonValue::Str(value)) = self.raw_get(key) {
                let stripped = py_strip(value);
                if !stripped.is_empty() {
                    return stripped.to_string();
                }
            }
        }
        String::new()
    }

    pub fn transport(&self) -> String {
        let declared = match self.raw_get("type") {
            Some(v) if py_truthy(v) => py_str(v),
            _ => match self.raw_get("transport") {
                Some(v) if py_truthy(v) => py_str(v),
                _ => String::new(),
            },
        }
        .to_lowercase();
        if !self.url().is_empty()
            || matches!(
                declared.as_str(),
                "http" | "sse" | "streamable-http" | "streamablehttp"
            )
        {
            if declared.is_empty() {
                return "http".to_string();
            }
            return declared;
        }
        if !self.command().is_empty() {
            return "stdio".to_string();
        }
        if declared.is_empty() {
            "unknown".to_string()
        } else {
            declared
        }
    }

    /// Comparable representation used to detect conflicting duplicates.
    pub fn canonical(&self) -> Frozen {
        frozen(&self.raw)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse;

    fn entry(raw: &str) -> ServerEntry {
        ServerEntry {
            name: "srv".to_string(),
            scope: String::new(),
            location: "mcpServers.srv".to_string(),
            file: "mcp.json".to_string(),
            file_path: PathBuf::from("mcp.json"),
            raw: parse(raw).unwrap(),
        }
    }

    #[test]
    fn accessors_handle_missing_fields() {
        let e = entry(r#"{"url": "https://example.com/mcp"}"#);
        assert_eq!(e.command(), "");
        assert!(e.args().is_empty());
        assert!(e.env().is_empty());
        assert!(e.headers().is_empty());
        assert_eq!(e.url(), "https://example.com/mcp");
        assert_eq!(e.transport(), "http");
    }

    #[test]
    fn accessors_coerce_json_values_like_python() {
        let e = entry(
            r#"{"command": "srv", "args": [1, true, null, 1.5, {"a": [1]}], "env": {"A": 1, "B": null, "C": false}, "headers": {"X": "y"}}"#,
        );
        assert_eq!(e.args(), vec!["1", "True", "None", "1.5", "{'a': [1]}"]);
        assert_eq!(
            e.env(),
            vec![
                ("A".to_string(), "1".to_string()),
                ("B".to_string(), String::new()),
                ("C".to_string(), "False".to_string())
            ]
        );
        assert_eq!(e.headers(), vec![("X".to_string(), "y".to_string())]);
        assert_eq!(e.transport(), "stdio");
    }

    #[test]
    fn transport_variants() {
        assert_eq!(entry(r#"{"type": "SSE"}"#).transport(), "sse");
        assert_eq!(
            entry(r#"{"transport": "streamable-http"}"#).transport(),
            "streamable-http"
        );
        assert_eq!(entry(r#"{"servers": {}}"#).transport(), "unknown");
        assert_eq!(entry(r#"{}"#).transport(), "unknown");
    }

    #[test]
    fn sort_orders_by_severity_desc_then_fields() {
        let mut result = ScanResult::default();
        let mk = |rule: &str, sev: Severity, loc: &str| Finding {
            rule_id: rule.to_string(),
            severity: sev,
            title: String::new(),
            message: String::new(),
            file: "f".to_string(),
            location: loc.to_string(),
            evidence: String::new(),
            remediation: String::new(),
        };
        result.findings.push(mk("MCP002", Severity::Low, "a"));
        result.findings.push(mk("MCP009", Severity::High, "b"));
        result.findings.push(mk("MCP001", Severity::High, "a"));
        result.findings.push(mk("MCP001", Severity::High, "a"));
        result.sort_findings();
        let ids: Vec<(&str, &str)> = result
            .findings
            .iter()
            .map(|f| (f.rule_id.as_str(), f.location.as_str()))
            .collect();
        assert_eq!(
            ids,
            vec![
                ("MCP001", "a"),
                ("MCP001", "a"),
                ("MCP009", "b"),
                ("MCP002", "a")
            ]
        );
        assert_eq!(result.count_of("HIGH"), 3);
        assert_eq!(result.count_of("total"), 4);
    }
}
