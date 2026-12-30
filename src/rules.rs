//! Detection rules for MCP server configurations (port of `rules.py`).

use std::collections::BTreeMap;
use std::sync::LazyLock;

use regex::Regex;

use crate::masking::{
    find_secret_tokens, is_env_reference, is_placeholder, is_reference_value, mask_text, mask_value,
};
use crate::models::{Finding, ServerEntry, Severity};
use crate::pyval::{py_slice_chars, py_strip, py_strip_char};
use crate::urlparse::{parse_qsl_keep_blank, urlparse};

#[derive(Debug, Clone, Copy)]
pub struct RuleInfo {
    pub rule_id: &'static str,
    pub severity: Severity,
    pub title: &'static str,
    pub description: &'static str,
    pub remediation: &'static str,
}

pub const RULES: &[RuleInfo] = &[
    RuleInfo {
        rule_id: "MCP001",
        severity: Severity::High,
        title: "Wildcard network bind",
        description: "Server binds to 0.0.0.0 / :: (all interfaces) with no authentication config detected.",
        remediation: "Bind to 127.0.0.1 by default, or put the server behind an authenticated reverse proxy.",
    },
    RuleInfo {
        rule_id: "MCP002",
        severity: Severity::High,
        title: "Hardcoded credential",
        description: "A plaintext API key, token or password is embedded in env, headers or args.",
        remediation: "Reference an environment variable (${VAR}) or a secret manager instead of a literal.",
    },
    RuleInfo {
        rule_id: "MCP003",
        severity: Severity::High,
        title: "Broad filesystem root access",
        description: "Server is granted a filesystem root (/, ~, $HOME, C:\\) instead of a scoped directory.",
        remediation: "Scope the server to a dedicated project directory and drop root-level path arguments.",
    },
    RuleInfo {
        rule_id: "MCP004",
        severity: Severity::High,
        title: "Dangerous auto-approval flag",
        description: "Arguments disable human approval or sandboxing (--dangerously-*, --yolo, --no-sandbox, ...).",
        remediation: "Remove auto-approval flags and approve tool calls explicitly.",
    },
    RuleInfo {
        rule_id: "MCP005",
        severity: Severity::Medium,
        title: "Shell or inline code execution",
        description: "Server is launched through a shell interpreter or runs inline code (bash -c, python -c, ...).",
        remediation: "Launch the server binary directly instead of wrapping it in a shell.",
    },
    RuleInfo {
        rule_id: "MCP006",
        severity: Severity::Medium,
        title: "Unpinned package runner",
        description: "npx / uvx / bunx launches a package without an exact version pin.",
        remediation: "Pin the version (e.g. pkg@1.2.3 or pkg==1.2.3) to prevent silent supply-chain swaps.",
    },
    RuleInfo {
        rule_id: "MCP007",
        severity: Severity::Medium,
        title: "Plain HTTP remote endpoint",
        description: "Remote MCP endpoint uses unencrypted HTTP (non-loopback host).",
        remediation: "Use HTTPS, or tunnel local servers through localhost / SSH.",
    },
    RuleInfo {
        rule_id: "MCP008",
        severity: Severity::Medium,
        title: "Duplicate or conflicting server name",
        description: "The same server name is defined in multiple places with different settings.",
        remediation: "Keep one definition per server name and remove stale copies.",
    },
    RuleInfo {
        rule_id: "MCP009",
        severity: Severity::High,
        title: "Credentials embedded in URL",
        description: "URL contains a password or a secret-like query parameter.",
        remediation: "Move credentials to headers or env references and rotate the exposed value.",
    },
];

fn rule(rule_id: &str) -> &'static RuleInfo {
    RULES
        .iter()
        .find(|r| r.rule_id == rule_id)
        .expect("known rule id")
}

// ---------------------------------------------------------------------------
// shared helpers

static SECRET_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(API[_-]?KEY|ACCESS[_-]?KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE[_-]?KEY|CREDENTIAL|AUTH[_-]?KEY|CLIENT[_-]?SECRET|SESSION[_-]?KEY|BEARER)",
    )
    .unwrap()
});

static NON_SECRET_KEY_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(MAX[_-]?TOKENS?|TOKEN[_-]?(LIMIT|COUNT|SIZE|LEN|BUDGET|USAGE|IZER)|TOKENIZERS?|CONTEXT[_-]?LENGTH|PASSWORD[_-]?MIN[_-]?LENGTH)",
    )
    .unwrap()
});

const SECRET_FLAGS: &[&str] = &[
    "--api-key",
    "--apikey",
    "--api_key",
    "--token",
    "--auth-token",
    "--access-token",
    "--bearer",
    "--password",
    "--passwd",
    "--secret",
    "--client-secret",
    "--private-key",
    "--secret-key",
    "--access-key",
];

static AUTH_FLAG_RE: LazyLock<Regex> = LazyLock::new(|| {
    // Python `$` also matches just before a trailing newline: `(?:=|\n?$)`.
    Regex::new(
        r"(?i)^--?(?:auth|auth[-_]?token|api[-_]?key|token|bearer|password|oauth|client[-_]?secret|secret)(?:=|\n?$)",
    )
    .unwrap()
});

static AUTH_ENV_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(TOKEN|API[_-]?KEY|SECRET|PASSWORD|PASSWD|AUTH)").unwrap());

const AUTH_HEADERS: &[&str] = &[
    "authorization",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-access-token",
    "x-goog-api-key",
];

static DIGIT_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\d$").unwrap());
static WS_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[\s\x1c-\x1f]$").unwrap());

fn is_py_digit(c: char) -> bool {
    let mut buf = [0u8; 4];
    DIGIT_RE.is_match(c.encode_utf8(&mut buf))
}

fn is_py_ws(c: char) -> bool {
    let mut buf = [0u8; 4];
    WS_RE.is_match(c.encode_utf8(&mut buf))
}

/// Python `WILDCARD_RE.search(value)`:
/// `(?<![\d.])0\.0\.0\.0(?![\d.])|(?:^|[=\s\[])(?:\[::\]|::)(?=$|\]|\s|:)`
pub fn wildcard_search(value: &str) -> bool {
    // Alternative 1: 0.0.0.0 not adjacent to a digit or dot.
    let mut start = 0usize;
    while let Some(pos) = value[start..].find("0.0.0.0") {
        let abs = start + pos;
        let before_ok = match value[..abs].chars().next_back() {
            Some(c) => !(is_py_digit(c) || c == '.'),
            None => true,
        };
        let after = abs + 7;
        let after_ok = match value[after..].chars().next() {
            Some(c) => !(is_py_digit(c) || c == '.'),
            None => true,
        };
        if before_ok && after_ok {
            return true;
        }
        start = abs + 1;
        while start < value.len() && !value.is_char_boundary(start) {
            start += 1;
        }
        if start >= value.len() {
            break;
        }
    }

    // Alternative 2: (?:^|[=\s\[])(?:\[::\]|::)(?=$|\]|\s|:)
    let chars: Vec<char> = value.chars().collect();
    for (idx, &ch) in chars.iter().enumerate() {
        let mut starts: Vec<usize> = Vec::new();
        if idx == 0 {
            starts.push(0);
        }
        if ch == '=' || is_py_ws(ch) || ch == '[' {
            starts.push(idx + 1);
        }
        for &s in &starts {
            // Try `\[::\]` then `::` as the regex alternation does.
            if s + 4 <= chars.len()
                && chars[s] == '['
                && chars[s + 1] == ':'
                && chars[s + 2] == ':'
                && chars[s + 3] == ']'
            {
                let after = s + 4;
                let after_ok = if after == chars.len() {
                    true
                } else {
                    let c = chars[after];
                    c == ']' || is_py_ws(c) || c == ':'
                };
                if after_ok {
                    return true;
                }
            }
            if s + 2 <= chars.len() && chars[s] == ':' && chars[s + 1] == ':' {
                let after = s + 2;
                let after_ok = if after == chars.len() {
                    true
                } else {
                    let c = chars[after];
                    c == ']' || is_py_ws(c) || c == ':'
                };
                if after_ok {
                    return true;
                }
            }
        }
    }
    false
}

const ROOT_VALUES: &[&str] = &[
    "/",
    "/*",
    "~",
    "~/",
    "~/*",
    "\\",
    "$HOME",
    "$HOME/",
    "${HOME}",
    "${HOME}/",
    "%USERPROFILE%",
];

static DRIVE_ROOT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z]:(?:[\\/]\*?)?(?:\n)?$").unwrap());
static PATH_KEY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(DIR|PATH|ROOT|FOLDER|WORKSPACE)").unwrap());

const DANGEROUS_FLAGS: &[&str] = &[
    "--yolo",
    "--auto-approve",
    "--auto-approve-tools",
    "--trust-all-tools",
    "--allow-all-tools",
    "--allow-all-paths",
    "--bypass-permissions",
    "--skip-permissions",
    "--no-sandbox",
    "--full-auto",
    "--unsafe",
];

const SHELLS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "fish",
    "dash",
    "ksh",
    "csh",
    "tcsh",
    "cmd",
    "powershell",
    "pwsh",
];
const INTERPRETERS: &[&str] = &[
    "python", "python3", "python2", "py", "node", "nodejs", "deno", "bun", "perl", "ruby", "php",
];
const INLINE_FLAGS: &[&str] = &["-c", "-e", "--eval", "-r", "eval"];

const LOOPBACK_HOSTS: &[&str] = &["localhost", "127.0.0.1", "::1", "[::1]", "0:0:0:0:0:0:0:1"];

fn basename(command: &str) -> String {
    let replaced = command.replace('\\', "/");
    let mut name = replaced.rsplit('/').next().unwrap_or("").to_lowercase();
    for suffix in [".exe", ".cmd", ".bat"] {
        if name.ends_with(suffix) {
            let new_len = name.len() - suffix.len();
            name.truncate(new_len);
        }
    }
    name
}

struct FindingInput<'a> {
    message: String,
    location_suffix: &'a str,
    evidence: String,
    severity: Option<Severity>,
    remediation: Option<String>,
}

fn make_finding(info: &RuleInfo, entry: &ServerEntry, input: FindingInput) -> Finding {
    Finding {
        rule_id: info.rule_id.to_string(),
        severity: input.severity.unwrap_or(info.severity),
        title: info.title.to_string(),
        message: mask_text(&input.message),
        file: entry.file.clone(),
        location: format!("{}{}", entry.location, input.location_suffix),
        evidence: mask_text(&input.evidence),
        remediation: input
            .remediation
            .unwrap_or_else(|| info.remediation.to_string()),
    }
}

pub fn has_auth_config(entry: &ServerEntry) -> bool {
    for (key, value) in entry.env() {
        if AUTH_ENV_RE.is_match(&key) && !py_strip(&value).is_empty() {
            return true;
        }
    }
    for (key, value) in entry.headers() {
        if (AUTH_HEADERS.contains(&key.to_lowercase().as_str()) || AUTH_ENV_RE.is_match(&key))
            && !py_strip(&value).is_empty()
        {
            return true;
        }
    }
    for arg in entry.args() {
        if AUTH_FLAG_RE.is_match(&arg) {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// individual rules

pub fn check_wildcard_bind(entry: &ServerEntry) -> Vec<Finding> {
    let info = rule("MCP001");
    let mut tokens: Vec<(String, String)> = Vec::new();
    for (idx, arg) in entry.args().iter().enumerate() {
        if wildcard_search(arg) {
            tokens.push((format!(".args[{}]", idx), arg.clone()));
        }
    }
    for (key, value) in entry.env() {
        if wildcard_search(&value) {
            tokens.push((format!(".env.{}", key), format!("{}={}", key, value)));
        }
    }
    let command = entry.command();
    if !command.is_empty() && wildcard_search(&command) {
        tokens.push((".command".to_string(), command.clone()));
    }
    if tokens.is_empty() {
        return Vec::new();
    }
    let mut findings = Vec::new();
    let authenticated = has_auth_config(entry);
    for (suffix, token) in tokens {
        if authenticated {
            let message = format!(
                "Server '{}' binds to a wildcard address ({}) but authentication settings are present. Confirm the exposure is intentional.",
                entry.name, token
            );
            findings.push(make_finding(
                info,
                entry,
                FindingInput {
                    message,
                    location_suffix: &suffix,
                    evidence: token,
                    severity: Some(Severity::Medium),
                    remediation: None,
                },
            ));
        } else {
            let message = format!(
                "Server '{}' binds to a wildcard address ({}) with no authentication environment variable, header or auth flag detected.",
                entry.name, token
            );
            findings.push(make_finding(
                info,
                entry,
                FindingInput {
                    message,
                    location_suffix: &suffix,
                    evidence: token,
                    severity: None,
                    remediation: None,
                },
            ));
        }
    }
    findings
}

fn looks_secret_key(name: &str) -> bool {
    SECRET_KEY_RE.is_match(name) && !NON_SECRET_KEY_RE.is_match(name)
}

pub fn check_hardcoded_credentials(entry: &ServerEntry) -> Vec<Finding> {
    let info = rule("MCP002");
    let mut findings: Vec<Finding> = Vec::new();

    let add_literal = |findings: &mut Vec<Finding>,
                       location_suffix: &str,
                       field_name: &str,
                       value: &str,
                       kind: &str| {
        let masked = mask_value(value);
        let placeholder_note = if is_placeholder(value) {
            " — placeholder-like literal; replace it with an env reference"
        } else {
            ""
        };
        let message = format!(
            "Plaintext {} hardcoded in '{}' for server '{}': {}{}.",
            kind, field_name, entry.name, masked, placeholder_note
        );
        findings.push(make_finding(
            info,
            entry,
            FindingInput {
                message,
                location_suffix,
                evidence: format!("{}={}", field_name, masked),
                severity: None,
                remediation: None,
            },
        ));
    };

    let add_pattern = |findings: &mut Vec<Finding>,
                       location_suffix: &str,
                       field_name: &str,
                       label: &str,
                       token: &str| {
        let masked = mask_value(token);
        let message = format!(
            "{} hardcoded in '{}' for server '{}': {}.",
            label, field_name, entry.name, masked
        );
        findings.push(make_finding(
            info,
            entry,
            FindingInput {
                message,
                location_suffix,
                evidence: format!("{}={}", field_name, masked),
                severity: None,
                remediation: None,
            },
        ));
    };

    // env values
    for (key, value) in entry.env() {
        let stripped = py_strip(&value);
        if stripped.is_empty() || is_reference_value(stripped) {
            continue;
        }
        if looks_secret_key(&key) {
            add_literal(
                &mut findings,
                &format!(".env.{}", key),
                &key,
                stripped,
                "credential",
            );
            continue;
        }
        for (label, token) in find_secret_tokens(stripped) {
            if is_placeholder(&token) {
                continue;
            }
            add_pattern(
                &mut findings,
                &format!(".env.{}", key),
                &key,
                &label,
                &token,
            );
        }
    }

    // header values
    for (key, value) in entry.headers() {
        let stripped = py_strip(&value);
        if stripped.is_empty() || is_reference_value(stripped) {
            continue;
        }
        if looks_secret_key(&key) || AUTH_HEADERS.contains(&key.to_lowercase().as_str()) {
            add_literal(
                &mut findings,
                &format!(".headers.{}", key),
                &key,
                stripped,
                "header credential",
            );
            continue;
        }
        for (label, token) in find_secret_tokens(stripped) {
            if is_placeholder(&token) {
                continue;
            }
            add_pattern(
                &mut findings,
                &format!(".headers.{}", key),
                &key,
                &label,
                &token,
            );
        }
    }

    // args: --api-key VALUE / --api-key=VALUE and free-form token patterns
    let args = entry.args();
    let mut idx = 0usize;
    while idx < args.len() {
        let arg = &args[idx];
        let mut flag: Option<String> = None;
        let mut value: Option<String> = None;
        if let Some((left, right)) = arg.split_once('=') {
            if SECRET_FLAGS.contains(&left.to_lowercase().as_str()) {
                flag = Some(left.to_string());
                value = Some(right.to_string());
            }
        }
        if flag.is_none()
            && SECRET_FLAGS.contains(&arg.to_lowercase().as_str())
            && idx + 1 < args.len()
        {
            flag = Some(arg.clone());
            value = Some(args[idx + 1].clone());
        }
        if let (Some(flag), Some(value)) = (flag, value) {
            let stripped = py_strip(&value);
            if !stripped.is_empty() && !is_reference_value(stripped) {
                add_literal(
                    &mut findings,
                    &format!(".args[{}]", idx),
                    &flag,
                    stripped,
                    "command-line credential",
                );
            }
            idx += if !arg.contains('=') { 2 } else { 1 };
            continue;
        }
        for (label, token) in find_secret_tokens(arg) {
            if is_placeholder(&token) {
                continue;
            }
            add_pattern(
                &mut findings,
                &format!(".args[{}]", idx),
                "args",
                &label,
                &token,
            );
        }
        idx += 1;
    }

    findings
}

fn is_root_path(value: &str) -> bool {
    let mut raw = py_strip(value);
    raw = py_strip_char(raw, '"');
    raw = py_strip_char(raw, '\'');
    let candidate = if raw.starts_with('-') && raw.contains('=') {
        raw.split_once('=')
            .map(|(_, r)| r.to_string())
            .unwrap_or_else(|| raw.to_string())
    } else {
        raw.to_string()
    };
    if ROOT_VALUES.contains(&candidate.as_str()) {
        return true;
    }
    DRIVE_ROOT_RE.is_match(&candidate)
}

pub fn check_broad_root(entry: &ServerEntry) -> Vec<Finding> {
    let info = rule("MCP003");
    let mut findings = Vec::new();
    for (idx, arg) in entry.args().iter().enumerate() {
        if is_root_path(arg) {
            let message = format!(
                "Server '{}' receives a filesystem root argument ({}).",
                entry.name, arg
            );
            findings.push(make_finding(
                info,
                entry,
                FindingInput {
                    message,
                    location_suffix: &format!(".args[{}]", idx),
                    evidence: arg.clone(),
                    severity: None,
                    remediation: None,
                },
            ));
        }
    }
    for (key, value) in entry.env() {
        if PATH_KEY_RE.is_match(&key) && is_root_path(&value) {
            let message = format!(
                "Server '{}' exposes a root directory through {}={}.",
                entry.name, key, value
            );
            findings.push(make_finding(
                info,
                entry,
                FindingInput {
                    message,
                    location_suffix: &format!(".env.{}", key),
                    evidence: format!("{}={}", key, value),
                    severity: None,
                    remediation: None,
                },
            ));
        }
    }
    findings
}

pub fn check_dangerous_flags(entry: &ServerEntry) -> Vec<Finding> {
    let info = rule("MCP004");
    let mut findings = Vec::new();
    for (idx, arg) in entry.args().iter().enumerate() {
        let lowered = arg.to_lowercase();
        let is_dangerous = DANGEROUS_FLAGS.contains(&lowered.as_str())
            || lowered.starts_with("--dangerously")
            || lowered.starts_with("--yolo");
        if !is_dangerous {
            continue;
        }
        let message = format!(
            "Server '{}' is started with auto-approval / unsandboxed flag: {}.",
            entry.name, arg
        );
        findings.push(make_finding(
            info,
            entry,
            FindingInput {
                message,
                location_suffix: &format!(".args[{}]", idx),
                evidence: arg.clone(),
                severity: None,
                remediation: None,
            },
        ));
    }
    findings
}

pub fn check_shell_execution(entry: &ServerEntry) -> Vec<Finding> {
    let info = rule("MCP005");
    let name = basename(&entry.command());
    if name.is_empty() {
        return Vec::new();
    }
    let args = entry.args();
    let command = entry.command();
    let joined = {
        let mut parts = vec![command.clone()];
        parts.extend(args.iter().cloned());
        py_slice_chars(&parts.join(" "), 200)
    };
    if SHELLS.contains(&name.as_str()) {
        let message = format!(
            "Server '{}' is launched through a shell interpreter ({}).",
            entry.name, name
        );
        return vec![make_finding(
            info,
            entry,
            FindingInput {
                message,
                location_suffix: ".command",
                evidence: joined,
                severity: None,
                remediation: None,
            },
        )];
    }
    if INTERPRETERS.contains(&name.as_str()) {
        for (idx, arg) in args.iter().enumerate() {
            if INLINE_FLAGS.contains(&arg.as_str()) {
                let message = format!(
                    "Server '{}' runs inline code via {} {}.",
                    entry.name, name, arg
                );
                return vec![make_finding(
                    info,
                    entry,
                    FindingInput {
                        message,
                        location_suffix: &format!(".args[{}]", idx),
                        evidence: joined,
                        severity: None,
                        remediation: None,
                    },
                )];
            }
        }
    }
    Vec::new()
}

fn split_package_spec(spec: &str) -> (String, Option<String>) {
    let at = if let Some(rest) = spec.strip_prefix('@') {
        rest.find('@').map(|i| i + 1)
    } else {
        spec.find('@')
    };
    match at {
        None => (spec.to_string(), None),
        Some(i) => (spec[..i].to_string(), Some(spec[i + 1..].to_string())),
    }
}

pub fn is_pinned_spec(raw: &str) -> bool {
    let spec = py_strip(raw);
    if spec.is_empty() {
        return false;
    }
    if let Some((_, version)) = spec.split_once("==") {
        return !version.is_empty() && !version.contains('*') && !version.ends_with(".*");
    }
    let (_, version) = split_package_spec(spec);
    let Some(version) = version else {
        return false;
    };
    if version.is_empty() {
        return false;
    }
    let lowered = version.to_lowercase();
    if [
        "latest", "next", "beta", "alpha", "canary", "nightly", "*", "x",
    ]
    .contains(&lowered.as_str())
    {
        return false;
    }
    if version.chars().any(|c| "*^~<>".contains(c)) || version.starts_with('x') {
        return false;
    }
    true
}

fn package_runner_package(entry: &ServerEntry) -> Option<String> {
    let name = basename(&entry.command());
    let args = entry.args();
    if matches!(name.as_str(), "npx" | "bunx" | "pnpx") {
        let mut skip_next = false;
        let mut idx = 0usize;
        while idx < args.len() {
            let arg = &args[idx];
            if skip_next {
                skip_next = false;
                idx += 1;
                continue;
            }
            if arg == "-p" || arg == "--package" {
                if idx + 1 < args.len() {
                    return Some(args[idx + 1].clone());
                }
                return None;
            }
            if let Some(rest) = arg.strip_prefix("--package=") {
                let _ = rest;
                return Some(
                    arg.split_once('=')
                        .map(|(_, r)| r.to_string())
                        .unwrap_or_default(),
                );
            }
            if arg == "-c" || arg == "--call" {
                return None;
            }
            if arg.starts_with('-') {
                if ["--registry", "--node-options", "--cache"].contains(&arg.as_str()) {
                    skip_next = true;
                }
                idx += 1;
                continue;
            }
            return Some(arg.clone());
        }
        return None;
    }
    if name == "uvx" {
        let mut idx = 0usize;
        while idx < args.len() {
            let arg = &args[idx];
            if arg == "--from" && idx + 1 < args.len() {
                return Some(args[idx + 1].clone());
            }
            if arg.starts_with("--from=") {
                return Some(
                    arg.split_once('=')
                        .map(|(_, r)| r.to_string())
                        .unwrap_or_default(),
                );
            }
            if [
                "--with",
                "--python",
                "-p",
                "--index",
                "--index-url",
                "--directory",
                "--cache-dir",
            ]
            .contains(&arg.as_str())
            {
                idx += 2;
                continue;
            }
            if arg.starts_with('-') {
                idx += 1;
                continue;
            }
            return Some(arg.clone());
        }
        return None;
    }
    if name == "pipx" && args.first().map(|s| s.as_str()) == Some("run") {
        for arg in &args[1..] {
            if arg.starts_with('-') {
                continue;
            }
            return Some(arg.clone());
        }
        return None;
    }
    if (name == "pnpm" || name == "yarn") && args.first().map(|s| s.as_str()) == Some("dlx") {
        for arg in &args[1..] {
            if arg.starts_with('-') {
                continue;
            }
            return Some(arg.clone());
        }
        return None;
    }
    if name == "npm" && args.first().map(|s| s.as_str()) == Some("exec") {
        for arg in &args[1..] {
            if arg == "--" || arg.starts_with('-') {
                continue;
            }
            return Some(arg.clone());
        }
    }
    if name == "deno" && args.first().map(|s| s.as_str()) == Some("run") {
        for arg in &args[1..] {
            if arg.starts_with('-') {
                continue;
            }
            return Some(arg.clone());
        }
    }
    None
}

pub fn check_unpinned_package(entry: &ServerEntry) -> Vec<Finding> {
    let info = rule("MCP006");
    let Some(spec) = package_runner_package(entry) else {
        return Vec::new();
    };
    if spec.is_empty() {
        return Vec::new();
    }
    if is_pinned_spec(&spec) {
        return Vec::new();
    }
    let command = entry.command();
    let args = entry.args();
    let mut parts = vec![command.clone()];
    parts.extend(args);
    let command_line = parts.join(" ");
    let message = format!(
        "Server '{}' runs '{}' without an exact version pin ({} can resolve a different release on every start).",
        entry.name,
        spec,
        basename(&command)
    );
    vec![make_finding(
        info,
        entry,
        FindingInput {
            message,
            location_suffix: ".args",
            evidence: py_slice_chars(&command_line, 200),
            severity: None,
            remediation: None,
        },
    )]
}

/// Remove userinfo and mask secret query values before echoing a URL.
fn sanitize_url(url: &str) -> Option<String> {
    let parsed = urlparse(url).ok()?;
    let mut netloc = parsed.hostname().unwrap_or_default();
    match parsed.port() {
        Ok(Some(port)) => netloc = format!("{}:{}", netloc, port),
        Ok(None) => {}
        Err(_) => return None,
    }
    let query_pairs = parse_qsl_keep_blank(&parsed.query);
    let mut safe_pairs = Vec::new();
    for (key, value) in query_pairs {
        if looks_secret_key(&key) || is_env_reference(&value) {
            if is_env_reference(&value) {
                safe_pairs.push(format!("{}={}", key, value));
            } else {
                safe_pairs.push(format!("{}={}", key, mask_value(&value)));
            }
        } else {
            safe_pairs.push(format!("{}={}", key, value));
        }
    }
    let query = safe_pairs.join("&");
    let mut rebuilt = format!("{}://{}{}", parsed.scheme, netloc, parsed.path);
    if !query.is_empty() {
        rebuilt.push_str(&format!("?{}", query));
    }
    Some(mask_text(&rebuilt))
}

pub fn check_plain_http(entry: &ServerEntry) -> Vec<Finding> {
    let info = rule("MCP007");
    let url = entry.url();
    if url.is_empty() {
        return Vec::new();
    }
    let Ok(parsed) = urlparse(&url) else {
        return Vec::new();
    };
    let scheme = parsed.scheme.to_lowercase();
    if scheme != "http" && scheme != "ws" {
        return Vec::new();
    }
    let host = parsed.hostname().unwrap_or_default().to_lowercase();
    if LOOPBACK_HOSTS.contains(&host.as_str()) || host.ends_with(".localhost") {
        return Vec::new();
    }
    let Some(evidence) = sanitize_url(&url) else {
        return Vec::new();
    };
    let message = format!(
        "Server '{}' uses unencrypted {} for remote host {}.",
        entry.name,
        scheme.to_uppercase(),
        host
    );
    vec![make_finding(
        info,
        entry,
        FindingInput {
            message,
            location_suffix: ".url",
            evidence,
            severity: None,
            remediation: None,
        },
    )]
}

pub fn check_url_credentials(entry: &ServerEntry) -> Vec<Finding> {
    let info = rule("MCP009");
    let url = entry.url();
    if url.is_empty() {
        return Vec::new();
    }
    let Ok(parsed) = urlparse(&url) else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    let password = parsed.password().unwrap_or_default();
    let username = parsed.username().unwrap_or_default();
    if !password.is_empty() || !username.is_empty() {
        if let Some(evidence) = sanitize_url(&url) {
            let message = format!(
                "Server '{}' embeds credentials in its URL userinfo.",
                entry.name
            );
            findings.push(make_finding(
                info,
                entry,
                FindingInput {
                    message,
                    location_suffix: ".url",
                    evidence,
                    severity: None,
                    remediation: None,
                },
            ));
        }
    }
    for (key, value) in parse_qsl_keep_blank(&parsed.query) {
        if !value.is_empty() && looks_secret_key(&key) && !is_env_reference(&value) {
            if let Some(evidence) = sanitize_url(&url) {
                let message = format!(
                    "Server '{}' passes a credential in the URL query parameter '{}': {}.",
                    entry.name,
                    key,
                    mask_value(&value)
                );
                findings.push(make_finding(
                    info,
                    entry,
                    FindingInput {
                        message,
                        location_suffix: ".url",
                        evidence,
                        severity: None,
                        remediation: None,
                    },
                ));
            }
        }
    }
    if findings.is_empty() {
        for (label, token) in find_secret_tokens(&url) {
            if is_placeholder(&token) {
                continue;
            }
            if let Some(evidence) = sanitize_url(&url) {
                let message = format!("{} embedded in the URL of server '{}'.", label, entry.name);
                findings.push(make_finding(
                    info,
                    entry,
                    FindingInput {
                        message,
                        location_suffix: ".url",
                        evidence,
                        severity: None,
                        remediation: None,
                    },
                ));
            }
        }
    }
    findings
}

pub fn check_duplicate_names(entries: &[ServerEntry]) -> Vec<Finding> {
    let info = rule("MCP008");
    let mut grouped: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (idx, entry) in entries.iter().enumerate() {
        grouped.entry(entry.name.clone()).or_default().push(idx);
    }
    let mut findings = Vec::new();
    for (name, group) in grouped {
        if group.len() < 2 {
            continue;
        }
        let first = &entries[group[0]];
        let first_canonical = first.canonical();
        let all_same = group
            .iter()
            .all(|&i| entries[i].canonical() == first_canonical);
        let places = group[1..]
            .iter()
            .map(|&i| format!("{} [{}]", entries[i].file, entries[i].location))
            .collect::<Vec<_>>()
            .join(", ");
        let (severity, message, evidence) = if all_same {
            (
                Severity::Low,
                format!(
                    "Server '{}' is defined {} times with identical settings ({}).",
                    name,
                    group.len(),
                    places
                ),
                format!("identical definitions: {}", group.len()),
            )
        } else {
            (
                Severity::Medium,
                format!(
                    "Server '{}' is defined {} times with conflicting settings; other definitions: {}.",
                    name,
                    group.len(),
                    places
                ),
                "conflicting definitions".to_string(),
            )
        };
        findings.push(make_finding(
            info,
            first,
            FindingInput {
                message,
                location_suffix: "",
                evidence,
                severity: Some(severity),
                remediation: None,
            },
        ));
    }
    findings
}

pub fn check_entries(entries: &[ServerEntry]) -> Vec<Finding> {
    let mut findings = Vec::new();
    for entry in entries {
        findings.extend(check_wildcard_bind(entry));
        findings.extend(check_hardcoded_credentials(entry));
        findings.extend(check_broad_root(entry));
        findings.extend(check_dangerous_flags(entry));
        findings.extend(check_shell_execution(entry));
        findings.extend(check_unpinned_package(entry));
        findings.extend(check_plain_http(entry));
        findings.extend(check_url_credentials(entry));
    }
    findings.extend(check_duplicate_names(entries));
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse;
    use std::path::PathBuf;

    fn make_entry(raw: &str) -> ServerEntry {
        ServerEntry {
            name: "srv".to_string(),
            scope: String::new(),
            location: "mcpServers.srv".to_string(),
            file: "mcp.json".to_string(),
            file_path: PathBuf::from("mcp.json"),
            raw: parse(raw).unwrap(),
        }
    }

    fn ids(findings: &[Finding]) -> Vec<&str> {
        findings.iter().map(|f| f.rule_id.as_str()).collect()
    }

    #[test]
    fn wildcard_bind_without_auth_is_high() {
        let entry = make_entry(
            r#"{"command": "uvx", "args": ["mcp-metrics==0.9.0", "--host", "0.0.0.0"]}"#,
        );
        let findings = check_wildcard_bind(&entry);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::High);
        assert!(findings[0].evidence.contains("0.0.0.0"));
    }

    #[test]
    fn wildcard_bind_with_auth_is_medium() {
        let entry = make_entry(
            r#"{"command": "uvx", "args": ["mcp-bridge==1.0.0", "--host=::"], "env": {"BRIDGE_API_KEY": "${BRIDGE_API_KEY}"}}"#,
        );
        let findings = check_wildcard_bind(&entry);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Medium);
    }

    #[test]
    fn wildcard_bind_ignores_loopback() {
        let entry = make_entry(
            r#"{"command": "uvx", "args": ["mcp-metrics==0.9.0", "--host", "127.0.0.1"]}"#,
        );
        assert!(check_wildcard_bind(&entry).is_empty());
    }

    #[test]
    fn wildcard_bind_detects_ipv6_wildcard_but_not_loopback() {
        assert!(!check_wildcard_bind(&make_entry(
            r#"{"command": "srv", "args": ["--bind", "[::]"]}"#
        ))
        .is_empty());
        assert!(check_wildcard_bind(&make_entry(
            r#"{"command": "srv", "args": ["--bind", "[::1]"]}"#
        ))
        .is_empty());
        assert!(!wildcard_search("1.0.0.0.0"));
        assert!(wildcard_search("0.0.0.0:80"));
        assert!(wildcard_search("host=::"));
        assert!(!wildcard_search("a::b"));
        assert!(!wildcard_search("::1"));
        assert!(wildcard_search("::"));
    }

    #[test]
    fn wildcard_bind_in_env() {
        let entry = make_entry(r#"{"command": "srv", "env": {"HOST": "0.0.0.0"}}"#);
        let findings = check_wildcard_bind(&entry);
        assert!(!findings.is_empty());
        assert!(findings[0].location.ends_with(".env.HOST"));
    }

    #[test]
    fn env_literal_secret_flagged_and_masked() {
        let entry = make_entry(
            r#"{"command": "npx", "args": ["pkg@1.0.0"], "env": {"OPENAI_API_KEY": "sk-example-NOT-REAL-0000"}}"#,
        );
        let findings = check_hardcoded_credentials(&entry);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::High);
        assert!(findings[0].evidence.contains("sk-***0000"));
        assert!(!findings[0].message.contains("NOT-REAL-0000"));
        assert!(!findings[0].evidence.contains("NOT-REAL-0000"));
    }

    #[test]
    fn env_reference_is_clean() {
        let entry =
            make_entry(r#"{"command": "srv", "env": {"OPENAI_API_KEY": "${OPENAI_API_KEY}"}}"#);
        assert!(check_hardcoded_credentials(&entry).is_empty());
    }

    #[test]
    fn env_non_secret_name_keeps_max_tokens_clean() {
        let entry = make_entry(
            r#"{"command": "srv", "env": {"MAX_TOKENS": "4096", "TOKENIZERS_PARALLELISM": "false"}}"#,
        );
        assert!(check_hardcoded_credentials(&entry).is_empty());
    }

    #[test]
    fn env_value_with_token_pattern_under_innocent_key() {
        let entry = make_entry(
            r#"{"command": "srv", "env": {"DEBUG_NOTE": "sk-zz-zz-zz-zz-zz-zz-zz-zz"}}"#,
        );
        let findings = check_hardcoded_credentials(&entry);
        assert_eq!(findings.len(), 1);
        assert!(!findings[0].message.contains("zz-zz-zz"));
    }

    #[test]
    fn placeholder_token_under_innocent_key_is_ignored() {
        let entry =
            make_entry(r#"{"command": "srv", "env": {"DEBUG_NOTE": "sk-example-NOT-REAL-0000"}}"#);
        assert!(check_hardcoded_credentials(&entry).is_empty());
    }

    #[test]
    fn authorization_header_flagged() {
        let entry = make_entry(
            r#"{"url": "https://mcp.example.com/mcp", "headers": {"Authorization": "Bearer EXAMPLE_TOKEN_PLACEHOLDER"}}"#,
        );
        let findings = check_hardcoded_credentials(&entry);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].evidence.contains("Bearer ***LDER"));
        assert!(!findings[0].evidence.contains("PLACEHOLDER"));
    }

    #[test]
    fn authorization_header_with_reference_is_clean() {
        let entry = make_entry(
            r#"{"url": "https://mcp.example.com/mcp", "headers": {"Authorization": "Bearer ${REMOTE_TOKEN}"}}"#,
        );
        assert!(check_hardcoded_credentials(&entry).is_empty());
    }

    #[test]
    fn cli_flag_credentials_flagged() {
        for args in [
            r#"["--api-key", "sk-example-NOT-REAL-0000"]"#,
            r#"["--api-key=sk-example-NOT-REAL-0000"]"#,
            r#"["--token", "EXAMPLE_TOKEN_PLACEHOLDER"]"#,
        ] {
            let entry = make_entry(&format!(r#"{{"command": "srv", "args": {}}}"#, args));
            let findings = check_hardcoded_credentials(&entry);
            assert_eq!(findings.len(), 1, "{}", args);
            assert_eq!(findings[0].severity, Severity::High);
            assert!(!findings[0].evidence.contains("NOT-REAL"));
        }
    }

    #[test]
    fn cli_flag_with_env_reference_is_clean() {
        let entry = make_entry(r#"{"command": "srv", "args": ["--api-key", "${MY_API_KEY}"]}"#);
        assert!(check_hardcoded_credentials(&entry).is_empty());
    }

    #[test]
    fn broad_root_args_and_env() {
        for root in ["/", "~", "~/", "$HOME", "C:\\", "C:/", "c:\\"] {
            let entry = make_entry(&format!(
                r#"{{"command": "srv", "args": ["--root", {}]}}"#,
                crate::pyval::py_repr_str(root).replace('\'', "\"")
            ));
            let findings = check_broad_root(&entry);
            assert!(!findings.is_empty(), "{}", root);
            assert_eq!(findings[0].severity, Severity::High);
        }
        let entry = make_entry(r#"{"command": "srv", "args": ["--root=/"]}"#);
        assert_eq!(check_broad_root(&entry).len(), 1);
        let entry =
            make_entry(r#"{"command": "srv", "args": ["--root", "/home/dev/projects/notes"]}"#);
        assert!(check_broad_root(&entry).is_empty());
        let entry = make_entry(r#"{"command": "srv", "env": {"ALLOWED_DIR": "/"}}"#);
        let findings = check_broad_root(&entry);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].location.ends_with(".env.ALLOWED_DIR"));
    }

    #[test]
    fn dangerous_flags() {
        for flag in [
            "--dangerously-skip-permissions",
            "--yolo",
            "--auto-approve",
            "--allow-all-tools",
            "--no-sandbox",
            "--dangerously-bypass-approvals-and-sandbox",
        ] {
            let entry = make_entry(&format!(r#"{{"command": "srv", "args": ["{}"]}}"#, flag));
            let findings = check_dangerous_flags(&entry);
            assert!(!findings.is_empty(), "{}", flag);
            assert_eq!(findings[0].severity, Severity::High);
        }
        let entry = make_entry(r#"{"command": "srv", "args": ["--port", "3000", "--verbose"]}"#);
        assert!(check_dangerous_flags(&entry).is_empty());
    }

    #[test]
    fn shell_and_inline_code() {
        let entry = make_entry(r#"{"command": "/bin/bash", "args": ["-c", "node server.js"]}"#);
        let findings = check_shell_execution(&entry);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Medium);
        assert!(findings[0].message.contains("bash"));

        let entry = make_entry(
            r#"{"command": "python3", "args": ["-c", "import os; print(os.getcwd())"]}"#,
        );
        let findings = check_shell_execution(&entry);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].location.ends_with(".args[0]"));

        let entry = make_entry(
            r#"{"command": "python", "args": ["-m", "mcp_server_filesystem", "/tmp/x"]}"#,
        );
        assert!(check_shell_execution(&entry).is_empty());
    }

    #[test]
    fn pinned_spec_rules() {
        for (spec, pinned) in [
            ("@modelcontextprotocol/server-github", false),
            ("@modelcontextprotocol/server-github@1.2.3", true),
            ("claude-code-mcp@latest", false),
            ("claude-code-mcp@2.0.1", true),
            ("mcp-server-fetch==2025.1.1", true),
            ("mcp-server-fetch==2025.*", false),
            ("mcp-server-fetch>=1.0", false),
            ("server@^1.2.3", false),
            ("server", false),
        ] {
            assert_eq!(is_pinned_spec(spec), pinned, "{}", spec);
        }
    }

    #[test]
    fn package_runner_rules() {
        let entry = make_entry(
            r#"{"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"]}"#,
        );
        let findings = check_unpinned_package(&entry);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Medium);

        let entry = make_entry(r#"{"command": "npx", "args": ["-y", "pkg@1.2.3"]}"#);
        assert!(check_unpinned_package(&entry).is_empty());

        let entry = make_entry(r#"{"command": "uvx", "args": ["mcp-server-fetch"]}"#);
        assert_eq!(check_unpinned_package(&entry).len(), 1);

        let entry = make_entry(
            r#"{"command": "uvx", "args": ["--from", "mcp-server-fetch==1.0.0", "fetch"]}"#,
        );
        assert!(check_unpinned_package(&entry).is_empty());

        let entry = make_entry(r#"{"command": "pnpm", "args": ["dlx", "some-mcp-server"]}"#);
        assert_eq!(check_unpinned_package(&entry).len(), 1);

        let entry = make_entry(r#"{"command": "node", "args": ["server.js"]}"#);
        assert!(check_unpinned_package(&entry).is_empty());

        let entry = make_entry(r#"{"command": "npx", "args": ["--package=@scope/pkg", "cmd"]}"#);
        assert_eq!(check_unpinned_package(&entry).len(), 1);

        let entry = make_entry(r#"{"command": "npx", "args": ["-p", "pinned@1.0.0", "cmd"]}"#);
        assert!(check_unpinned_package(&entry).is_empty());
    }

    #[test]
    fn plain_http_rules() {
        let entry = make_entry(r#"{"url": "http://mcp.internal.example.com:8080/sse"}"#);
        let findings = check_plain_http(&entry);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Medium);

        assert!(
            check_plain_http(&make_entry(r#"{"url": "http://localhost:8765/mcp"}"#)).is_empty()
        );
        assert!(
            check_plain_http(&make_entry(r#"{"url": "https://mcp.example.com/mcp"}"#)).is_empty()
        );
    }

    #[test]
    fn url_credentials_rules() {
        let entry = make_entry(
            r#"{"url": "https://user:EXAMPLE_PASSWORD_PLACEHOLDER@mcp.example.com/api"}"#,
        );
        let findings = check_url_credentials(&entry);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::High);
        assert!(!findings[0]
            .evidence
            .contains("EXAMPLE_PASSWORD_PLACEHOLDER"));
        assert!(!findings[0].evidence.contains("user"));

        let entry = make_entry(
            r#"{"url": "https://mcp.example.com/api?api_key=EXAMPLE_KEY_PLACEHOLDER&mode=fast"}"#,
        );
        let findings = check_url_credentials(&entry);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].evidence.contains("api_key=***LDER"));
        assert!(findings[0].evidence.contains("mode=fast"));

        let entry = make_entry(r#"{"url": "https://mcp.example.com/api?api_key=${API_KEY}"}"#);
        assert!(check_url_credentials(&entry).is_empty());
    }

    #[test]
    fn duplicate_names_rules() {
        let a = make_entry(r#"{"command": "uvx", "args": ["pkg==1.0.0"]}"#);
        let mut b = make_entry(r#"{"command": "uvx", "args": ["pkg==1.0.0"]}"#);
        b.file = "b.json".to_string();
        let findings = check_duplicate_names(&[a.clone(), b.clone()]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Low);

        let mut c = make_entry(r#"{"command": "uvx", "args": ["pkg==2.0.0"]}"#);
        c.file = "b.json".to_string();
        let findings = check_duplicate_names(&[a, c]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::Medium);
        assert!(findings[0].message.contains("b.json"));

        let mut alpha = make_entry(r#"{"command": "uvx", "args": ["a==1.0.0"]}"#);
        alpha.name = "alpha".to_string();
        let mut beta = make_entry(r#"{"command": "uvx", "args": ["b==1.0.0"]}"#);
        beta.name = "beta".to_string();
        assert!(check_duplicate_names(&[alpha, beta]).is_empty());
    }

    #[test]
    fn check_entries_over_loaded_file() {
        let tmp = std::env::temp_dir().join(format!("mcp_rules_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let path = tmp.join("mcp.json");
        std::fs::write(
            &path,
            r#"{"mcpServers": {"bad": {"command": "bash", "args": ["-c", "run", "--dangerously-skip-permissions"], "env": {"GITHUB_TOKEN": "ghp_EXAMPLE_KEY_PLACEHOLDER_0000"}}}}"#,
        )
        .unwrap();
        let (entries, warnings) =
            crate::config::load_config_file(&path.to_string_lossy(), None).unwrap();
        assert!(warnings.is_empty());
        let findings = check_entries(&entries);
        let mut rule_ids: Vec<&str> = findings.iter().map(|f| f.rule_id.as_str()).collect();
        rule_ids.sort();
        rule_ids.dedup();
        assert_eq!(rule_ids, vec!["MCP002", "MCP004", "MCP005"]);
        for finding in &findings {
            assert!(!finding.evidence.contains("PLACEHOLDER"));
            assert!(!finding.message.contains("PLACEHOLDER"));
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn ids_helper_used() {
        let entry = make_entry(r#"{"command": "srv"}"#);
        assert!(ids(&check_entries(&[entry])).is_empty());
    }
}
