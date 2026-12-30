//! Secret detection helpers and masking (port of `masking.py`).
//!
//! Every secret-like value that reaches a report must pass through this module
//! first. Full secret values are never emitted: only a short prefix (for known
//! token families) and the last four characters are kept.

use std::sync::LazyLock;

use regex::Regex;

use crate::pyval::{py_len_chars, py_strip, py_strip_char, py_tail_chars};

// Longest prefixes first so ``sk-ant-`` wins over ``sk-``.
pub const TOKEN_PREFIXES: &[&str] = &[
    "sk-ant-",
    "sk-proj-",
    "sk-",
    "github_pat_",
    "ghp_",
    "gho_",
    "ghs_",
    "ghu_",
    "ghr_",
    "glpat-",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxr-",
    "xoxs-",
    "AKIA",
    "AIza",
    "ya29.",
];

/// Python `\s` also covers the four ASCII separator controls (U+001C–U+001F).
const WS: &str = r"[\s\x1c-\x1f]";

pub struct SecretPattern {
    pub label: &'static str,
    pub regex: Regex,
}

static SECRET_PATTERNS: LazyLock<Vec<SecretPattern>> = LazyLock::new(|| {
    let specs: [(&str, String); 10] = [
        (
            "OpenAI/Anthropic-style key",
            r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_\-]{16,}".to_string(),
        ),
        (
            "GitHub token",
            r"\b(?:ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9]{20,}".to_string(),
        ),
        (
            "GitHub fine-grained token",
            r"\bgithub_pat_[A-Za-z0-9_]{20,}".to_string(),
        ),
        ("GitLab token", r"\bglpat-[A-Za-z0-9_\-]{16,}".to_string()),
        (
            "Slack token",
            r"\bxox[abprs]-[A-Za-z0-9\-]{10,}".to_string(),
        ),
        ("AWS access key id", r"\bAKIA[0-9A-Z]{16}\b".to_string()),
        ("Google API key", r"\bAIza[0-9A-Za-z_\-]{30,}".to_string()),
        (
            "Google OAuth token",
            r"\bya29\.[A-Za-z0-9_\-]{16,}".to_string(),
        ),
        (
            "Bearer token",
            format!(r"\bBearer{WS}+[A-Za-z0-9._\-]{{8,}}"),
        ),
        (
            "private key block",
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----".to_string(),
        ),
    ];
    specs
        .into_iter()
        .map(|(label, pattern)| {
            let regex = if label == "Bearer token" {
                Regex::new(&format!("(?i){}", pattern)).expect("valid bearer regex")
            } else {
                Regex::new(&pattern).expect("valid secret regex")
            };
            SecretPattern { label, regex }
        })
        .collect()
});

static PLACEHOLDER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:YOUR[_\-]|PLACEHOLDER|NOT[_\-]?A?[_\-]?REAL|EXAMPLE|CHANGEME|CHANGE[_\-]?ME|REDACTED|\*\*\*|\{\{|\$\{|<[A-Za-z_]+>|\bXXXX+\b|\bDUMMY\b|\bFAKE\b|INSERT[_\-]|REPLACE[_\-]?ME|TODO)",
    )
    .expect("valid placeholder regex")
});

static ENV_REFERENCE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*|env:[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|\{\{[^}]+\}\}|<[A-Za-z_][A-Za-z0-9_]*>)$",
    )
    .expect("valid env reference regex")
});

static BEARER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(r"(?i)^(Bearer|Basic|Token){WS}+(.+)$")).expect("valid scheme regex")
});

/// Return true when a value is clearly a placeholder, not a live secret.
pub fn is_placeholder(value: &str) -> bool {
    PLACEHOLDER_RE.is_match(value)
}

/// Return true when a value points at another env var instead of a literal.
pub fn is_env_reference(value: &str) -> bool {
    ENV_REFERENCE_RE.is_match(py_strip(value))
}

/// Like `is_env_reference`, also accepting ``Bearer ${TOKEN}`` style values.
pub fn is_reference_value(value: &str) -> bool {
    let v = py_strip(value);
    if is_env_reference(v) {
        return true;
    }
    if let Some(caps) = BEARER_RE.captures(v) {
        if let Some(inner) = caps.get(2) {
            if is_env_reference(inner.as_str()) {
                return true;
            }
        }
    }
    false
}

/// Mask a single secret-ish value, keeping only a family prefix and last 4 chars.
pub fn mask_secret(value: &str) -> String {
    let v = py_strip(value);
    let v = py_strip_char(v, '"');
    let v = py_strip_char(v, '\'');
    if v.is_empty() {
        return String::new();
    }
    let vlen = py_len_chars(v);
    for prefix in TOKEN_PREFIXES {
        if let Some(rest) = v.strip_prefix(prefix) {
            let _ = rest;
            if vlen >= py_len_chars(prefix) + 8 {
                return format!("{}***{}", prefix, py_tail_chars(v, 4));
            }
            return format!("{}***", prefix);
        }
    }
    if vlen >= 8 {
        return format!("***{}", py_tail_chars(v, 4));
    }
    "***".to_string()
}

/// Mask a config value: Bearer headers keep their scheme, others use mask_secret.
pub fn mask_value(value: &str) -> String {
    let v = py_strip(value);
    if let Some(caps) = BEARER_RE.captures(v) {
        let scheme = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let inner = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        if is_env_reference(inner) {
            return format!("{} {}", scheme, inner);
        }
        return format!("{} {}", scheme, mask_secret(inner));
    }
    mask_secret(v)
}

/// Replace any secret-like substrings inside free text with masked forms.
pub fn mask_text(text: &str) -> String {
    if text.is_empty() {
        return text.to_string();
    }
    let mut out = text.to_string();
    for pattern in SECRET_PATTERNS.iter() {
        out = pattern
            .regex
            .replace_all(&out, |caps: &regex::Captures| {
                let token = caps.get(0).map(|m| m.as_str()).unwrap_or("");
                if token.starts_with("-----BEGIN") {
                    token.to_string()
                } else {
                    mask_value(token)
                }
            })
            .into_owned();
    }
    out
}

/// Return (label, matched token) pairs found in text.
pub fn find_secret_tokens(text: &str) -> Vec<(String, String)> {
    let mut found = Vec::new();
    if text.is_empty() {
        return found;
    }
    for pattern in SECRET_PATTERNS.iter() {
        for m in pattern.regex.find_iter(text) {
            found.push((pattern.label.to_string(), m.as_str().to_string()));
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_secret_keeps_family_prefix_and_last_four() {
        assert_eq!(mask_secret("sk-example-NOT-REAL-0000"), "sk-***0000");
        assert_eq!(
            mask_secret("ghp_EXAMPLE_KEY_PLACEHOLDER_0000"),
            "ghp_***0000"
        );
        assert_eq!(mask_secret("xoxb-1111-2222-3333-abcd"), "xoxb-***abcd");
        assert_eq!(mask_secret("plainsecretvalue9876"), "***9876");
        assert_eq!(
            mask_secret("sk-ant-zz-zz-zz-zz-zz-zz-zz-zz-0001"),
            "sk-ant-***0001"
        );
    }

    #[test]
    fn mask_secret_short_values() {
        assert_eq!(mask_secret("abc"), "***");
        assert_eq!(mask_secret(""), "");
        assert_eq!(mask_secret("sk-1234"), "sk-***");
        assert_eq!(mask_secret("  \"sk-1234\"  "), "sk-***");
    }

    #[test]
    fn mask_value_handles_bearer() {
        assert_eq!(
            mask_value("Bearer EXAMPLE_TOKEN_PLACEHOLDER"),
            "Bearer ***LDER"
        );
        assert_eq!(
            mask_value("Bearer ${GITHUB_TOKEN}"),
            "Bearer ${GITHUB_TOKEN}"
        );
        assert_eq!(mask_value("Basic dXNlcjpwYXNz"), "Basic ***YXNz");
        assert_eq!(
            mask_value("bearer EXAMPLE_TOKEN_PLACEHOLDER"),
            "bearer ***LDER"
        );
    }

    #[test]
    fn mask_text_masks_embedded_tokens() {
        let fake_openai = format!("sk-{}", ["zz-"; 8].concat());
        let fake_github = format!("ghp_{}", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4");
        let text = format!("token leaked: {} and {}", fake_openai, fake_github);
        let masked = mask_text(&text);
        assert!(!masked.contains(&fake_openai));
        assert!(!masked.contains(&fake_github));
        assert!(!masked.contains("A1b2C3d4E5f6G7h8"));
        assert!(masked.starts_with("token leaked: sk-***"));
        assert!(masked.ends_with("ghp_***M3n4"));
    }

    #[test]
    fn private_key_block_is_kept_intact_by_mask_text() {
        let text = "-----BEGIN RSA PRIVATE KEY----- abc";
        assert_eq!(mask_text(text), text);
    }

    #[test]
    fn find_secret_tokens_labels() {
        let found = find_secret_tokens("Authorization: Bearer abcdefgh12345678");
        assert!(found
            .iter()
            .any(|(label, token)| label == "Bearer token" && token == "Bearer abcdefgh12345678"));
    }

    #[test]
    fn placeholder_and_reference_detection() {
        assert!(is_placeholder("sk-example-NOT-REAL-0000"));
        assert!(is_placeholder("YOUR_API_KEY_HERE"));
        assert!(!is_placeholder(&format!("sk-{}", ["zz-"; 8].concat())));
        assert!(is_env_reference("${OPENAI_API_KEY}"));
        assert!(is_env_reference("$OPENAI_API_KEY"));
        assert!(is_env_reference("env:GITHUB_TOKEN"));
        assert!(is_env_reference("<API_KEY>"));
        assert!(is_env_reference("%MY_VAR%"));
        assert!(is_env_reference("{{ SECRET }}"));
        assert!(!is_env_reference("sk-example-NOT-REAL-0000"));
        assert!(is_reference_value("Bearer ${TOKEN}"));
        assert!(!is_reference_value("Bearer EXAMPLE_TOKEN"));
    }
}
