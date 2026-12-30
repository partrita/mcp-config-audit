//! Python value semantics on top of `JsonValue`: `str()`, `repr()`, truthiness,
//! `str.strip()`, and the frozen comparable representation used to detect
//! conflicting duplicate server entries.

use crate::json::{py_float_repr, JsonValue};
use crate::printable_table::PRINTABLE;

/// CPython `str.isspace()` (White_Space plus the four ASCII separator controls).
pub fn py_isspace(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// Python `text.strip()`.
pub fn py_strip(text: &str) -> &str {
    text.trim_matches(py_isspace)
}

/// Python `text.strip(ch)` for a single quote character.
pub fn py_strip_char(text: &str, ch: char) -> &str {
    text.trim_matches(ch)
}

/// Python truthiness of a JSON value (`bool(value)`).
pub fn py_truthy(value: &JsonValue) -> bool {
    match value {
        JsonValue::Null => false,
        JsonValue::Bool(b) => *b,
        JsonValue::Int(i) => *i != 0,
        JsonValue::BigInt(digits) => digits != "0" && !digits.is_empty(),
        JsonValue::Float(f) => *f != 0.0,
        JsonValue::Str(s) => !s.is_empty(),
        JsonValue::Array(items) => !items.is_empty(),
        JsonValue::Object(entries) => !entries.is_empty(),
    }
}

/// Python `str(float)` (finite values share `repr`).
pub fn py_float_str(value: f64) -> String {
    if value.is_nan() {
        return "nan".to_string();
    }
    if value.is_infinite() {
        return if value > 0.0 {
            "inf".to_string()
        } else {
            "-inf".to_string()
        };
    }
    py_float_repr(value)
}

fn is_printable_py(c: char) -> bool {
    let cp = c as u32;
    PRINTABLE
        .binary_search_by(|&(lo, hi)| {
            if cp < lo {
                std::cmp::Ordering::Greater
            } else if cp > hi {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

/// Python `repr(text)` for a `str`.
pub fn py_repr_str(text: &str) -> String {
    let quote = if text.contains('\'') && !text.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::new();
    out.push(quote);
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if is_printable_py(c) => out.push(c),
            c => {
                let code = c as u32;
                if code <= 0xFF {
                    out.push_str(&format!("\\x{:02x}", code));
                } else if code <= 0xFFFF {
                    out.push_str(&format!("\\u{:04x}", code));
                } else {
                    out.push_str(&format!("\\U{:08x}", code));
                }
            }
        }
    }
    out.push(quote);
    out
}

/// Python `str(value)` for a JSON value.
pub fn py_str(value: &JsonValue) -> String {
    match value {
        JsonValue::Null => "None".to_string(),
        JsonValue::Bool(b) => if *b { "True" } else { "False" }.to_string(),
        JsonValue::Int(i) => i.to_string(),
        JsonValue::BigInt(digits) => digits.clone(),
        JsonValue::Float(f) => py_float_str(*f),
        JsonValue::Str(s) => s.clone(),
        JsonValue::Array(_) | JsonValue::Object(_) => py_repr(value),
    }
}

/// Python `repr(value)` for a JSON value.
pub fn py_repr(value: &JsonValue) -> String {
    match value {
        JsonValue::Null => "None".to_string(),
        JsonValue::Bool(b) => if *b { "True" } else { "False" }.to_string(),
        JsonValue::Int(i) => i.to_string(),
        JsonValue::BigInt(digits) => digits.clone(),
        JsonValue::Float(f) => py_float_str(*f),
        JsonValue::Str(s) => py_repr_str(s),
        JsonValue::Array(items) => {
            let parts: Vec<String> = items.iter().map(py_repr).collect();
            format!("[{}]", parts.join(", "))
        }
        JsonValue::Object(entries) => {
            let parts: Vec<String> = entries
                .iter()
                .map(|(k, v)| format!("{}: {}", py_repr_str(k), py_repr(v)))
                .collect();
            format!("{{{}}}", parts.join(", "))
        }
    }
}

/// The `frozen(value)` tuple representation used by `ServerEntry.canonical()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frozen {
    Str(String),
    Tuple(Vec<Frozen>),
}

pub fn frozen(value: &JsonValue) -> Frozen {
    match value {
        JsonValue::Object(entries) => {
            let mut parts: Vec<(String, Frozen)> = entries
                .iter()
                .map(|(k, v)| (k.clone(), frozen(v)))
                .collect();
            parts.sort_by(|a, b| a.0.cmp(&b.0));
            Frozen::Tuple(
                parts
                    .into_iter()
                    .map(|(k, v)| Frozen::Tuple(vec![Frozen::Str(k), v]))
                    .collect(),
            )
        }
        JsonValue::Array(items) => Frozen::Tuple(items.iter().map(frozen).collect()),
        other => Frozen::Str(py_str(other)),
    }
}

/// Python `value[:limit]` on code points.
pub fn py_slice_chars(text: &str, limit: usize) -> String {
    text.chars().take(limit).collect()
}

/// Python `len(text)` (code points).
pub fn py_len_chars(text: &str) -> usize {
    text.chars().count()
}

/// Python `text[-n:]` on code points.
pub fn py_tail_chars(text: &str, n: usize) -> String {
    let chars: Vec<char> = text.chars().collect();
    let start = chars.len().saturating_sub(n);
    chars[start..].iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse;

    #[test]
    fn strip_matches_python_whitespace() {
        assert_eq!(py_strip("  a b \n\t"), "a b");
        assert_eq!(py_strip("\u{1c}x\u{1f}"), "x");
        assert_eq!(py_strip(""), "");
    }

    #[test]
    fn truthiness_matches_python() {
        assert!(!py_truthy(&JsonValue::Null));
        assert!(!py_truthy(&JsonValue::Bool(false)));
        assert!(py_truthy(&JsonValue::Bool(true)));
        assert!(!py_truthy(&JsonValue::Int(0)));
        assert!(py_truthy(&JsonValue::Int(-1)));
        assert!(!py_truthy(&JsonValue::Float(0.0)));
        assert!(py_truthy(&JsonValue::Float(f64::NAN)));
        assert!(!py_truthy(&JsonValue::str("")));
        assert!(py_truthy(&JsonValue::str("x")));
        assert!(!py_truthy(&parse("[]").unwrap()));
        assert!(!py_truthy(&parse("{}").unwrap()));
        assert!(py_truthy(&parse("[0]").unwrap()));
    }

    #[test]
    fn str_and_repr_match_python() {
        assert_eq!(py_str(&JsonValue::Null), "None");
        assert_eq!(py_str(&JsonValue::Bool(true)), "True");
        assert_eq!(py_str(&JsonValue::Float(1.0)), "1.0");
        assert_eq!(py_str(&parse("1e3").unwrap()), "1000.0");
        assert_eq!(py_str(&JsonValue::str("abc")), "abc");
        assert_eq!(
            py_str(&parse("{\"a\": [1, \"b\", true]}").unwrap()),
            "{'a': [1, 'b', True]}"
        );
        assert_eq!(py_str(&parse("NaN").unwrap()), "nan");
        assert_eq!(py_str(&parse("Infinity").unwrap()), "inf");
    }

    #[test]
    fn frozen_orders_keys_and_preserves_structure() {
        let a = parse("{\"b\": 1, \"a\": {\"y\": 2, \"x\": 3}}").unwrap();
        let b = parse("{\"a\": {\"x\": 3, \"y\": 2}, \"b\": 1}").unwrap();
        assert_eq!(frozen(&a), frozen(&b));
        let c = parse("{\"a\": {\"x\": 3, \"y\": 4}, \"b\": 1}").unwrap();
        assert_ne!(frozen(&a), frozen(&c));
        let d = parse("{\"x\": 1, \"y\": 2}").unwrap();
        let e = parse("{\"a\": 1, \"b\": 2}").unwrap();
        assert_ne!(frozen(&d), frozen(&e));
        assert_eq!(
            frozen(&parse("[1, \"1\"]").unwrap()),
            Frozen::Tuple(vec![Frozen::Str("1".into()), Frozen::Str("1".into())])
        );
    }

    #[test]
    fn char_slicing() {
        assert_eq!(py_slice_chars("héllo", 2), "hé");
        assert_eq!(py_tail_chars("héllo", 2), "lo");
        assert_eq!(py_len_chars("héllo"), 5);
        assert_eq!(py_tail_chars("ab", 5), "ab");
    }
}
