//! Port of the parts of CPython 3.12 `urllib.parse` used by the URL rules:
//! `urlparse`, `SplitResult.hostname/port/username/password`, `parse_qsl` and
//! `unquote_plus`.

const USES_PARAMS: &[&str] = &[
    "", "ftp", "hdl", "prospero", "http", "imap", "https", "shttp", "rtsp", "rtsps", "rtspu",
    "sip", "sips", "mms", "sftp", "tel",
];

const SCHEME_CHARS: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+-.";

fn is_c0_or_space(c: char) -> bool {
    (c as u32) <= 0x20
}

fn is_scheme_char(c: char) -> bool {
    c.is_ascii() && SCHEME_CHARS.contains(c)
}

#[derive(Debug, Clone, Default)]
pub struct ParseResult {
    pub scheme: String,
    pub netloc: String,
    pub path: String,
    pub params: String,
    pub query: String,
    pub fragment: String,
}

impl ParseResult {
    fn hostinfo(&self) -> (String, Option<String>) {
        // netloc.rpartition('@')[2]
        let hostinfo = match self.netloc.rsplit_once('@') {
            Some((_, after)) => after,
            None => self.netloc.as_str(),
        };
        let (hostname, port) = if let Some((before, after)) = hostinfo.split_once('[') {
            let _ = before;
            // bracketed.partition(']')
            let (host, port_rest) = match after.split_once(']') {
                Some((h, r)) => (h, r),
                None => (after, ""),
            };
            let port = match port_rest.split_once(':') {
                Some((_, p)) => p,
                None => "",
            };
            (host.to_string(), port.to_string())
        } else {
            match hostinfo.split_once(':') {
                Some((h, p)) => (h.to_string(), p.to_string()),
                None => (hostinfo.to_string(), String::new()),
            }
        };
        if port.is_empty() {
            (hostname, None)
        } else {
            (hostname, Some(port))
        }
    }

    pub fn hostname(&self) -> Option<String> {
        let (hostname, _) = self.hostinfo();
        if hostname.is_empty() {
            return None;
        }
        // Scoped IPv6 address may have zone info, which must not be lowercased.
        if let Some((h, zone)) = hostname.split_once('%') {
            return Some(format!("{}%{}", h.to_lowercase(), zone));
        }
        Some(hostname.to_lowercase())
    }

    pub fn port(&self) -> Result<Option<u32>, String> {
        let (_, port) = self.hostinfo();
        let Some(port) = port else {
            return Ok(None);
        };
        if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
            let value: u64 = port.parse().unwrap_or(u64::MAX);
            if value > 65535 {
                return Err("Port out of range 0-65535".to_string());
            }
            Ok(Some(value as u32))
        } else {
            Err(format!(
                "Port could not be cast to integer value as {}",
                crate::pyval::py_repr_str(&port)
            ))
        }
    }

    pub fn userinfo(&self) -> (Option<String>, Option<String>) {
        let (userinfo, have_info) = match self.netloc.rsplit_once('@') {
            Some((before, _)) => (before, true),
            None => ("", false),
        };
        if have_info {
            let (username, password) = match userinfo.split_once(':') {
                Some((u, p)) => (u.to_string(), Some(p.to_string())),
                None => (userinfo.to_string(), None),
            };
            (Some(username), password)
        } else {
            (None, None)
        }
    }

    pub fn username(&self) -> Option<String> {
        self.userinfo().0
    }

    pub fn password(&self) -> Option<String> {
        self.userinfo().1
    }
}

fn splitnetloc(url: &str, start: usize) -> (String, String) {
    let bytes = url.as_bytes();
    let mut delim = url.len();
    for &c in b"/?#" {
        if let Some(pos) = bytes[start..].iter().position(|&b| b == c) {
            delim = delim.min(start + pos);
        }
    }
    (url[start..delim].to_string(), url[delim..].to_string())
}

fn has_open_bracket_imbalance(netloc: &str) -> bool {
    let open = netloc.contains('[');
    let close = netloc.contains(']');
    (open && !close) || (close && !open)
}

fn check_bracketed_host(hostname: &str) -> Result<(), String> {
    if let Some(rest) = hostname.strip_prefix('v') {
        // \Av[a-fA-F0-9]+\..+\Z
        let Some((hex_part, dot_part)) = rest.split_once('.') else {
            return Err("IPvFuture address is invalid".to_string());
        };
        if hex_part.is_empty()
            || !hex_part.bytes().all(|b| b.is_ascii_hexdigit())
            || dot_part.is_empty()
        {
            return Err("IPvFuture address is invalid".to_string());
        }
        return Ok(());
    }
    if is_ipv4(hostname) {
        return Err("An IPv4 address cannot be in brackets".to_string());
    }
    if is_ipv6(hostname) {
        Ok(())
    } else {
        Err(format!(
            "'{}' does not appear to be an IPv4 or IPv6 address",
            hostname
        ))
    }
}

fn is_ipv4(text: &str) -> bool {
    let parts: Vec<&str> = text.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|p| {
            let p = *p;
            !p.is_empty()
                && p.len() <= 3
                && p.bytes().all(|b| b.is_ascii_digit())
                && (p == "0" || !p.starts_with('0'))
                && (p.len() < 3 || p <= "255")
        })
}

fn is_ipv6(text: &str) -> bool {
    // Strip an optional scope id: `addr%scope`
    let addr = match text.split_once('%') {
        Some((a, zone)) => {
            if zone.is_empty() {
                return false;
            }
            a
        }
        None => text,
    };
    if addr.is_empty() || !addr.contains(':') {
        return false;
    }
    let (head, tail, has_double) = if let Some((h, t)) = addr.split_once("::") {
        if t.contains("::") {
            return false;
        }
        (h, t, true)
    } else {
        (addr, "", false)
    };
    let parse_groups = |part: &str| -> Option<usize> {
        if part.is_empty() {
            return Some(0);
        }
        let mut groups = 0usize;
        for g in part.split(':') {
            if g.is_empty() {
                return None;
            }
            if g.contains('.') {
                // Embedded IPv4 counts as two groups and must be last.
                if !is_ipv4(g) {
                    return None;
                }
                groups += 2;
            } else {
                if g.len() > 4 || !g.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return None;
                }
                groups += 1;
            }
        }
        Some(groups)
    };
    let head_groups = match parse_groups(head) {
        Some(n) => n,
        None => return false,
    };
    let tail_groups = match parse_groups(tail) {
        Some(n) => n,
        None => return false,
    };
    if has_double {
        head_groups + tail_groups < 8
    } else {
        head_groups == 8
    }
}

fn check_bracketed_netloc(netloc: &str) -> Result<(), String> {
    let hostname_and_port = match netloc.rsplit_once('@') {
        Some((_, after)) => after,
        None => netloc,
    };
    let (hostname, port) =
        if let Some((before_bracket, bracketed)) = hostname_and_port.split_once('[') {
            if !before_bracket.is_empty() {
                return Err("Invalid IPv6 URL".to_string());
            }
            let (host, port) = match bracketed.split_once(']') {
                Some((h, p)) => (h, p),
                None => (bracketed, ""),
            };
            if !port.is_empty() && !port.starts_with(':') {
                return Err("Invalid IPv6 URL".to_string());
            }
            (host, port)
        } else {
            match hostname_and_port.split_once(':') {
                Some((h, p)) => (h, p),
                None => (hostname_and_port, ""),
            }
        };
    let _ = port;
    check_bracketed_host(hostname)
}

/// `urllib.parse.urlsplit` (allow_fragments=True).
pub fn urlsplit(raw_url: &str) -> Result<ParseResult, String> {
    let mut url: String = raw_url
        .trim_start_matches(is_c0_or_space)
        .replace(['\t', '\r', '\n'], "");
    let mut scheme = String::new();
    let mut netloc = String::new();
    let mut query = String::new();
    let mut fragment = String::new();

    if let Some(i) = url.find(':') {
        if i > 0 {
            let first = url.chars().next().unwrap_or('\0');
            if first.is_ascii() && first.is_ascii_alphabetic() {
                let candidate = &url[..i];
                if candidate.chars().all(is_scheme_char) {
                    scheme = candidate.to_lowercase();
                    url = url[i + 1..].to_string();
                }
            }
        }
    }
    if url.starts_with("//") {
        let (nl, rest) = splitnetloc(&url, 2);
        netloc = nl;
        url = rest;
        if has_open_bracket_imbalance(&netloc) {
            return Err("Invalid IPv6 URL".to_string());
        }
        if netloc.contains('[') && netloc.contains(']') {
            check_bracketed_netloc(&netloc)?;
        }
    }
    if let Some((before, after)) = url.split_once('#') {
        let before = before.to_string();
        let after = after.to_string();
        url = before;
        fragment = after;
    }
    if let Some((before, after)) = url.split_once('?') {
        let before = before.to_string();
        let after = after.to_string();
        url = before;
        query = after;
    }
    // _checknetloc: only relevant for non-ASCII netlocs under NFKC normalization.
    Ok(ParseResult {
        scheme,
        netloc,
        path: url,
        params: String::new(),
        query,
        fragment,
    })
}

/// `urllib.parse.urlparse` (splits `;params` for schemes that use params).
pub fn urlparse(raw_url: &str) -> Result<ParseResult, String> {
    let mut result = urlsplit(raw_url)?;
    if USES_PARAMS.contains(&result.scheme.as_str()) && result.path.contains(';') {
        let path = result.path.clone();
        let (new_path, params) = if let Some(slash) = path.rfind('/') {
            match path[slash..].find(';') {
                Some(rel) => {
                    let i = slash + rel;
                    (path[..i].to_string(), path[i + 1..].to_string())
                }
                None => (path.clone(), String::new()),
            }
        } else {
            match path.find(';') {
                Some(i) => (path[..i].to_string(), path[i + 1..].to_string()),
                None => (path.clone(), String::new()),
            }
        };
        result.path = new_path;
        result.params = params;
    }
    Ok(result)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn unquote_impl(data: &[u8]) -> Vec<u8> {
    if data.is_empty() {
        return Vec::new();
    }
    let mut bits = data.split(|&b| b == b'%');
    let first = bits.next().unwrap_or(&[]);
    let rest: Vec<&[u8]> = bits.collect();
    if rest.is_empty() {
        return first.to_vec();
    }
    let mut res = first.to_vec();
    for item in rest {
        if item.len() >= 2 {
            if let (Some(hi), Some(lo)) = (hex_val(item[0]), hex_val(item[1])) {
                res.push((hi << 4) | lo);
                res.extend_from_slice(&item[2..]);
                continue;
            }
        }
        res.push(b'%');
        res.extend_from_slice(item);
    }
    res
}

/// `urllib.parse.unquote` (UTF-8, errors='replace').
pub fn unquote(text: &str) -> String {
    if !text.contains('%') {
        return text.to_string();
    }
    // Python splits into ASCII runs and non-ASCII runs; only ASCII runs are percent-decoded.
    let mut out = String::new();
    let mut chunk = String::new();
    let mut ascii_run = String::new();
    let flush_ascii = |run: &mut String, out: &mut String| {
        if !run.is_empty() {
            let decoded = unquote_impl(run.as_bytes());
            out.push_str(&String::from_utf8_lossy(&decoded));
            run.clear();
        }
    };
    for ch in text.chars() {
        if ch.is_ascii() {
            flush_other(&mut chunk, &mut out);
            ascii_run.push(ch);
        } else {
            flush_ascii(&mut ascii_run, &mut out);
            chunk.push(ch);
        }
    }
    flush_ascii(&mut ascii_run, &mut out);
    flush_other(&mut chunk, &mut out);
    out
}

fn flush_other(chunk: &mut String, out: &mut String) {
    if !chunk.is_empty() {
        out.push_str(chunk);
        chunk.clear();
    }
}

/// `urllib.parse.unquote_plus`.
pub fn unquote_plus(text: &str) -> String {
    unquote(&text.replace('+', " "))
}

/// `urllib.parse.parse_qsl(qs, keep_blank_values=True)`.
pub fn parse_qsl_keep_blank(qs: &str) -> Vec<(String, String)> {
    let mut result = Vec::new();
    if qs.is_empty() {
        return result;
    }
    for name_value in qs.split('&') {
        if name_value.is_empty() {
            continue;
        }
        let (name, value) = match name_value.split_once('=') {
            Some((n, v)) => (n, v),
            None => (name_value, ""),
        };
        result.push((unquote_plus(name), unquote_plus(value)));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_basic_urls_like_python() {
        let p = urlparse("http://host:8080/a;b?x=1&y=").unwrap();
        assert_eq!(p.scheme, "http");
        assert_eq!(p.netloc, "host:8080");
        assert_eq!(p.path, "/a");
        assert_eq!(p.params, "b");
        assert_eq!(p.query, "x=1&y=");
        assert_eq!(p.hostname().as_deref(), Some("host"));
        assert_eq!(p.port().unwrap(), Some(8080));

        let p = urlparse("https://user:pass@h/p?q=%zz&a=%2B+b").unwrap();
        assert_eq!(p.hostname().as_deref(), Some("h"));
        assert_eq!(p.username().as_deref(), Some("user"));
        assert_eq!(p.password().as_deref(), Some("pass"));
        assert_eq!(p.port().unwrap(), None);
        assert_eq!(p.path, "/p");

        let p = urlparse("http://[::1]:80/x").unwrap();
        assert_eq!(p.hostname().as_deref(), Some("::1"));
        assert_eq!(p.port().unwrap(), Some(80));

        let p = urlparse("mailto:x@y").unwrap();
        assert_eq!(p.scheme, "mailto");
        assert_eq!(p.netloc, "");
        assert_eq!(p.path, "x@y");
        assert_eq!(p.hostname(), None);

        let p = urlparse("https://mcp.example.com/api?api_key=K&mode=fast").unwrap();
        assert_eq!(p.path, "/api");
        assert_eq!(p.query, "api_key=K&mode=fast");
    }

    #[test]
    fn rejects_invalid_brackets_and_ports() {
        assert_eq!(urlparse("http://[::1/x").unwrap_err(), "Invalid IPv6 URL");
        let p = urlparse("http://host:abc/x").unwrap();
        assert!(p
            .port()
            .unwrap_err()
            .contains("Port could not be cast to integer value as 'abc'"));
        let p = urlparse("http://host:99999/x").unwrap();
        assert_eq!(p.port().unwrap_err(), "Port out of range 0-65535");
    }

    #[test]
    fn parse_qsl_keep_blank_values() {
        assert_eq!(
            parse_qsl_keep_blank("x=1&&=2&a="),
            vec![
                ("x".to_string(), "1".to_string()),
                (String::new(), "2".to_string()),
                ("a".to_string(), String::new())
            ]
        );
        assert_eq!(
            parse_qsl_keep_blank("a=%zz&b=%E2%9C%93+c&d=1"),
            vec![
                ("a".to_string(), "%zz".to_string()),
                ("b".to_string(), "✓ c".to_string()),
                ("d".to_string(), "1".to_string())
            ]
        );
        assert_eq!(parse_qsl_keep_blank(""), Vec::<(String, String)>::new());
    }
}
