//! Zero-dependency JSON escaping and lightweight JSON extraction helpers.

pub fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn extract_json_string(src: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\"", key);
    let mut pos = 0;
    while let Some(idx) = src[pos..].find(&needle) {
        let after = pos + idx + needle.len();
        let rest = src[after..].trim_start();
        if let Some(after_col) = rest.strip_prefix(':') {
            let val = after_col.trim_start();
            if let Some(body) = val.strip_prefix('"') {
                return parse_quoted(body);
            }
        }
        pos = after;
    }
    None
}

pub fn extract_json_id(src: &str) -> Option<String> {
    let idx = src.find("\"id\"")?;
    let rest = src[idx + 4..].trim_start().strip_prefix(':')?.trim_start();
    if let Some(body) = rest.strip_prefix('"') {
        return Some(escape_json(&parse_quoted(body)?));
    }
    let end = rest
        .find(|c: char| !c.is_ascii_digit() && c != '-')
        .unwrap_or(rest.len());
    if end == 0 {
        None
    } else {
        Some(rest[..end].to_string())
    }
}

pub fn extract_json_bool(src: &str, key: &str) -> Option<bool> {
    let needle = format!("\"{}\"", key);
    let idx = src.find(&needle)?;
    let rest = src[idx + needle.len()..]
        .trim_start()
        .strip_prefix(':')?
        .trim_start();
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

fn parse_quoted(body: &str) -> Option<String> {
    let mut out = String::new();
    let mut chars = body.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'u' => {
                    let mut hex = String::with_capacity(4);
                    for _ in 0..4 {
                        hex.push(chars.next()?);
                    }
                    if let Ok(cp) = u32::from_str_radix(&hex, 16) {
                        if let Some(ch) = char::from_u32(cp) {
                            out.push(ch);
                        }
                    }
                }
                other => out.push(other),
            },
            other => out.push(other),
        }
    }
    None
}
