//! Zero-dependency JSON and TOML custom playbook overlay loader (`--rules <FILE>`).

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crate::rules::Severity;

#[derive(Debug, Clone)]
pub struct CustomRule {
    pub id: String,
    pub family: String,
    pub title: String,
    pub severity: Severity,
    pub required_groups: Vec<Vec<String>>,
    pub suppress_if_any: Vec<String>,
    pub explanation: String,
    pub redline: String,
    pub statute: String,
}

#[derive(Debug, Clone, Default)]
pub struct Playbook {
    pub disable: BTreeSet<String>,
    pub rules: Vec<CustomRule>,
}

impl Playbook {
    pub fn load_file(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read playbook {}: {}", path.display(), e))?;
        let trimmed = raw.trim_start();
        if trimmed.starts_with('{') {
            parse_json_playbook(trimmed)
        } else {
            parse_toml_playbook(&raw)
        }
    }
}

fn parse_sev(s: &str) -> Severity {
    match s.trim().to_ascii_lowercase().as_str() {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "medium" => Severity::Medium,
        _ => Severity::Low,
    }
}

// ==================== Minimal Zero-Crate JSON Playbook Parser ====================

#[derive(Debug, Clone)]
enum JVal {
    Null,
    Bool,
    Num,
    Str(String),
    Arr(Vec<JVal>),
    Obj(Vec<(String, JVal)>),
}

impl JVal {
    fn get(&self, key: &str) -> Option<&JVal> {
        match self {
            JVal::Obj(entries) => entries.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    fn as_str(&self) -> Option<&str> {
        match self {
            JVal::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }
    fn as_arr(&self) -> Option<&[JVal]> {
        match self {
            JVal::Arr(a) => Some(a.as_slice()),
            _ => None,
        }
    }
}

struct JParser<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> JParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.b.len() && matches!(self.b[self.pos], b' ' | b'\t' | b'\n' | b'\r') {
            self.pos += 1;
        }
    }
    fn parse_val(&mut self) -> Result<JVal, String> {
        self.skip_ws();
        match self.b.get(self.pos).copied() {
            Some(b'"') => Ok(JVal::Str(self.parse_str()?)),
            Some(b'[') => {
                self.pos += 1;
                let mut out = Vec::new();
                self.skip_ws();
                if self.b.get(self.pos) == Some(&b']') {
                    self.pos += 1;
                    return Ok(JVal::Arr(out));
                }
                loop {
                    out.push(self.parse_val()?);
                    self.skip_ws();
                    match self.b.get(self.pos) {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            return Ok(JVal::Arr(out));
                        }
                        _ => return Err(format!("expected ',' or ']' at {}", self.pos)),
                    }
                }
            }
            Some(b'{') => {
                self.pos += 1;
                let mut out = Vec::new();
                self.skip_ws();
                if self.b.get(self.pos) == Some(&b'}') {
                    self.pos += 1;
                    return Ok(JVal::Obj(out));
                }
                loop {
                    self.skip_ws();
                    let k = self.parse_str()?;
                    self.skip_ws();
                    if self.b.get(self.pos) != Some(&b':') {
                        return Err(format!("expected ':' at {}", self.pos));
                    }
                    self.pos += 1;
                    let v = self.parse_val()?;
                    out.push((k, v));
                    self.skip_ws();
                    match self.b.get(self.pos) {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            return Ok(JVal::Obj(out));
                        }
                        _ => return Err(format!("expected ',' or '}}' at {}", self.pos)),
                    }
                }
            }
            Some(b't') if self.b[self.pos..].starts_with(b"true") => {
                self.pos += 4;
                Ok(JVal::Bool)
            }
            Some(b'f') if self.b[self.pos..].starts_with(b"false") => {
                self.pos += 5;
                Ok(JVal::Bool)
            }
            Some(b'n') if self.b[self.pos..].starts_with(b"null") => {
                self.pos += 4;
                Ok(JVal::Null)
            }
            Some(b'-' | b'0'..=b'9') => {
                while self.pos < self.b.len()
                    && (self.b[self.pos].is_ascii_digit()
                        || matches!(self.b[self.pos], b'-' | b'.' | b'e' | b'E' | b'+'))
                {
                    self.pos += 1;
                }
                Ok(JVal::Num)
            }
            _ => Err(format!("invalid json token at {}", self.pos)),
        }
    }

    fn parse_str(&mut self) -> Result<String, String> {
        if self.b.get(self.pos) != Some(&b'"') {
            return Err(format!("expected string at {}", self.pos));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.b.len() {
            let c = self.b[self.pos];
            if c == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if c == b'\\' {
                self.pos += 1;
                if self.pos >= self.b.len() {
                    return Err("unterminated escape".into());
                }
                let esc = self.b[self.pos];
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    other => out.push(other as char),
                }
            } else {
                let start = self.pos;
                while self.pos < self.b.len()
                    && self.b[self.pos] != b'"'
                    && self.b[self.pos] != b'\\'
                {
                    self.pos += 1;
                }
                out.push_str(
                    std::str::from_utf8(&self.b[start..self.pos])
                        .map_err(|_| "invalid utf-8 in playbook")?,
                );
            }
        }
        Err("unterminated json string".into())
    }
}

pub fn parse_json_playbook(src: &str) -> Result<Playbook, String> {
    let mut p = JParser {
        b: src.as_bytes(),
        pos: 0,
    };
    let root = p.parse_val()?;
    let mut pb = Playbook::default();

    if let Some(arr) = root.get("disable").and_then(|v| v.as_arr()) {
        for item in arr {
            if let Some(s) = item.as_str() {
                pb.disable.insert(s.trim().to_string());
            }
        }
    }

    if let Some(rules) = root.get("rules").and_then(|v| v.as_arr()) {
        for r in rules {
            let id = r
                .get("id")
                .and_then(|v| v.as_str())
                .ok_or("custom rule missing 'id'")?
                .to_string();
            let title = r
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or(&id)
                .to_string();
            let family = r
                .get("family")
                .and_then(|v| v.as_str())
                .unwrap_or("custom")
                .to_string();
            let severity = parse_sev(
                r.get("severity")
                    .and_then(|v| v.as_str())
                    .unwrap_or("medium"),
            );
            let mut required_groups = Vec::new();
            if let Some(grps) = r.get("required_groups").and_then(|v| v.as_arr()) {
                for g in grps {
                    if let Some(words) = g.as_arr() {
                        let list: Vec<String> = words
                            .iter()
                            .filter_map(|w| w.as_str().map(|s| s.to_lowercase()))
                            .collect();
                        if !list.is_empty() {
                            required_groups.push(list);
                        }
                    }
                }
            }
            if required_groups.is_empty() {
                return Err(format!("custom rule '{}' missing required_groups", id));
            }
            let suppress_if_any: Vec<String> = r
                .get("suppress_if_any")
                .and_then(|v| v.as_arr())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|w| w.as_str().map(|s| s.to_lowercase()))
                        .collect()
                })
                .unwrap_or_default();

            pb.rules.push(CustomRule {
                id,
                family,
                title,
                severity,
                required_groups,
                suppress_if_any,
                explanation: r
                    .get("explanation")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Matched custom playbook rule.")
                    .to_string(),
                redline: r
                    .get("redline")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Revise clause per corporate legal playbook.")
                    .to_string(),
                statute: r
                    .get("statute")
                    .and_then(|v| v.as_str())
                    .unwrap_or("Corporate Playbook")
                    .to_string(),
            });
        }
    }
    Ok(pb)
}

// ==================== Minimal Zero-Crate TOML Playbook Parser ====================

pub fn parse_toml_playbook(src: &str) -> Result<Playbook, String> {
    let mut pb = Playbook::default();
    let mut cur: Option<CustomRule> = None;

    for raw_line in src.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line == "[[rules]]" {
            if let Some(r) = cur.take() {
                finalize_toml_rule(r, &mut pb)?;
            }
            cur = Some(CustomRule {
                id: String::new(),
                family: "custom".to_string(),
                title: String::new(),
                severity: Severity::Medium,
                required_groups: Vec::new(),
                suppress_if_any: Vec::new(),
                explanation: "Matched custom playbook rule.".to_string(),
                redline: "Revise clause per corporate legal playbook.".to_string(),
                statute: "Corporate Playbook".to_string(),
            });
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if cur.is_none() {
            if key == "disable" {
                for item in parse_toml_str_array(val) {
                    pb.disable.insert(item);
                }
            }
            continue;
        }
        if let Some(ref mut r) = cur {
            match key {
                "id" => r.id = parse_toml_str(val),
                "family" => r.family = parse_toml_str(val),
                "title" => r.title = parse_toml_str(val),
                "severity" => r.severity = parse_sev(&parse_toml_str(val)),
                "explanation" => r.explanation = parse_toml_str(val),
                "redline" => r.redline = parse_toml_str(val),
                "statute" => r.statute = parse_toml_str(val),
                "suppress_if_any" => {
                    r.suppress_if_any = parse_toml_str_array(val)
                        .into_iter()
                        .map(|s| s.to_lowercase())
                        .collect();
                }
                "required_groups" => {
                    r.required_groups = parse_toml_nested_str_array(val);
                }
                _ => {}
            }
        }
    }
    if let Some(r) = cur.take() {
        finalize_toml_rule(r, &mut pb)?;
    }
    Ok(pb)
}

fn finalize_toml_rule(mut r: CustomRule, pb: &mut Playbook) -> Result<(), String> {
    if r.id.is_empty() {
        return Err("TOML [[rules]] entry missing id".into());
    }
    if r.title.is_empty() {
        r.title = r.id.clone();
    }
    if r.required_groups.is_empty() {
        return Err(format!("TOML rule '{}' missing required_groups", r.id));
    }
    pb.rules.push(r);
    Ok(())
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_str = false;
    let mut esc = false;
    for (i, ch) in line.char_indices() {
        if esc {
            esc = false;
            continue;
        }
        if ch == '\\' && in_str {
            esc = true;
            continue;
        }
        if ch == '"' {
            in_str = !in_str;
        } else if ch == '#' && !in_str {
            return &line[..i];
        }
    }
    line
}

fn parse_toml_str(val: &str) -> String {
    let t = val.trim();
    if let Some(inner) = t.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        return inner.replace("\\\"", "\"").replace("\\\\", "\\");
    }
    if let Some(inner) = t.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        return inner.to_string();
    }
    t.to_string()
}

fn parse_toml_str_array(val: &str) -> Vec<String> {
    let inner = val
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(val);
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_q = false;
    let mut esc = false;
    for ch in inner.chars() {
        if esc {
            cur.push(ch);
            esc = false;
            continue;
        }
        if ch == '\\' && in_q {
            esc = true;
            continue;
        }
        if ch == '"' {
            if in_q {
                out.push(cur.clone());
                cur.clear();
            }
            in_q = !in_q;
        } else if in_q {
            cur.push(ch);
        }
    }
    out
}

fn parse_toml_nested_str_array(val: &str) -> Vec<Vec<String>> {
    let inner = val
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(val);
    let mut groups = Vec::new();
    let mut depth = 0usize;
    let mut start = None;
    for (i, ch) in inner.char_indices() {
        match ch {
            '[' => {
                if depth == 0 {
                    start = Some(i);
                }
                depth += 1;
            }
            ']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    if let Some(st) = start.take() {
                        let list: Vec<String> = parse_toml_str_array(&inner[st..=i])
                            .into_iter()
                            .map(|s| s.to_lowercase())
                            .collect();
                        if !list.is_empty() {
                            groups.push(list);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    groups
}
