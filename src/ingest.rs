//! Offline document ingestion for .txt, .md, .html, .docx (ZIP+DEFLATE XML), .pdf (/FlateDecode), and .csv.

use std::fs;
use std::io;
use std::path::Path;

use crate::zlib::{inflate_raw, inflate_zlib};

#[derive(Debug, Clone)]
pub struct ClauseChunk {
    pub line: usize,
    pub text: String,
}

pub fn load_document_text(path: &Path) -> io::Result<String> {
    let bytes = fs::read(path)?;
    let ext = path
        .extension()
        .map(|s| s.to_string_lossy().to_lowercase())
        .unwrap_or_default();

    if ext == "docx" || bytes.starts_with(b"PK\x03\x04") {
        return extract_docx_text(&bytes)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e));
    }
    if ext == "pdf" || bytes.starts_with(b"%PDF-") {
        return Ok(extract_pdf_text(&bytes));
    }
    let raw = String::from_utf8_lossy(&bytes).into_owned();
    if ext == "html" || ext == "htm" || raw.trim_start().starts_with('<') {
        return Ok(strip_html(&raw));
    }
    Ok(raw)
}

/// Split document text into clause-level chunks while preserving 1-based line numbers.
pub fn split_clauses(text: &str) -> Vec<ClauseChunk> {
    let mut chunks = Vec::new();
    let mut cur = String::new();
    let mut start_line = 1usize;

    for (idx, line) in text.lines().enumerate() {
        let lno = idx + 1;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if !cur.trim().is_empty() {
                chunks.push(ClauseChunk {
                    line: start_line,
                    text: cur.trim().to_string(),
                });
                cur.clear();
            }
            continue;
        }
        let is_new_heading = trimmed.starts_with('#')
            || trimmed.starts_with("Section ")
            || trimmed.starts_with("Article ")
            || starts_with_numbered_clause(trimmed);
        if is_new_heading && !cur.trim().is_empty() {
            chunks.push(ClauseChunk {
                line: start_line,
                text: cur.trim().to_string(),
            });
            cur.clear();
        }
        if cur.is_empty() {
            start_line = lno;
        } else {
            cur.push(' ');
        }
        cur.push_str(trimmed);
    }
    if !cur.trim().is_empty() {
        chunks.push(ClauseChunk {
            line: start_line,
            text: cur.trim().to_string(),
        });
    }
    chunks
}

fn starts_with_numbered_clause(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    i > 0
        && i <= 3
        && bytes.get(i).copied() == Some(b'.')
        && bytes.get(i + 1).copied() == Some(b' ')
}

pub fn strip_html(html: &str) -> String {
    let mut clean = remove_tag_blocks(html, "script");
    clean = remove_tag_blocks(&clean, "style");

    let mut out = String::with_capacity(clean.len());
    let mut in_tag = false;
    let mut tag_buf = String::new();
    for ch in clean.chars() {
        if ch == '<' {
            in_tag = true;
            tag_buf.clear();
        } else if ch == '>' && in_tag {
            in_tag = false;
            let t = tag_buf.trim().to_lowercase();
            if t.starts_with("p")
                || t.starts_with("/p")
                || t.starts_with("br")
                || t.starts_with("li")
                || t.starts_with("h1")
                || t.starts_with("h2")
                || t.starts_with("h3")
                || t.starts_with("div")
                || t.starts_with("tr")
            {
                out.push('\n');
            }
        } else if in_tag {
            tag_buf.push(ch);
        } else {
            out.push(ch);
        }
    }
    decode_xml_entities(&out)
}

fn remove_tag_blocks(src: &str, tag: &str) -> String {
    let lower = src.to_lowercase();
    let open = format!("<{}", tag);
    let close = format!("</{}>", tag);
    let mut out = String::with_capacity(src.len());
    let mut pos = 0;
    while let Some(idx) = lower[pos..].find(&open) {
        out.push_str(&src[pos..pos + idx]);
        if let Some(end) = lower[pos + idx..].find(&close) {
            pos = pos + idx + end + close.len();
        } else {
            pos = src.len();
            break;
        }
    }
    if pos < src.len() {
        out.push_str(&src[pos..]);
    }
    out
}

pub fn decode_xml_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&#39;", "'")
        .replace("&nbsp;", " ")
        .replace("&sect;", "§")
        .replace("&#167;", "§")
}

/// Extract text from a `.docx` ZIP archive (`word/document.xml`) without external crates.
pub fn extract_docx_text(bytes: &[u8]) -> Result<String, String> {
    let mut pos = 0usize;
    while pos + 30 <= bytes.len() {
        if &bytes[pos..pos + 4] != b"PK\x03\x04" {
            // Stop at central directory or end of local headers
            break;
        }
        let flags = u16::from_le_bytes([bytes[pos + 6], bytes[pos + 7]]);
        let method = u16::from_le_bytes([bytes[pos + 8], bytes[pos + 9]]);
        let comp_size = u32::from_le_bytes([
            bytes[pos + 18],
            bytes[pos + 19],
            bytes[pos + 20],
            bytes[pos + 21],
        ]) as usize;
        let name_len = u16::from_le_bytes([bytes[pos + 26], bytes[pos + 27]]) as usize;
        let extra_len = u16::from_le_bytes([bytes[pos + 28], bytes[pos + 29]]) as usize;
        let name_start = pos + 30;
        let data_start = name_start + name_len + extra_len;
        if data_start > bytes.len() {
            break;
        }
        let name = String::from_utf8_lossy(&bytes[name_start..name_start + name_len]);
        let actual_comp = if comp_size == 0 && (flags & 0x08) != 0 {
            // Find next PK header if data descriptor is used
            find_subslice(&bytes[data_start..], b"PK\x03\x04")
                .or_else(|| find_subslice(&bytes[data_start..], b"PK\x01\x02"))
                .unwrap_or(bytes.len() - data_start)
        } else {
            comp_size.min(bytes.len() - data_start)
        };
        let payload = &bytes[data_start..data_start + actual_comp];

        if name == "word/document.xml" {
            let xml_bytes = match method {
                0 => payload.to_vec(),
                8 => inflate_raw(payload)?,
                other => return Err(format!("unsupported ZIP method {}", other)),
            };
            let xml = String::from_utf8_lossy(&xml_bytes);
            return Ok(extract_docx_xml_paragraphs(&xml));
        }

        let mut next = data_start + actual_comp;
        if (flags & 0x08) != 0 && next + 12 <= bytes.len() {
            if &bytes[next..next + 4] == b"PK\x07\x08" {
                next += 16;
            } else {
                next += 12;
            }
        }
        pos = next;
    }
    Err("word/document.xml not found in docx archive".into())
}

fn extract_docx_xml_paragraphs(xml: &str) -> String {
    let mut out = String::new();
    let mut pos = 0;
    while pos < xml.len() {
        let rest = &xml[pos..];
        if let Some(p_end) = rest.find("</w:p>") {
            let next_t = rest.find("<w:t");
            if next_t.is_none() || p_end < next_t.unwrap() {
                out.push('\n');
                pos += p_end + 6;
                continue;
            }
        }
        let Some(t_start) = rest.find("<w:t") else {
            break;
        };
        let after_tag = &rest[t_start..];
        let Some(gt) = after_tag.find('>') else {
            break;
        };
        let content_start = t_start + gt + 1;
        let Some(t_end) = rest[content_start..].find("</w:t>") else {
            break;
        };
        out.push_str(&decode_xml_entities(
            &rest[content_start..content_start + t_end],
        ));
        pos += content_start + t_end + 6;
    }
    out
}

/// Extract text literals from PDF raw & `/FlateDecode` streams without external crates.
pub fn extract_pdf_text(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut pos = 0usize;
    while let Some(s_rel) = find_subslice(&bytes[pos..], b"stream") {
        let s_idx = pos + s_rel;
        let mut data_start = s_idx + 6;
        if bytes.get(data_start) == Some(&b'\r') {
            data_start += 1;
        }
        if bytes.get(data_start) == Some(&b'\n') {
            data_start += 1;
        }
        let Some(e_rel) = find_subslice(&bytes[data_start..], b"endstream") else {
            break;
        };
        let mut raw_stream = &bytes[data_start..data_start + e_rel];
        while raw_stream.ends_with(b"\n") || raw_stream.ends_with(b"\r") {
            raw_stream = &raw_stream[..raw_stream.len() - 1];
        }
        let dict_window_start = s_idx.saturating_sub(256);
        let dict_str = String::from_utf8_lossy(&bytes[dict_window_start..s_idx]);
        let decoded = if dict_str.contains("/FlateDecode") {
            inflate_zlib(raw_stream).unwrap_or_else(|_| raw_stream.to_vec())
        } else {
            raw_stream.to_vec()
        };
        let chunk = extract_pdf_tj_strings(&decoded);
        if !chunk.trim().is_empty() {
            out.push_str(&chunk);
            out.push('\n');
        }
        pos = data_start + e_rel + 9;
    }
    out
}

fn extract_pdf_tj_strings(stream: &[u8]) -> String {
    let mut out = String::new();
    let mut i = 0usize;
    while i < stream.len() {
        if stream[i] == b'(' {
            i += 1;
            let mut depth = 1usize;
            let mut buf = Vec::new();
            while i < stream.len() && depth > 0 {
                let b = stream[i];
                if b == b'\\' && i + 1 < stream.len() {
                    i += 1;
                    match stream[i] {
                        b'n' => buf.push(b'\n'),
                        b'r' => buf.push(b'\r'),
                        b't' => buf.push(b'\t'),
                        other => buf.push(other),
                    }
                    i += 1;
                    continue;
                }
                if b == b'(' {
                    depth += 1;
                    buf.push(b);
                } else if b == b')' {
                    depth -= 1;
                    if depth > 0 {
                        buf.push(b);
                    }
                } else {
                    buf.push(b);
                }
                i += 1;
            }
            let s = String::from_utf8_lossy(&buf);
            if !s.is_empty() {
                out.push_str(&s);
                out.push(' ');
            }
        } else {
            if stream[i..].starts_with(b"T*") || stream[i..].starts_with(b"TD") {
                out.push('\n');
            }
            i += 1;
        }
    }
    out
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

pub fn parse_csv_row(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_q = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                if in_q && chars.peek() == Some(&'"') {
                    chars.next();
                    cur.push('"');
                } else {
                    in_q = !in_q;
                }
            }
            ',' if !in_q => {
                out.push(cur.clone());
                cur.clear();
            }
            other => cur.push(other),
        }
    }
    out.push(cur);
    out
}
