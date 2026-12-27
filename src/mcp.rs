//! Stdio JSON-RPC 2.0 MCP server for offline contract, ToS, and bill auditing.

use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;

use crate::bill::audit_bill_csv;
use crate::diff::diff_contracts_with_playbook;
use crate::ingest::load_document_text;
use crate::json::{escape_json, extract_json_bool, extract_json_id, extract_json_string};
use crate::playbook::Playbook;
use crate::redline::{format_redline_markdown, format_report_human};
use crate::rules::audit_text_with_playbook;

pub fn handle_mcp_request(line: &str) -> Option<String> {
    let method = extract_json_string(line, "method")?;
    let id = extract_json_id(line);
    if method == "notifications/initialized" || id.is_none() {
        return None;
    }
    let id = id.unwrap();

    match method.as_str() {
        "initialize" => Some(format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"protocolVersion\":\"2024-11-05\",\"capabilities\":{{\"tools\":{{}}}},\"serverInfo\":{{\"name\":\"unclause\",\"version\":\"1.1.0\"}}}}}}",
            id
        )),
        "tools/list" => Some(format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"tools\":[{{\"name\":\"unclause_scan\",\"description\":\"Audit a contract or ToS (.txt, .md, .html, .docx, .pdf) against 44 US/EU/UK clause rules with carve-out FP suppression and optional custom JSON/TOML playbook\",\"inputSchema\":{{\"type\":\"object\",\"required\":[\"file\"],\"properties\":{{\"file\":{{\"type\":\"string\"}},\"rules_path\":{{\"type\":\"string\"}}}}}}}},{{\"name\":\"unclause_redline\",\"description\":\"Generate protective counter-redline clauses and statutory citations for a contract\",\"inputSchema\":{{\"type\":\"object\",\"required\":[\"file\"],\"properties\":{{\"file\":{{\"type\":\"string\"}},\"rules_path\":{{\"type\":\"string\"}}}}}}}},{{\"name\":\"unclause_diff\",\"description\":\"Compare two contract or Terms-of-Service revisions for rights shifts and new hazards\",\"inputSchema\":{{\"type\":\"object\",\"required\":[\"old_file\",\"new_file\"],\"properties\":{{\"old_file\":{{\"type\":\"string\"}},\"new_file\":{{\"type\":\"string\"}},\"rules_path\":{{\"type\":\"string\"}}}}}}}},{{\"name\":\"unclause_bill\",\"description\":\"Audit an itemized medical or vendor CSV bill for duplicates, math errors, NCCI unbundling, and markups\",\"inputSchema\":{{\"type\":\"object\",\"required\":[\"file\"],\"properties\":{{\"file\":{{\"type\":\"string\"}},\"dispute_letter\":{{\"type\":\"boolean\"}}}}}}}}]}}}}",
            id
        )),
        "tools/call" => {
            let name = extract_json_string(line, "name").unwrap_or_default();
            let res = dispatch_tool(&name, line);
            match res {
                Ok(text) => Some(format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":{}}}]}}}}",
                    id,
                    escape_json(&text)
                )),
                Err(err) => Some(format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{},\"result\":{{\"isError\":true,\"content\":[{{\"type\":\"text\",\"text\":{}}}]}}}}",
                    id,
                    escape_json(&err)
                )),
            }
        }
        _ => Some(format!(
            "{{\"jsonrpc\":\"2.0\",\"id\":{},\"error\":{{\"code\":-32601,\"message\":\"method not found\"}}}}",
            id
        )),
    }
}

fn load_opt_playbook(raw: &str) -> Result<Option<Playbook>, String> {
    match extract_json_string(raw, "rules_path") {
        Some(p) if !p.trim().is_empty() => Ok(Some(Playbook::load_file(Path::new(&p))?)),
        _ => Ok(None),
    }
}

fn dispatch_tool(name: &str, raw: &str) -> Result<String, String> {
    match name {
        "unclause_scan" => {
            let file = extract_json_string(raw, "file").ok_or("missing file")?;
            let pb = load_opt_playbook(raw)?;
            let text = load_document_text(Path::new(&file)).map_err(|e| e.to_string())?;
            let rep = audit_text_with_playbook(&text, pb.as_ref());
            Ok(format_report_human(&file, &rep))
        }
        "unclause_redline" => {
            let file = extract_json_string(raw, "file").ok_or("missing file")?;
            let pb = load_opt_playbook(raw)?;
            let text = load_document_text(Path::new(&file)).map_err(|e| e.to_string())?;
            let rep = audit_text_with_playbook(&text, pb.as_ref());
            Ok(format_redline_markdown(&file, &rep))
        }
        "unclause_diff" => {
            let old_f = extract_json_string(raw, "old_file").ok_or("missing old_file")?;
            let new_f = extract_json_string(raw, "new_file").ok_or("missing new_file")?;
            let pb = load_opt_playbook(raw)?;
            let old_t = load_document_text(Path::new(&old_f)).map_err(|e| e.to_string())?;
            let new_t = load_document_text(Path::new(&new_f)).map_err(|e| e.to_string())?;
            Ok(diff_contracts_with_playbook(&old_t, &new_t, pb.as_ref()).format_human())
        }
        "unclause_bill" => {
            let file = extract_json_string(raw, "file").ok_or("missing file")?;
            let letter = extract_json_bool(raw, "dispute_letter").unwrap_or(false);
            let csv = fs::read_to_string(&file).map_err(|e| e.to_string())?;
            let audit = audit_bill_csv(&csv);
            if letter {
                Ok(audit.format_dispute_letter())
            } else {
                Ok(audit.format_human())
            }
        }
        other => Err(format!("unknown tool: {}", other)),
    }
}

pub fn serve_stdio() -> io::Result<()> {
    let stdin = io::stdin();
    let mut reader = BufReader::new(stdin.lock());
    let stdout = io::stdout();
    let mut out = stdout.lock();

    loop {
        let mut line = String::new();
        if reader.read_line(&mut line)? == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(len_str) = trimmed.strip_prefix("Content-Length:") {
            let len: usize = len_str.trim().parse().unwrap_or(0);
            loop {
                let mut hdr = String::new();
                if reader.read_line(&mut hdr)? == 0 || hdr.trim().is_empty() {
                    break;
                }
            }
            let mut buf = vec![0u8; len];
            io::Read::read_exact(&mut reader, &mut buf)?;
            let body = String::from_utf8_lossy(&buf);
            if let Some(resp) = handle_mcp_request(&body) {
                write!(out, "Content-Length: {}\r\n\r\n{}", resp.len(), resp)?;
                out.flush()?;
            }
        } else if let Some(resp) = handle_mcp_request(trimmed) {
            writeln!(out, "{}", resp)?;
            out.flush()?;
        }
    }
    Ok(())
}
