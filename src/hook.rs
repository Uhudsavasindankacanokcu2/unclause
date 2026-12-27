//! Stop-hook verifier for AI coding / legal-drafting assistants (`unclause hook stop`).

use std::io::{self, Read};

use crate::json::{escape_json, extract_json_string};
use crate::rules::{audit_text, Severity};

pub fn run_stop_hook(fail_on: Severity) -> io::Result<i32> {
    let mut input = String::new();
    io::stdin().read_to_string(&mut input)?;
    let text = extract_json_string(&input, "content")
        .or_else(|| extract_json_string(&input, "text"))
        .unwrap_or(input);
    let report = audit_text(&text);
    let blocked: Vec<_> = report
        .findings
        .iter()
        .filter(|f| f.severity >= fail_on)
        .collect();
    if blocked.is_empty() {
        println!(
            "{{\"decision\":\"allow\",\"risk_score\":{}}}",
            report.risk_score
        );
        Ok(0)
    } else {
        let ids: Vec<String> = blocked.iter().map(|f| escape_json(&f.rule_id)).collect();
        println!(
            "{{\"decision\":\"block\",\"risk_score\":{},\"blocked_rules\":[{}]}}",
            report.risk_score,
            ids.join(",")
        );
        Ok(2)
    }
}
