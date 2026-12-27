//! Counter-redline generator, JSON formatter, and SARIF 2.1.0 emitter.

use crate::json::escape_json;
use crate::rules::AuditReport;

pub fn format_report_human(path: &str, report: &AuditReport) -> String {
    let mut lines = Vec::new();
    lines.push(format!(
        "unclause audit: {} | risk_score={}/100 | findings={} | carveouts_suppressed={}",
        path,
        report.risk_score,
        report.findings.len(),
        report.suppressed_carveouts
    ));
    if report.findings.is_empty() {
        lines.push("No hazardous clauses flagged.".to_string());
        return lines.join("\n");
    }
    for f in &report.findings {
        lines.push(format!(
            "\n[{}] {} (line {}) — {}",
            f.severity.as_str(),
            f.rule_id,
            f.line,
            f.title
        ));
        lines.push(format!("  why    : {}", f.explanation));
        lines.push(format!("  excerpt: \"{}\"", f.excerpt));
        lines.push(format!("  redline: {}", f.redline));
        lines.push(format!("  ref    : {}", f.statute));
    }
    lines.join("\n")
}

pub fn format_report_json(path: &str, report: &AuditReport) -> String {
    let items: Vec<String> = report
        .findings
        .iter()
        .map(|f| {
            format!(
                "{{\"rule_id\":{},\"family\":{},\"severity\":{},\"line\":{},\"title\":{},\"explanation\":{},\"excerpt\":{},\"redline\":{},\"statute\":{}}}",
                escape_json(&f.rule_id),
                escape_json(&f.family),
                escape_json(f.severity.as_str()),
                f.line,
                escape_json(&f.title),
                escape_json(&f.explanation),
                escape_json(&f.excerpt),
                escape_json(&f.redline),
                escape_json(&f.statute)
            )
        })
        .collect();
    format!(
        "{{\"file\":{},\"risk_score\":{},\"suppressed_carveouts\":{},\"findings\":[{}]}}",
        escape_json(path),
        report.risk_score,
        report.suppressed_carveouts,
        items.join(",")
    )
}

pub fn format_redline_markdown(path: &str, report: &AuditReport) -> String {
    let mut out = String::new();
    out.push_str(&format!("# Counter-Redline Playbook: {}\n\n", path));
    out.push_str(&format!(
        "- Risk score: **{}/100**\n- Flagged clauses: **{}**\n- Statutory carve-outs honored: **{}**\n\n",
        report.risk_score,
        report.findings.len(),
        report.suppressed_carveouts
    ));
    if report.findings.is_empty() {
        out.push_str("No counter-redlines required.\n");
        return out;
    }
    for (idx, f) in report.findings.iter().enumerate() {
        out.push_str(&format!(
            "## {}. [{}] {} (Line {})\n\n",
            idx + 1,
            f.severity.as_str(),
            f.title,
            f.line
        ));
        out.push_str(&format!("**Issue ({})**: {}\n\n", f.rule_id, f.explanation));
        out.push_str(&format!("> {}\n\n", f.excerpt));
        out.push_str(&format!("**Proposed Replacement:** {}\n\n", f.redline));
        out.push_str(&format!(
            "**Statutory / Standard Basis:** {}\n\n",
            f.statute
        ));
    }
    out
}

pub fn format_report_sarif(path: &str, report: &AuditReport) -> String {
    let rules_json: Vec<String> = report
        .findings
        .iter()
        .map(|f| {
            format!(
                "{{\"id\":{},\"name\":{},\"shortDescription\":{{\"text\":{}}},\"help\":{{\"text\":{}}}}}",
                escape_json(&f.rule_id),
                escape_json(&f.rule_id),
                escape_json(&f.title),
                escape_json(&format!("{} ({})", f.redline, f.statute))
            )
        })
        .collect();
    let results_json: Vec<String> = report
        .findings
        .iter()
        .map(|f| {
            format!(
                "{{\"ruleId\":{},\"level\":{},\"message\":{{\"text\":{}}},\"locations\":[{{\"physicalLocation\":{{\"artifactLocation\":{{\"uri\":{}}},\"region\":{{\"startLine\":{}}}}}}}]}}",
                escape_json(&f.rule_id),
                escape_json(f.severity.sarif_level()),
                escape_json(&format!("{}: {}", f.title, f.explanation)),
                escape_json(path),
                f.line.max(1)
            )
        })
        .collect();
    format!(
        "{{\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\"version\":\"2.1.0\",\"runs\":[{{\"tool\":{{\"driver\":{{\"name\":\"unclause\",\"version\":\"1.1.0\",\"rules\":[{}]}}}},\"results\":[{}]}}]}}",
        rules_json.join(","),
        results_json.join(",")
    )
}
