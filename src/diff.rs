//! Rights-shift contract & Terms-of-Service differ with optional offline HTML redline export.

use std::collections::BTreeMap;

use crate::json::escape_json;
use crate::playbook::Playbook;
use crate::rules::{audit_text_with_playbook, Finding};

#[derive(Debug, Clone)]
pub struct RightsDiff {
    pub old_score: u32,
    pub new_score: u32,
    pub score_delta: i32,
    pub added_hazards: Vec<Finding>,
    pub removed_hazards: Vec<Finding>,
    pub modal_shifts: Vec<String>,
}

pub fn diff_contracts(old_text: &str, new_text: &str) -> RightsDiff {
    diff_contracts_with_playbook(old_text, new_text, None)
}

pub fn diff_contracts_with_playbook(
    old_text: &str,
    new_text: &str,
    playbook: Option<&Playbook>,
) -> RightsDiff {
    let old_rep = audit_text_with_playbook(old_text, playbook);
    let new_rep = audit_text_with_playbook(new_text, playbook);

    let old_map: BTreeMap<&str, &Finding> = old_rep
        .findings
        .iter()
        .map(|f| (f.rule_id.as_str(), f))
        .collect();
    let new_map: BTreeMap<&str, &Finding> = new_rep
        .findings
        .iter()
        .map(|f| (f.rule_id.as_str(), f))
        .collect();

    let mut added_hazards = Vec::new();
    for f in &new_rep.findings {
        if !old_map.contains_key(f.rule_id.as_str()) {
            added_hazards.push(f.clone());
        }
    }
    let mut removed_hazards = Vec::new();
    for f in &old_rep.findings {
        if !new_map.contains_key(f.rule_id.as_str()) {
            removed_hazards.push(f.clone());
        }
    }

    let modal_shifts = detect_modal_shifts(old_text, new_text);

    RightsDiff {
        old_score: old_rep.risk_score,
        new_score: new_rep.risk_score,
        score_delta: (new_rep.risk_score as i32) - (old_rep.risk_score as i32),
        added_hazards,
        removed_hazards,
        modal_shifts,
    }
}

fn detect_modal_shifts(old_text: &str, new_text: &str) -> Vec<String> {
    let old_l = old_text.to_lowercase();
    let new_l = new_text.to_lowercase();
    let checks: &[(&str, &str)] = &[
        (
            "sole discretion",
            "increased unilateral 'sole discretion' authority",
        ),
        ("without notice", "added 'without notice' power"),
        ("irrevocable", "added 'irrevocable' grant/waiver"),
        (
            "binding arbitration",
            "introduced binding arbitration language",
        ),
        ("class action", "introduced class-action waiver language"),
        ("machine learning", "introduced ML/AI data clause"),
    ];
    let mut shifts = Vec::new();
    for (kw, desc) in checks {
        let c_old = old_l.matches(kw).count();
        let c_new = new_l.matches(kw).count();
        if c_new > c_old {
            shifts.push(format!("{} ({} -> {} occurrences)", desc, c_old, c_new));
        }
    }
    shifts
}

impl RightsDiff {
    pub fn format_human(&self) -> String {
        let mut lines = vec![format!(
            "Rights-Shift Diff: risk {}/100 -> {}/100 ({:+})",
            self.old_score, self.new_score, self.score_delta
        )];
        if !self.added_hazards.is_empty() {
            lines.push("\nNewly introduced hazards:".into());
            for f in &self.added_hazards {
                lines.push(format!(
                    "  + [{}] {} (line {}) {}",
                    f.severity.as_str(),
                    f.rule_id,
                    f.line,
                    f.title
                ));
            }
        }
        if !self.removed_hazards.is_empty() {
            lines.push("\nRemoved hazards:".into());
            for f in &self.removed_hazards {
                lines.push(format!(
                    "  - [{}] {} {}",
                    f.severity.as_str(),
                    f.rule_id,
                    f.title
                ));
            }
        }
        if !self.modal_shifts.is_empty() {
            lines.push("\nModal / obligation shifts:".into());
            for s in &self.modal_shifts {
                lines.push(format!("  ~ {}", s));
            }
        }
        if self.added_hazards.is_empty()
            && self.removed_hazards.is_empty()
            && self.modal_shifts.is_empty()
        {
            lines.push("No material rights shift detected.".into());
        }
        lines.join("\n")
    }

    pub fn to_json(&self) -> String {
        let fmt_f = |list: &[Finding]| -> String {
            let items: Vec<String> = list
                .iter()
                .map(|f| {
                    format!(
                        "{{\"rule_id\":{},\"severity\":{},\"line\":{},\"title\":{}}}",
                        escape_json(&f.rule_id),
                        escape_json(f.severity.as_str()),
                        f.line,
                        escape_json(&f.title)
                    )
                })
                .collect();
            format!("[{}]", items.join(","))
        };
        let shifts: Vec<String> = self.modal_shifts.iter().map(|s| escape_json(s)).collect();
        format!(
            "{{\"old_score\":{},\"new_score\":{},\"score_delta\":{},\"added_hazards\":{},\"removed_hazards\":{},\"modal_shifts\":[{}]}}",
            self.old_score,
            self.new_score,
            self.score_delta,
            fmt_f(&self.added_hazards),
            fmt_f(&self.removed_hazards),
            shifts.join(",")
        )
    }

    pub fn render_html(&self, old_label: &str, new_label: &str) -> String {
        let mut added_html = String::new();
        for f in &self.added_hazards {
            added_html.push_str(&format!(
                "<div class=\"item bad\"><strong>[{}] {}</strong> (line {}) — {}<br/><small>{}</small></div>\n",
                f.severity.as_str(),
                esc(&f.rule_id),
                f.line,
                esc(&f.title),
                esc(&f.redline)
            ));
        }
        if added_html.is_empty() {
            added_html.push_str("<p class=\"muted\">No newly added hazardous clauses.</p>");
        }
        let mut removed_html = String::new();
        for f in &self.removed_hazards {
            removed_html.push_str(&format!(
                "<div class=\"item good\"><strong>[{}] {}</strong> — {}</div>\n",
                f.severity.as_str(),
                esc(&f.rule_id),
                esc(&f.title)
            ));
        }
        if removed_html.is_empty() {
            removed_html.push_str("<p class=\"muted\">No hazardous clauses removed.</p>");
        }
        let mut shift_html = String::new();
        for s in &self.modal_shifts {
            shift_html.push_str(&format!("<li>{}</li>\n", esc(s)));
        }
        format!(
            r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>unclause Rights-Shift Report</title>
<style>
body{{margin:0;background:#0b0f17;color:#e2e8f0;font:15px/1.5 -apple-system,BlinkMacSystemFont,sans-serif}}
.wrap{{max-width:920px;margin:0 auto;padding:28px 20px}}
.bar{{background:#111827;border:1px solid #1f2937;border-radius:10px;padding:16px;margin-bottom:20px}}
.item{{padding:12px;border-radius:8px;margin:8px 0}}
.bad{{background:#2c1215;border:1px solid #7f1d1d}}
.good{{background:#0d281f;border:1px solid #065f46}}
.muted{{color:#94a3b8}}
</style></head><body><div class="wrap">
<h1>unclause Rights-Shift Diff</h1>
<div class="bar"><strong>{}</strong> &rarr; <strong>{}</strong> | Risk score: <strong>{}/100 &rarr; {}/100 ({:+})</strong></div>
<h2>Newly Added Hazards</h2>{}
<h2>Removed Hazards</h2>{}
<h2>Modal &amp; Obligation Shifts</h2><ul>{}</ul>
</div></body></html>"#,
            esc(old_label),
            esc(new_label),
            self.old_score,
            self.new_score,
            self.score_delta,
            added_html,
            removed_html,
            shift_html
        )
    }
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}
