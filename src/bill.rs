//! Deterministic itemized medical & vendor invoice auditor (duplicates, arithmetic, NCCI unbundling, outlier markups).

use std::collections::{BTreeMap, BTreeSet};

use crate::ingest::parse_csv_row;
use crate::json::escape_json;

#[derive(Debug, Clone)]
pub struct BillItem {
    pub row: usize,
    pub date: String,
    pub code: String,
    pub modifier: String,
    pub description: String,
    pub qty: f64,
    pub unit_cents: i64,
    pub total_cents: i64,
}

#[derive(Debug, Clone)]
pub struct BillFinding {
    pub rule_id: &'static str,
    pub severity: &'static str,
    pub row: usize,
    pub code: String,
    pub overcharge_cents: i64,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct BillAudit {
    pub items_checked: usize,
    pub billed_total_cents: i64,
    pub flagged_overcharge_cents: i64,
    pub findings: Vec<BillFinding>,
}

/// Reference CMS Medicare national median fees (in cents) for common CPT codes.
fn cpt_benchmark_cents(code: &str) -> Option<(i64, &'static str)> {
    match code {
        "99281" => Some((4_500, "ER visit level 1")),
        "99282" => Some((9_000, "ER visit level 2")),
        "99283" => Some((16_000, "ER visit level 3")),
        "99284" => Some((28_000, "ER visit level 4")),
        "99285" => Some((42_000, "ER visit level 5")),
        "99213" => Some((9_500, "Office visit established level 3")),
        "99214" => Some((13_500, "Office visit established level 4")),
        "71045" => Some((3_500, "Chest X-ray single view")),
        "71046" => Some((4_500, "Chest X-ray 2 views")),
        "70450" => Some((15_000, "CT head/brain without contrast")),
        "72148" => Some((26_000, "MRI lumbar spine without contrast")),
        "80053" => Some((1_500, "Comprehensive metabolic panel")),
        "80048" => Some((1_200, "Basic metabolic panel")),
        "80061" => Some((1_900, "Lipid panel")),
        "85025" => Some((1_100, "Complete blood count with diff")),
        "84443" => Some((2_300, "TSH thyroid test")),
        "36415" => Some((400, "Routine venipuncture")),
        "93000" => Some((2_000, "Electrocardiogram complete")),
        "45378" => Some((38_000, "Diagnostic colonoscopy")),
        "87086" => Some((1_100, "Urine bacterial culture")),
        "81001" => Some((500, "Urinalysis automated with microscopy")),
        _ => None,
    }
}

/// Known NCCI-style mutually exclusive / unbundled CPT pairs: (comprehensive_panel, component_code, reason).
const UNBUNDLE_PAIRS: &[(&str, &str, &str)] = &[
    (
        "80053",
        "80048",
        "Basic Metabolic Panel (80048) is already included inside Comprehensive Metabolic Panel (80053)",
    ),
    (
        "80053",
        "82947",
        "Glucose (82947) is already included inside Comprehensive Metabolic Panel (80053)",
    ),
    (
        "80053",
        "84132",
        "Potassium (84132) is already included inside Comprehensive Metabolic Panel (80053)",
    ),
    (
        "80053",
        "82310",
        "Calcium (82310) is already included inside Comprehensive Metabolic Panel (80053)",
    ),
    (
        "80061",
        "82465",
        "Total cholesterol (82465) is already included inside Lipid Panel (80061)",
    ),
    (
        "80061",
        "84478",
        "Triglycerides (84478) is already included inside Lipid Panel (80061)",
    ),
    (
        "85025",
        "85027",
        "CBC without diff (85027) is unbundled from CBC with diff (85025)",
    ),
    (
        "99284",
        "36415",
        "Routine venipuncture (36415) padded separately alongside ER facility level 4 (99284)",
    ),
    (
        "99285",
        "36415",
        "Routine venipuncture (36415) padded separately alongside ER facility level 5 (99285)",
    ),
];

pub fn audit_bill_csv(raw: &str) -> BillAudit {
    let mut lines = raw.lines();
    let Some(hdr_line) = lines.next() else {
        return BillAudit {
            items_checked: 0,
            billed_total_cents: 0,
            flagged_overcharge_cents: 0,
            findings: Vec::new(),
        };
    };
    let headers: Vec<String> = parse_csv_row(hdr_line)
        .into_iter()
        .map(|s| s.trim().to_lowercase())
        .collect();

    let date_i = find_col(&headers, &["date", "dos", "service_date"]);
    let code_i = find_col(&headers, &["cpt", "code", "sku", "item_code", "hcpcs"]);
    let mod_i = find_col(&headers, &["modifier", "mod"]);
    let desc_i = find_col(&headers, &["description", "service", "item", "name"]);
    let qty_i = find_col(&headers, &["qty", "quantity", "units"]);
    let unit_i = find_col(&headers, &["unit_price", "unit", "rate", "price"]);
    let tot_i = find_col(&headers, &["total", "amount", "charge", "line_total"]);

    let mut items = Vec::new();
    let mut stated_total: Option<i64> = None;

    for (idx, line) in lines.enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let cols = parse_csv_row(line);
        let row_no = idx + 2;
        let desc = desc_i
            .and_then(|i| cols.get(i))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let code_raw = code_i
            .and_then(|i| cols.get(i))
            .map(|s| s.trim().to_uppercase())
            .unwrap_or_default();

        if desc.eq_ignore_ascii_case("total")
            || desc.eq_ignore_ascii_case("invoice total")
            || code_raw.eq_ignore_ascii_case("TOTAL")
        {
            if let Some(ti) = tot_i.or(unit_i) {
                if let Some(s) = cols.get(ti) {
                    stated_total = Some(parse_cents(s));
                }
            }
            continue;
        }

        let (code, inline_mod) = match code_raw.split_once('-') {
            Some((c, m)) => (c.to_string(), format!("-{}", m)),
            None => (code_raw, String::new()),
        };
        let modifier = mod_i
            .and_then(|i| cols.get(i))
            .map(|s| s.trim().to_uppercase())
            .filter(|s| !s.is_empty())
            .unwrap_or(inline_mod);
        let date = date_i
            .and_then(|i| cols.get(i))
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        let qty: f64 = qty_i
            .and_then(|i| cols.get(i))
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(1.0);
        let unit_cents = unit_i
            .and_then(|i| cols.get(i))
            .map(|s| parse_cents(s))
            .unwrap_or(0);
        let total_cents = tot_i
            .and_then(|i| cols.get(i))
            .map(|s| parse_cents(s))
            .unwrap_or_else(|| ((qty * unit_cents as f64).round()) as i64);

        items.push(BillItem {
            row: row_no,
            date,
            code,
            modifier,
            description: desc,
            qty,
            unit_cents,
            total_cents,
        });
    }

    let mut findings = Vec::new();
    let mut seen_key: BTreeMap<(String, String, i64), usize> = BTreeMap::new();
    let mut codes_by_date: BTreeMap<String, BTreeMap<String, &BillItem>> = BTreeMap::new();
    let mut sum_lines = 0i64;

    for item in &items {
        sum_lines += item.total_cents;

        // 1. BILL-MATH: qty * unit_price != line_total
        if item.unit_cents > 0 {
            let expected = (item.qty * item.unit_cents as f64).round() as i64;
            let diff = (item.total_cents - expected).abs();
            if diff > 2 {
                let over = (item.total_cents - expected).max(0);
                findings.push(BillFinding {
                    rule_id: "BILL-MATH",
                    severity: "HIGH",
                    row: item.row,
                    code: item.code.clone(),
                    overcharge_cents: over,
                    message: format!(
                        "Row {} ({}): {} x ${:.2} = ${:.2}, but billed ${:.2} (delta ${:.2})",
                        item.row,
                        item.code,
                        item.qty,
                        item.unit_cents as f64 / 100.0,
                        expected as f64 / 100.0,
                        item.total_cents as f64 / 100.0,
                        diff as f64 / 100.0
                    ),
                });
            }
        }

        // 2. BILL-DUP: identical date + code + charge without distinct-service modifier
        let has_distinct_mod = matches!(
            item.modifier.as_str(),
            "-59" | "59" | "-25" | "25" | "-76" | "76" | "-77" | "77" | "-91" | "91"
        );
        let key = (
            item.date.clone(),
            if item.code.is_empty() {
                item.description.to_lowercase()
            } else {
                item.code.clone()
            },
            item.total_cents,
        );
        if !has_distinct_mod {
            if let Some(&prev_row) = seen_key.get(&key) {
                findings.push(BillFinding {
                    rule_id: "BILL-DUP",
                    severity: "CRITICAL",
                    row: item.row,
                    code: item.code.clone(),
                    overcharge_cents: item.total_cents,
                    message: format!(
                        "Duplicate charge on {} for {} ({}) matching row {} (${:.2}) without distinct modifier (-59/-76/-91)",
                        item.date,
                        item.code,
                        item.description,
                        prev_row,
                        item.total_cents as f64 / 100.0
                    ),
                });
            } else {
                seen_key.insert(key, item.row);
            }
        }

        // 3. BILL-UPCODE: extreme outlier (> 3x CMS Medicare benchmark)
        if let Some((bench, label)) = cpt_benchmark_cents(&item.code) {
            let unit = if item.unit_cents > 0 {
                item.unit_cents
            } else {
                item.total_cents
            };
            if unit > bench * 3 {
                let mult = unit as f64 / bench as f64;
                findings.push(BillFinding {
                    rule_id: "BILL-UPCODE",
                    severity: "MEDIUM",
                    row: item.row,
                    code: item.code.clone(),
                    overcharge_cents: unit - bench * 2,
                    message: format!(
                        "CPT {} ({}) billed at ${:.2} ({:.1}x Medicare benchmark ${:.2})",
                        item.code,
                        label,
                        unit as f64 / 100.0,
                        mult,
                        bench as f64 / 100.0
                    ),
                });
            }
        }

        if !item.code.is_empty() {
            codes_by_date
                .entry(item.date.clone())
                .or_default()
                .insert(item.code.clone(), item);
        }
    }

    // 4. BILL-UNBUNDLE: mutually exclusive NCCI pairs on the same date
    let mut reported_pairs: BTreeSet<(String, &str, &str)> = BTreeSet::new();
    for (date, map) in &codes_by_date {
        for &(panel, comp, reason) in UNBUNDLE_PAIRS {
            if map.contains_key(panel) && map.contains_key(comp) {
                let pk = (date.clone(), panel, comp);
                if reported_pairs.insert(pk) {
                    let comp_item = map[comp];
                    findings.push(BillFinding {
                        rule_id: "BILL-UNBUNDLE",
                        severity: "HIGH",
                        row: comp_item.row,
                        code: comp.to_string(),
                        overcharge_cents: comp_item.total_cents,
                        message: format!(
                            "Unbundled pair on {}: {} (+${:.2} separate charge)",
                            date,
                            reason,
                            comp_item.total_cents as f64 / 100.0
                        ),
                    });
                }
            }
        }
    }

    // 5. Stated total mismatch
    if let Some(st) = stated_total {
        if (st - sum_lines).abs() > 2 {
            findings.push(BillFinding {
                rule_id: "BILL-MATH",
                severity: "CRITICAL",
                row: items.len() + 2,
                code: "TOTAL".into(),
                overcharge_cents: (st - sum_lines).max(0),
                message: format!(
                    "Invoice stated total ${:.2} does not equal sum of line items ${:.2}",
                    st as f64 / 100.0,
                    sum_lines as f64 / 100.0
                ),
            });
        }
    }

    let flagged_overcharge_cents: i64 = findings.iter().map(|f| f.overcharge_cents.max(0)).sum();
    BillAudit {
        items_checked: items.len(),
        billed_total_cents: stated_total.unwrap_or(sum_lines),
        flagged_overcharge_cents,
        findings,
    }
}

impl BillAudit {
    pub fn format_human(&self) -> String {
        let mut lines = vec![format!(
            "unclause bill audit: {} line items | billed=${:.2} | flagged_overcharges=${:.2} | findings={}",
            self.items_checked,
            self.billed_total_cents as f64 / 100.0,
            self.flagged_overcharge_cents as f64 / 100.0,
            self.findings.len()
        )];
        for f in &self.findings {
            lines.push(format!(
                "  [{}] {} (row {}, code {}) — {}",
                f.severity, f.rule_id, f.row, f.code, f.message
            ));
        }
        lines.join("\n")
    }

    pub fn to_json(&self) -> String {
        let items: Vec<String> = self
            .findings
            .iter()
            .map(|f| {
                format!(
                    "{{\"rule_id\":{},\"severity\":{},\"row\":{},\"code\":{},\"overcharge_cents\":{},\"message\":{}}}",
                    escape_json(f.rule_id),
                    escape_json(f.severity),
                    f.row,
                    escape_json(&f.code),
                    f.overcharge_cents,
                    escape_json(&f.message)
                )
            })
            .collect();
        format!(
            "{{\"items_checked\":{},\"billed_total_cents\":{},\"flagged_overcharge_cents\":{},\"findings\":[{}]}}",
            self.items_checked,
            self.billed_total_cents,
            self.flagged_overcharge_cents,
            items.join(",")
        )
    }

    pub fn format_dispute_letter(&self) -> String {
        let mut out = String::new();
        out.push_str(
            "Subject: Formal Request for Itemized Billing Audit and Charge Adjustment\n\n",
        );
        out.push_str("To Billing & Patient Financial Services,\n\n");
        out.push_str(&format!(
            "I am formally disputing ${:.2} of the ${:.2} billed across {} line items based on the following billing discrepancies:\n\n",
            self.flagged_overcharge_cents as f64 / 100.0,
            self.billed_total_cents as f64 / 100.0,
            self.items_checked
        ));
        for (i, f) in self.findings.iter().enumerate() {
            out.push_str(&format!(
                "{}. [{}] {} (disputed amount: ${:.2})\n",
                i + 1,
                f.rule_id,
                f.message,
                f.overcharge_cents as f64 / 100.0
            ));
        }
        out.push_str("\nPlease place this account on billing hold during review and provide a corrected itemized statement (with CPT/HCPCS modifiers and NCCI bundling reconciliation) within 30 days.\n");
        out
    }
}

fn find_col(headers: &[String], candidates: &[&str]) -> Option<usize> {
    for c in candidates {
        if let Some(pos) = headers.iter().position(|h| h == c || h.contains(c)) {
            return Some(pos);
        }
    }
    None
}

fn parse_cents(raw: &str) -> i64 {
    let cleaned = raw.trim().replace(['$', '€', '£', ',', ' '], "");
    let f: f64 = cleaned.parse().unwrap_or(0.0);
    (f * 100.0).round() as i64
}
