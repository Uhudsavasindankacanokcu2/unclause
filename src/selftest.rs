//! 22 built-in verification tests + throughput benchmark for unclause.

use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use crate::bill::audit_bill_csv;
use crate::diff::diff_contracts;
use crate::ingest::{extract_docx_text, extract_pdf_text, load_document_text};
use crate::mcp::handle_mcp_request;
use crate::playbook::{parse_json_playbook, parse_toml_playbook};
use crate::redline::{format_redline_markdown, format_report_sarif};
use crate::rules::{audit_text, audit_text_with_playbook, Severity, RULES};
use crate::zlib::{deflate_stored, zlib_stored};

type TestFn = fn() -> Result<(), String>;

pub fn run_selftest() -> Result<usize, String> {
    let tests: &[(&str, TestFn)] = &[
        ("t01_rule_catalog_44_rules", t01_rule_catalog_44_rules),
        (
            "t02_emp_ip_overreach_detected",
            t02_emp_ip_overreach_detected,
        ),
        (
            "t03_emp_2870_carveout_suppressed",
            t03_emp_2870_carveout_suppressed,
        ),
        (
            "t04_emp_gag_and_whistleblower_carveout",
            t04_emp_gag_and_whistleblower_carveout,
        ),
        (
            "t05_saas_ai_training_detected",
            t05_saas_ai_training_detected,
        ),
        (
            "t06_saas_ai_optout_suppressed",
            t06_saas_ai_optout_suppressed,
        ),
        (
            "t07_disp_arbitration_and_optout",
            t07_disp_arbitration_and_optout,
        ),
        ("t08_finance_cognovit_and_ach", t08_finance_cognovit_and_ach),
        (
            "t09_privacy_broker_and_biometric",
            t09_privacy_broker_and_biometric,
        ),
        ("t10_docx_zip_deflate_ingest", t10_docx_zip_deflate_ingest),
        ("t11_pdf_flatedecode_ingest", t11_pdf_flatedecode_ingest),
        ("t12_html_strip_and_entities", t12_html_strip_and_entities),
        (
            "t13_rights_shift_diff_and_html",
            t13_rights_shift_diff_and_html,
        ),
        (
            "t14_redline_markdown_and_sarif",
            t14_redline_markdown_and_sarif,
        ),
        (
            "t15_bill_dup_math_unbundle_upcode",
            t15_bill_dup_math_unbundle_upcode,
        ),
        (
            "t16_bill_distinct_modifier_no_fp",
            t16_bill_distinct_modifier_no_fp,
        ),
        ("t17_bill_dispute_letter", t17_bill_dispute_letter),
        ("t18_mcp_jsonrpc_roundtrip", t18_mcp_jsonrpc_roundtrip),
        ("t19_eu_unfair_terms_detected", t19_eu_unfair_terms_detected),
        (
            "t20_eu_statutory_rights_carveout_suppressed",
            t20_eu_statutory_rights_carveout_suppressed,
        ),
        (
            "t21_custom_json_playbook_and_disable",
            t21_custom_json_playbook_and_disable,
        ),
        (
            "t22_custom_toml_playbook_and_disable",
            t22_custom_toml_playbook_and_disable,
        ),
    ];

    for (name, f) in tests {
        f().map_err(|e| format!("FAIL {}: {}", name, e))?;
        println!("  PASS {}", name);
    }
    Ok(tests.len())
}

fn t01_rule_catalog_44_rules() -> Result<(), String> {
    if RULES.len() != 44 {
        return Err(format!("expected 44 rules, got {}", RULES.len()));
    }
    Ok(())
}

fn t02_emp_ip_overreach_detected() -> Result<(), String> {
    let text = "4. Employee hereby assigns all inventions conceived at any time, whether or not outside business hours, as the sole property of Company.";
    let rep = audit_text(text);
    if !rep
        .findings
        .iter()
        .any(|f| f.rule_id == "EMP-01" && f.severity == Severity::Critical)
    {
        return Err("EMP-01 should trigger on broad off-duty IP assignment".into());
    }
    Ok(())
}

fn t03_emp_2870_carveout_suppressed() -> Result<(), String> {
    let text = "4. Employee hereby assigns all inventions conceived during employment whether or not outside business hours, except inventions protected by Cal. Lab. Code § 2870 developed on employee's own time without using Company equipment.";
    let rep = audit_text(text);
    if rep.findings.iter().any(|f| f.rule_id == "EMP-01") || rep.suppressed_carveouts == 0 {
        return Err(
            "EMP-01 should suppress false positive when § 2870 carve-out is present".into(),
        );
    }
    Ok(())
}

fn t04_emp_gag_and_whistleblower_carveout() -> Result<(), String> {
    let bad =
        "9. Employee agrees to perpetual non-disparagement regarding the Company and its officers.";
    let good = "9. Employee agrees to perpetual non-disparagement regarding the Company and its officers; nothing in this agreement prevents protected concerted activity under the NLRA or whistleblower reporting.";
    if !audit_text(bad)
        .findings
        .iter()
        .any(|f| f.rule_id == "EMP-07")
    {
        return Err("EMP-07 should trigger on gag clause".into());
    }
    if audit_text(good)
        .findings
        .iter()
        .any(|f| f.rule_id == "EMP-07")
    {
        return Err("EMP-07 should suppress when NLRA/whistleblower carve-out exists".into());
    }
    Ok(())
}

fn t05_saas_ai_training_detected() -> Result<(), String> {
    let text = "Section 6. By using the service, you grant us the right to train machine learning and foundation models on Customer Data and prompts.";
    let rep = audit_text(text);
    if !rep.findings.iter().any(|f| f.rule_id == "SAAS-01") {
        return Err("SAAS-01 should trigger on AI training clause".into());
    }
    Ok(())
}

fn t06_saas_ai_optout_suppressed() -> Result<(), String> {
    let text = "Section 6. Provider will not use Customer Data or prompts to train machine learning or foundation models.";
    let rep = audit_text(text);
    if rep.findings.iter().any(|f| f.rule_id == "SAAS-01") {
        return Err("SAAS-01 should suppress explicit no-training clause".into());
    }
    Ok(())
}

fn t07_disp_arbitration_and_optout() -> Result<(), String> {
    let bad = "12. All disputes shall be resolved by mandatory binding arbitration and you waive any right to participate in a class action.";
    let good = "12. All disputes shall be resolved by mandatory binding arbitration and class action waiver, unless you exercise your right to opt out within 30 days.";
    if !audit_text(bad)
        .findings
        .iter()
        .any(|f| f.rule_id == "DISP-01")
    {
        return Err("DISP-01 should trigger without opt-out".into());
    }
    if audit_text(good)
        .findings
        .iter()
        .any(|f| f.rule_id == "DISP-01")
    {
        return Err("DISP-01 should suppress when 30-day opt-out exists".into());
    }
    Ok(())
}

fn t08_finance_cognovit_and_ach() -> Result<(), String> {
    let text = "Borrower authorizes any attorney to confess judgment without notice and grants irrevocable ACH debit authority without notice.";
    let rep = audit_text(text);
    let ids: Vec<&str> = rep.findings.iter().map(|f| f.rule_id.as_str()).collect();
    if !ids.contains(&"FIN-01") || !ids.contains(&"FIN-02") {
        return Err(format!("expected FIN-01 & FIN-02, got {:?}", ids));
    }
    Ok(())
}

fn t09_privacy_broker_and_biometric() -> Result<(), String> {
    let text = "We may sell your personal information and browsing history to data brokers and retain biometric voiceprint templates indefinitely.";
    let rep = audit_text(text);
    let ids: Vec<&str> = rep.findings.iter().map(|f| f.rule_id.as_str()).collect();
    if !ids.contains(&"PRIV-01") || !ids.contains(&"PRIV-02") {
        return Err(format!("expected PRIV-01 & PRIV-02, got {:?}", ids));
    }
    Ok(())
}

fn build_zip_docx(xml: &str) -> Vec<u8> {
    let name = b"word/document.xml";
    let comp = deflate_stored(xml.as_bytes());
    let mut zip = Vec::new();
    zip.extend_from_slice(b"PK\x03\x04");
    zip.extend_from_slice(&20u16.to_le_bytes()); // version
    zip.extend_from_slice(&0u16.to_le_bytes()); // flags
    zip.extend_from_slice(&8u16.to_le_bytes()); // method 8 (deflate)
    zip.extend_from_slice(&0u16.to_le_bytes()); // time
    zip.extend_from_slice(&0u16.to_le_bytes()); // date
    zip.extend_from_slice(&0u32.to_le_bytes()); // crc
    zip.extend_from_slice(&(comp.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(xml.len() as u32).to_le_bytes());
    zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes()); // extra len
    zip.extend_from_slice(name);
    zip.extend_from_slice(&comp);
    zip
}

fn t10_docx_zip_deflate_ingest() -> Result<(), String> {
    let xml = "<w:document><w:body><w:p><w:r><w:t>Provider may train machine learning models on Customer Data.</w:t></w:r></w:p></w:body></w:document>";
    let docx = build_zip_docx(xml);
    let text = extract_docx_text(&docx)?;
    let rep = audit_text(&text);
    if !rep.findings.iter().any(|f| f.rule_id == "SAAS-01") {
        return Err(format!("docx ingest failed to flag SAAS-01: {}", text));
    }
    Ok(())
}

fn t11_pdf_flatedecode_ingest() -> Result<(), String> {
    let content =
        b"BT /F1 12 Tf (Landlord may enter the premises at any time without prior notice.) Tj ET";
    let comp = zlib_stored(content);
    let mut pdf = Vec::new();
    pdf.extend_from_slice(b"%PDF-1.7\n1 0 obj\n<< /Filter /FlateDecode /Length ");
    pdf.extend_from_slice(comp.len().to_string().as_bytes());
    pdf.extend_from_slice(b" >>\nstream\n");
    pdf.extend_from_slice(&comp);
    pdf.extend_from_slice(b"\nendstream\nendobj\n%%EOF\n");

    let text = extract_pdf_text(&pdf);
    let rep = audit_text(&text);
    if !rep.findings.iter().any(|f| f.rule_id == "FIN-05") {
        return Err(format!("pdf ingest failed to flag FIN-05: {}", text));
    }
    Ok(())
}

fn t12_html_strip_and_entities() -> Result<(), String> {
    let p = temp_file("t12.html");
    fs::write(
        &p,
        "<html><head><script>alert(1)</script></head><body><p>Our aggregate liability shall not exceed $100 for any claim.</p></body></html>",
    )
    .map_err(|e| e.to_string())?;
    let text = load_document_text(&p).map_err(|e| e.to_string())?;
    let _ = fs::remove_file(&p);
    let rep = audit_text(&text);
    if text.contains("alert(1)") || !rep.findings.iter().any(|f| f.rule_id == "SAAS-04") {
        return Err("HTML strip or SAAS-04 check failed".into());
    }
    Ok(())
}

fn t13_rights_shift_diff_and_html() -> Result<(), String> {
    let v1 =
        "1. Provider will not use Customer Data to train AI models.\n2. Standard venue applies.";
    let v2 = "1. Provider may in its sole discretion train machine learning models on Customer Data.\n2. All disputes go to mandatory binding arbitration with a class action waiver.";
    let d = diff_contracts(v1, v2);
    if d.score_delta <= 0 || d.added_hazards.len() < 2 || d.modal_shifts.is_empty() {
        return Err(format!(
            "expected positive risk delta & shifts, got {:?}",
            d
        ));
    }
    let html = d.render_html("v1.txt", "v2.txt");
    if !html.contains("SAAS-01") || !html.contains("DISP-01") {
        return Err("HTML diff report missing expected rules".into());
    }
    Ok(())
}

fn t14_redline_markdown_and_sarif() -> Result<(), String> {
    let rep = audit_text("Your aggregate liability cap is $100. We may permanently delete your data in our sole discretion.");
    let md = format_redline_markdown("tos.txt", &rep);
    let sarif = format_report_sarif("tos.txt", &rep);
    if !md.contains("Proposed Replacement") || !sarif.contains("\"version\":\"2.1.0\"") {
        return Err("redline or SARIF formatting failed".into());
    }
    Ok(())
}

fn t15_bill_dup_math_unbundle_upcode() -> Result<(), String> {
    let csv = "\
date,cpt,description,qty,unit_price,total
2026-03-10,80053,Comprehensive Metabolic Panel,1,180.00,180.00
2026-03-10,80048,Basic Metabolic Panel,1,95.00,95.00
2026-03-10,71045,Chest X-Ray,1,450.00,450.00
2026-03-10,71045,Chest X-Ray,1,450.00,450.00
2026-03-10,99214,Office Visit,2,150.00,420.00
";
    let audit = audit_bill_csv(csv);
    let ids: Vec<&str> = audit.findings.iter().map(|f| f.rule_id).collect();
    if !ids.contains(&"BILL-DUP")
        || !ids.contains(&"BILL-MATH")
        || !ids.contains(&"BILL-UNBUNDLE")
        || !ids.contains(&"BILL-UPCODE")
    {
        return Err(format!("expected all 4 BILL-* rules, got {:?}", ids));
    }
    if audit.flagged_overcharge_cents <= 0 {
        return Err("expected positive overcharge amount".into());
    }
    Ok(())
}

fn t16_bill_distinct_modifier_no_fp() -> Result<(), String> {
    let csv = "\
date,cpt,modifier,description,qty,unit_price,total
2026-03-10,71045,,Chest X-Ray morning,1,45.00,45.00
2026-03-10,71045,-76,Chest X-Ray repeat,1,45.00,45.00
";
    let audit = audit_bill_csv(csv);
    if audit.findings.iter().any(|f| f.rule_id == "BILL-DUP") {
        return Err("modifier -76 repeat procedure should not trigger BILL-DUP".into());
    }
    Ok(())
}

fn t17_bill_dispute_letter() -> Result<(), String> {
    let csv = "date,cpt,description,qty,unit_price,total\n2026-04-01,80053,CMP,1,20.00,20.00\n2026-04-01,80053,CMP,1,20.00,20.00\n";
    let letter = audit_bill_csv(csv).format_dispute_letter();
    if !letter.contains("BILL-DUP") || !letter.contains("$20.00") {
        return Err("dispute letter missing expected details".into());
    }
    Ok(())
}

fn t18_mcp_jsonrpc_roundtrip() -> Result<(), String> {
    let p = temp_file("t18.txt");
    fs::write(
        &p,
        "Provider may train AI foundation models on Customer Data without notice.",
    )
    .map_err(|e| e.to_string())?;
    let list = handle_mcp_request(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
        .ok_or("missing tools/list")?;
    if !list.contains("unclause_scan") || !list.contains("unclause_bill") {
        let _ = fs::remove_file(&p);
        return Err("tools/list incomplete".into());
    }
    let req = format!(
        r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"unclause_scan","arguments":{{"file":"{}"}}}}}}"#,
        p.display().to_string().replace('\\', "\\\\")
    );
    let call = handle_mcp_request(&req).ok_or("missing tools/call")?;
    let _ = fs::remove_file(&p);
    if !call.contains("SAAS-01") {
        return Err(format!("MCP scan missed SAAS-01: {}", call));
    }
    Ok(())
}

fn t19_eu_unfair_terms_detected() -> Result<(), String> {
    let text = "\
1. Vendor may increase prices at any time in its sole discretion.\n\n\
2. All goods are sold strictly as-is and we exclude all warranties including statutory guarantees with no replacement or refund.\n\n\
3. Customer agrees to waive the 14-day right of withdrawal for all orders.\n";
    let rep = audit_text(text);
    let ids: Vec<&str> = rep.findings.iter().map(|f| f.rule_id.as_str()).collect();
    if !ids.contains(&"EU-01") || !ids.contains(&"EU-04") || !ids.contains(&"EU-05") {
        return Err(format!("expected EU-01/EU-04/EU-05, got {:?}", ids));
    }
    Ok(())
}

fn t20_eu_statutory_rights_carveout_suppressed() -> Result<(), String> {
    let text = "1. Vendor may increase prices at any time upon 30 days prior written notice and you have the right to cancel free of charge.\n\n\
2. We exclude all warranties including statutory terms with no replacement or refund, except that this does not affect your statutory rights under EU or UK law.\n";
    let rep = audit_text(text);
    if rep
        .findings
        .iter()
        .any(|f| f.rule_id == "EU-01" || f.rule_id == "EU-04")
        || rep.suppressed_carveouts < 2
    {
        return Err(format!(
            "EU carve-outs should suppress EU-01/EU-04, got {:?} suppressed={}",
            rep.findings, rep.suppressed_carveouts
        ));
    }
    Ok(())
}

fn t21_custom_json_playbook_and_disable() -> Result<(), String> {
    let pb_json = r#"{
      "disable": ["SAAS-01"],
      "rules": [{
        "id": "CORP-01",
        "family": "corporate",
        "title": "Unapproved offshore data hosting",
        "severity": "high",
        "required_groups": [["host customer data", "store data"], ["any jurisdiction", "outside eu"]],
        "suppress_if_any": ["eu-only residency"],
        "explanation": "Violates EU-only hosting policy.",
        "redline": "Restrict hosting strictly to EU regions.",
        "statute": "Internal Security Policy 4.2"
      }]
    }"#;
    let pb = parse_json_playbook(pb_json)?;
    let doc = "Provider may train machine learning models on Customer Data and store data in any jurisdiction.";
    let rep = audit_text_with_playbook(doc, Some(&pb));
    let ids: Vec<&str> = rep.findings.iter().map(|f| f.rule_id.as_str()).collect();
    if ids.contains(&"SAAS-01") || !ids.contains(&"CORP-01") {
        return Err(format!(
            "JSON playbook expected CORP-01 without SAAS-01, got {:?}",
            ids
        ));
    }
    Ok(())
}

fn t22_custom_toml_playbook_and_disable() -> Result<(), String> {
    let pb_toml = r#"
disable = ["EMP-02"]

[[rules]]
id = "CORP-02"
family = "procurement"
title = "Net-90 payment term exceeds policy"
severity = "medium"
required_groups = [["net 90", "ninety days"], ["payment", "invoice"]]
suppress_if_any = ["net 30"]
explanation = "Payment window exceeds Net-45 corporate cap."
redline = "Revise invoice payment terms to Net 30."
statute = "Procurement Playbook §2"
"#;
    let pb = parse_toml_playbook(pb_toml)?;
    let doc = "1. Employee shall not compete for 12 months after termination.\n\n2. Buyer shall remit invoice payment within net 90 days.\n";
    let rep = audit_text_with_playbook(doc, Some(&pb));
    let ids: Vec<&str> = rep.findings.iter().map(|f| f.rule_id.as_str()).collect();
    if ids.contains(&"EMP-02") || !ids.contains(&"CORP-02") {
        return Err(format!(
            "TOML playbook expected CORP-02 without EMP-02, got {:?}",
            ids
        ));
    }
    Ok(())
}

fn temp_file(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("unclause-{}-{}", std::process::id(), name))
}

pub fn run_bench() -> Result<(), String> {
    // 250-clause synthetic MSA (~45 KB) + 200-line itemized medical bill
    let mut doc = String::new();
    for i in 1..=250 {
        doc.push_str(&format!(
            "{}. Standard commercial clause {} governing delivery, invoicing, and confidentiality between the parties.\n\n",
            i, i
        ));
    }
    doc.push_str("251. Provider may train machine learning models on Customer Data.\n\n");
    doc.push_str(
        "252. All disputes require mandatory binding arbitration and a class action waiver.\n\n",
    );

    let mut csv = String::from("date,cpt,description,qty,unit_price,total\n");
    for i in 1..=200 {
        csv.push_str(&format!(
            "2026-05-{:02},80053,Comprehensive Panel {},1,25.00,25.00\n",
            (i % 28) + 1,
            i
        ));
    }

    let iters = 100usize;
    let t0 = Instant::now();
    let mut last_findings = 0usize;
    for _ in 0..iters {
        let rep = audit_text(&doc);
        last_findings = rep.findings.len();
    }
    let scan_ms = (t0.elapsed().as_secs_f64() * 1000.0) / (iters as f64);

    let t1 = Instant::now();
    let mut bill_findings = 0usize;
    for _ in 0..iters {
        let b = audit_bill_csv(&csv);
        bill_findings = b.findings.len();
    }
    let bill_ms = (t1.elapsed().as_secs_f64() * 1000.0) / (iters as f64);

    println!("unclause benchmark (44 clause rules, 252-clause MSA & 200-line invoice):");
    println!(
        "  contract scan (252 clauses): {:.2} ms/doc ({:.0} docs/sec, {} findings)",
        scan_ms,
        1000.0 / scan_ms.max(0.001),
        last_findings
    );
    println!(
        "  bill audit (200 lines)     : {:.2} ms/bill ({:.0} bills/sec, {} findings)",
        bill_ms,
        1000.0 / bill_ms.max(0.001),
        bill_findings
    );
    Ok(())
}
