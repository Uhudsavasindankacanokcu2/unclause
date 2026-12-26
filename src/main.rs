use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process;

use unclause::bill::audit_bill_csv;
use unclause::diff::diff_contracts;
use unclause::hook::run_stop_hook;
use unclause::ingest::load_document_text;
use unclause::mcp::serve_stdio;
use unclause::redline::{
    format_redline_markdown, format_report_human, format_report_json, format_report_sarif,
};
use unclause::rules::{audit_text, Severity, RULES};
use unclause::selftest::{run_bench, run_selftest};

const VERSION: &str = "1.0.0";

fn print_help() {
    println!(
        "unclause {VERSION} — Offline contract, Terms-of-Service, and itemized bill auditor

USAGE:
  unclause <COMMAND> [ARGS]

COMMANDS:
  scan <FILE> [--format text|json|sarif] [--fail-on low|medium|high|critical]
                        Audit a .txt, .md, .html, .docx, or .pdf document across 36 rules
  redline <FILE> [--format md|json] [-o <OUT>]
                        Generate counter-redline replacement language and statutory notes
  diff <OLD> <NEW> [--html <OUT.html>] [--json]
                        Compare two contract/ToS revisions for rights shifts and new hazards
  bill <INVOICE.csv> [--dispute-letter] [--json]
                        Audit medical or vendor CSV bills for duplicates, math errors, NCCI unbundling, and markups
  rules                 List all 36 built-in clause rules with severities and statutory references
  hook stop [--fail-on high|critical]
                        Stop-hook verifier reading JSON/text from stdin
  mcp                   Run stdio JSON-RPC 2.0 MCP server
  selftest              Run 18 built-in verification tests
  bench                 Run contract scan and invoice audit benchmark

FLAGS:
  -h, --help            Print help
  -V, --version         Print version"
    );
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print_help();
        return;
    }
    if args[0] == "-V" || args[0] == "--version" {
        println!("unclause {}", VERSION);
        return;
    }

    let cmd = args[0].as_str();
    let rest = &args[1..];
    if rest.iter().any(|a| a == "-h" || a == "--help") {
        print_help();
        return;
    }

    let code = match cmd {
        "scan" => cmd_scan(rest),
        "redline" => cmd_redline(rest),
        "diff" => cmd_diff(rest),
        "bill" => cmd_bill(rest),
        "rules" => cmd_rules(),
        "hook" => cmd_hook(rest),
        "mcp" => match serve_stdio() {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("mcp error: {}", e);
                1
            }
        },
        "selftest" => {
            println!("Running unclause {} self-tests...", VERSION);
            match run_selftest() {
                Ok(n) => {
                    println!("All {}/{} self-tests passed.", n, n);
                    0
                }
                Err(e) => {
                    eprintln!("{}", e);
                    1
                }
            }
        }
        "bench" => match run_bench() {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("bench error: {}", e);
                1
            }
        },
        other => {
            eprintln!("unknown command: {} (run `unclause --help`)", other);
            2
        }
    };
    process::exit(code);
}

fn parse_severity(s: &str) -> Option<Severity> {
    match s.to_lowercase().as_str() {
        "low" => Some(Severity::Low),
        "medium" => Some(Severity::Medium),
        "high" => Some(Severity::High),
        "critical" => Some(Severity::Critical),
        _ => None,
    }
}

fn cmd_scan(args: &[String]) -> i32 {
    let mut file: Option<String> = None;
    let mut fmt = String::from("text");
    let mut fail_on: Option<Severity> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--format" | "-f" if i + 1 < args.len() => {
                fmt = args[i + 1].to_lowercase();
                i += 2;
            }
            "--json" => {
                fmt = "json".into();
                i += 1;
            }
            "--fail-on" if i + 1 < args.len() => {
                fail_on = parse_severity(&args[i + 1]);
                i += 2;
            }
            other if file.is_none() => {
                file = Some(other.to_string());
                i += 1;
            }
            _ => i += 1,
        }
    }
    let Some(path_str) = file else {
        eprintln!("usage: unclause scan <FILE> [--format text|json|sarif] [--fail-on high]");
        return 2;
    };
    let text = match load_document_text(Path::new(&path_str)) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("failed to read {}: {}", path_str, e);
            return 1;
        }
    };
    let rep = audit_text(&text);
    match fmt.as_str() {
        "json" => println!("{}", format_report_json(&path_str, &rep)),
        "sarif" => println!("{}", format_report_sarif(&path_str, &rep)),
        _ => println!("{}", format_report_human(&path_str, &rep)),
    }
    if let Some(min_sev) = fail_on {
        if rep.findings.iter().any(|f| f.severity >= min_sev) {
            return 1;
        }
    }
    0
}

fn cmd_redline(args: &[String]) -> i32 {
    let mut file: Option<String> = None;
    let mut fmt = String::from("md");
    let mut out_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--format" | "-f" if i + 1 < args.len() => {
                fmt = args[i + 1].to_lowercase();
                i += 2;
            }
            "--json" => {
                fmt = "json".into();
                i += 1;
            }
            "-o" | "--out" if i + 1 < args.len() => {
                out_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            other if file.is_none() => {
                file = Some(other.to_string());
                i += 1;
            }
            _ => i += 1,
        }
    }
    let Some(path_str) = file else {
        eprintln!("usage: unclause redline <FILE> [--format md|json] [-o OUT]");
        return 2;
    };
    let text = match load_document_text(Path::new(&path_str)) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("failed to read {}: {}", path_str, e);
            return 1;
        }
    };
    let rep = audit_text(&text);
    let content = if fmt == "json" {
        format_report_json(&path_str, &rep)
    } else {
        format_redline_markdown(&path_str, &rep)
    };
    if let Some(p) = out_path {
        if let Err(e) = fs::write(&p, content) {
            eprintln!("failed to write {}: {}", p.display(), e);
            return 1;
        }
        println!("Wrote redline report to {}", p.display());
    } else {
        println!("{}", content);
    }
    0
}

fn cmd_diff(args: &[String]) -> i32 {
    let mut files = Vec::new();
    let mut html_out: Option<PathBuf> = None;
    let mut json_out = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--html" if i + 1 < args.len() => {
                html_out = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--json" => {
                json_out = true;
                i += 1;
            }
            other => {
                files.push(other.to_string());
                i += 1;
            }
        }
    }
    if files.len() < 2 {
        eprintln!("usage: unclause diff <OLD> <NEW> [--html out.html] [--json]");
        return 2;
    }
    let old_t = match load_document_text(Path::new(&files[0])) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("failed to read {}: {}", files[0], e);
            return 1;
        }
    };
    let new_t = match load_document_text(Path::new(&files[1])) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("failed to read {}: {}", files[1], e);
            return 1;
        }
    };
    let d = diff_contracts(&old_t, &new_t);
    if let Some(p) = html_out {
        if let Err(e) = fs::write(&p, d.render_html(&files[0], &files[1])) {
            eprintln!("failed to write {}: {}", p.display(), e);
            return 1;
        }
        println!("Wrote HTML rights-shift report to {}", p.display());
    }
    if json_out {
        println!("{}", d.to_json());
    } else {
        println!("{}", d.format_human());
    }
    0
}

fn cmd_bill(args: &[String]) -> i32 {
    let mut file: Option<String> = None;
    let mut letter = false;
    let mut json_out = false;
    for a in args {
        match a.as_str() {
            "--dispute-letter" => letter = true,
            "--json" => json_out = true,
            other if file.is_none() => file = Some(other.to_string()),
            _ => {}
        }
    }
    let Some(path_str) = file else {
        eprintln!("usage: unclause bill <INVOICE.csv> [--dispute-letter] [--json]");
        return 2;
    };
    let raw = match fs::read_to_string(&path_str) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("failed to read {}: {}", path_str, e);
            return 1;
        }
    };
    let audit = audit_bill_csv(&raw);
    if letter {
        println!("{}", audit.format_dispute_letter());
    } else if json_out {
        println!("{}", audit.to_json());
    } else {
        println!("{}", audit.format_human());
    }
    0
}

fn cmd_rules() -> i32 {
    for r in RULES {
        println!(
            "{:<8} [{:<8}] ({:<10}) {}  [{}]",
            r.id,
            r.severity.as_str(),
            r.family,
            r.title,
            r.statute
        );
    }
    0
}

fn cmd_hook(args: &[String]) -> i32 {
    if args.first().map(|s| s.as_str()) != Some("stop") {
        eprintln!("usage: unclause hook stop [--fail-on high|critical]");
        return 2;
    }
    let mut fail_on = Severity::High;
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--fail-on" && i + 1 < args.len() {
            if let Some(s) = parse_severity(&args[i + 1]) {
                fail_on = s;
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    match run_stop_hook(fail_on) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("hook error: {}", e);
            1
        }
    }
}
