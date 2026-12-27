<p align="center">
  <img src="./assets/banner.svg" alt="unclause — Offline Contract, ToS, and Invoice Auditor" width="100%" />
</p>

`unclause` audits contracts, Terms of Service, employment agreements, leases, and itemized medical/vendor bills locally in a single 522 KB Rust binary with zero external crates and zero network calls.

It reads `.txt`, `.md`, `.html`, `.docx` (ZIP + clean-room RFC 1951 inflate), `.pdf` (`/FlateDecode` text streams), and `.csv` directly from disk so confidential agreements and hospital statements never leave your machine.

## What it catches

- **44 clause rules with carve-out suppression & custom playbooks (`src/rules.rs`, `src/playbook.rs`):** Checks employment (`EMP-01..08`), SaaS/AI (`SAAS-01..08`), dispute resolution (`DISP-01..07`), finance/leases (`FIN-01..07`), privacy (`PRIV-01..06`), and EU/UK Unfair Contract Terms (`EU-01..08`, Directive 93/13/EEC & UK CRA 2015). Supports `--rules <playbook.json|.toml>` overlays to add corporate rules or disable built-in rules. Suppresses false positives when an explicit statutory carve-out or negation is present in the same clause (for example, `Cal. Lab. Code § 2870` on IP assignment, `"will not use Customer Data to train"` on AI clauses, `"opt out within 30 days"` on arbitration, `"does not affect your statutory rights"` on EU/UK warranties, or NLRA/SEC whistleblower carve-outs on non-disparagement).
- **Counter-redlines & SARIF (`unclause redline`, `unclause scan --format sarif`):** Emits replacement wording with statutory references in Markdown, JSON, or SARIF 2.1.0.
- **Rights-shift diffing (`unclause diff old new --html out.html`):** Compares two contract or ToS versions, computes the risk-score delta, and isolates newly introduced hazards and modal shifts (`sole discretion`, `without notice`, `irrevocable`).
- **Medical & vendor bill auditing (`unclause bill invoice.csv --dispute-letter`):** Detects duplicate CPT/SKU entries (`BILL-DUP`, respecting `-59`/`-25`/`-76`/`-77`/`-91` distinct-procedure modifiers), `qty * unit_price != total` arithmetic errors (`BILL-MATH`), NCCI-style unbundled CPT pairs (`BILL-UNBUNDLE`, such as `80053` + `80048`/`82947`), and >3x CMS Medicare national benchmark markups (`BILL-UPCODE`), generating an itemized dispute letter with dollar totals.

## Usage

```bash
# Audit a Word contract or PDF offline
unclause scan offer-letter.docx
unclause scan vendor-msa.pdf --format sarif --fail-on high

# Generate drop-in counter-redlines with statutory notes
unclause redline offer-letter.docx -o redline.md

# Compare two Terms of Service revisions
unclause diff tos-2025.html tos-2026.html --html rights-shift.html

# Audit an itemized medical/vendor CSV bill and draft a dispute letter
unclause bill er-statement.csv
unclause bill er-statement.csv --dispute-letter

# Audit with a custom JSON/TOML corporate playbook
unclause scan vendor-msa.pdf --rules corp-playbook.toml --format sarif --fail-on high

# List all 44 built-in rules (plus optional overlay)
unclause rules
```

## Benchmarks

Measured on Apple M2 via `unclause bench`:

| Workload | Latency | Throughput |
| :--- | ---: | ---: |
| 252-clause MSA scan (36 rules) | **0.39 ms/doc** | `2,568 docs/sec` |
| 200-line itemized CSV bill audit | **0.17 ms/bill** | `5,820 bills/sec` |

## Installation

Download prebuilt binaries and `SHA256SUMS` from [Releases](https://github.com/Uhudsavasindankacanokcu2/unclause/releases), install via Homebrew:

```bash
brew install Uhudsavasindankacanokcu2/tap/unclause
```

or build from source:

```bash
git clone https://github.com/Uhudsavasindankacanokcu2/unclause.git
cd unclause
make install
```

## MCP Server & Hooks

`unclause` exposes `unclause_scan`, `unclause_redline`, `unclause_diff`, and `unclause_bill` over stdio JSON-RPC 2.0 (`unclause mcp`), plus `unclause hook stop --fail-on high` for checking generated contract text on stdin. Plugin manifests (`plugin.json`, `mcp_config.json`, `.claude-plugin/plugin.json`, `.cursor-plugin/plugin.json`, `rules/AGENTS.md`, `skills/unclause/SKILL.md`, `skills/unclause-bill/SKILL.md`) are included at the repository root.

## CLI Reference

| Command | Purpose |
| :--- | :--- |
| `unclause scan <FILE> [--rules PLAYBOOK] [--format text\|json\|sarif] [--fail-on low\|medium\|high\|critical]` | Audit `.txt`, `.md`, `.html`, `.docx`, or `.pdf` across 44 rules |
| `unclause redline <FILE> [--rules PLAYBOOK] [--format md\|json] [-o OUT]` | Generate counter-redline clauses and statutory notes |
| `unclause diff <OLD> <NEW> [--rules PLAYBOOK] [--html OUT.html] [--json]` | Diff two revisions for risk deltas and modal shifts |
| `unclause bill <INVOICE.csv> [--dispute-letter] [--json]` | Audit itemized CSV bills for duplicates, math, unbundling, and markups |
| `unclause rules [--rules PLAYBOOK]` | Print all 44 clause rules and statutory citations |
| `unclause hook stop [--fail-on high\|critical]` | Stop-hook check on stdin JSON/text |
| `unclause mcp` | Start stdio JSON-RPC 2.0 MCP server |
| `unclause selftest` | Run 22 built-in tests |
| `unclause bench` | Run contract and invoice benchmarks |

## Verification

```bash
cargo clippy --all-targets -- -D warnings
cargo test
unclause selftest
```

## Disclaimer & License

`unclause` is a static rule engine, not legal advice. Have qualified counsel review material agreements. Released under MIT ([LICENSE](./LICENSE)).
