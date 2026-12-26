# Changelog

## v1.0.0 - 2026-12-27

- Initial zero-dependency Rust release (`522 KB` stripped binary, `0` crates).
- Offline ingestion for `.txt`, `.md`, `.html`, `.docx` (ZIP + RFC 1951 inflate + XML `<w:t>`), `.pdf` (`/FlateDecode` + `Tj`/`TJ`), and `.csv`.
- 36 clause rules across employment (`EMP-01..08`), SaaS/AI (`SAAS-01..08`), dispute resolution (`DISP-01..07`), lease/finance (`FIN-01..07`), and privacy (`PRIV-01..06`) with clause-local statutory carve-out and negation suppression.
- Counter-redline Markdown/JSON generator (`redline`), SARIF 2.1.0 output (`scan --format sarif`), and rights-shift revision differ (`diff --html`).
- Itemized medical & vendor CSV bill auditor (`bill`) detecting duplicate charges (`BILL-DUP`), arithmetic errors (`BILL-MATH`), NCCI unbundled CPT pairs (`BILL-UNBUNDLE`), and >3x Medicare benchmark markups (`BILL-UPCODE`) with `--dispute-letter`.
- Stop hook (`hook stop`), stdio JSON-RPC 2.0 MCP server (`mcp`), 18 self-tests (`selftest`), and benchmark (`bench`).
