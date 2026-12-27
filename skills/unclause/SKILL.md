---
name: unclause
description: Audit contracts, employment agreements, leases, and Terms of Service (.txt, .md, .html, .docx, .pdf) offline across 44 US/EU/UK clause rules (plus custom JSON/TOML playbooks) with statutory carve-out suppression, counter-redlines, SARIF export, and rights-shift diffs.
---

# unclause

Audit contracts and Terms of Service locally with zero network calls:

```bash
unclause scan agreement.docx
unclause scan agreement.pdf --rules playbook.toml --format sarif
unclause redline agreement.docx -o redline.md
unclause diff tos-v1.html tos-v2.html --html rights-shift.html
```
