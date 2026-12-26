# unclause offline contract and bill audit workflow

When reviewing contracts, Terms of Service, employment agreements, leases, or itemized invoices:

1. **Audit offline first:** run `unclause scan <file>` (or MCP tool `unclause_scan`) on `.txt`, `.md`, `.html`, `.docx`, or `.pdf` files without uploading confidential text to external services.
2. **Generate counter-redlines:** run `unclause redline <file> -o redline.md` (or `unclause_redline`) for drop-in replacement language and statutory references.
3. **Track Terms-of-Service changes:** run `unclause diff <old> <new> --html diff.html` (or `unclause_diff`) to catch newly added arbitration, AI-training, or liability-cap regressions.
4. **Verify itemized bills:** run `unclause bill <invoice.csv> --dispute-letter` (or `unclause_bill`) to detect duplicate CPT/SKU entries, arithmetic errors, NCCI unbundling, and benchmark markups.
