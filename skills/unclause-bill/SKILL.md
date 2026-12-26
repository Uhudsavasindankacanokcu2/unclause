---
name: unclause-bill
description: Audit itemized medical and vendor CSV bills for duplicate charges, line-item math errors, NCCI unbundled CPT pairs, and outlier markups against Medicare reference rates, emitting a dispute letter.
---

# unclause-bill

Audit itemized CSV statements offline and generate an itemized dispute letter:

```bash
unclause bill hospital-statement.csv
unclause bill hospital-statement.csv --dispute-letter
```
