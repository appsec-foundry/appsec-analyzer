---
reason: Incomplete source decisions could hide injection findings or confirm protected paths. Reviewers need to see the individual inputs and their safeguards in reports and follow their evidence in SARIF.
affected_ids: [REQ-009, REQ-054, REQ-014]
compatibility: New assessments can retain more findings, change ratings and record the registration of each route at shared entry points. Existing saved results remain readable. SARIF adds code flows where the input review recorded locations.
verification: Exercise multilingual source examples, incomplete and conflicting decisions, review reuse, per-route display and ordered SARIF locations. Check report reference outputs and run make check-analyzer against the starting dev commit.
---

# Follow injection inputs through review and reporting

The user approved the three additions to the requirement wording and requested implementation on a feature branch. The smaller alternative was to repair the defects and add tests only.

Additional candidates and independent reviews can send more source to the selected provider and consume more of the authorized budget. Report and SARIF files can grow. The user accepted those effects. No new host, credentials or greater source access are needed. Live measurements still require a separately authorized budget.
