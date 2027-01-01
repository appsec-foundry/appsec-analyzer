---
reason: On 2027-01-01 a finished analysis that had cost USD 9.07 ended without a report because one link in it had no target.
affected_ids: [REQ-021]
compatibility: No file format, flag or exit code changes. Runs that stopped over such a flaw now complete with a warning. The step makes no model call.
verification: make check-specs; tests/test_final_render_guards.py covers flaws that no longer block, the repair of dead links, and missing content that still blocks.
---

# Report layout flaws do not stop a finished assessment

On 2027-01-01 the user approved this addition to REQ-021: "A flaw that affects only the navigation or layout of the report does not stop a finished assessment. Analyzer repairs it where it can and names it when the run ends."

The user was told that missing content and exposed passwords still stop the run. Wrong table columns therefore keep stopping it as well: the check cannot tell a renamed column from a missing one.
