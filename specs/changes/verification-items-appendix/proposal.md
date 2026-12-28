---
reason: The appendix Verification Items collected not examined, not applicable, disabled and no-finding results in one dense list called "Other items". Readers could not see at a glance what the run had not examined, and most of the list named items that do not apply.
affected_ids: [REQ-040]
compatibility: Reports list these results in separate tables and only count the results that are not applicable. Tools that read the former list from the Markdown report must read the tables, or appsec-assessment.yaml for not applicable results. The YAML, SARIF, counts, exit codes and model calls stay the same. Saved reports change only when rendered again.
verification: Cover not examined, disabled and no-finding results per component, an item that is only not applicable and still a link target, and an item with different outcomes per component. Run make check-specs and the appendix, anatomy and controller fixture tests. No model calls.
---

# Separate tables instead of "Other items"

On 2026-12-23 the user approved dissolving "Other items": not examined items get a short table further up in the appendix, items without a finding or control a compact table at its end, and of the results that are not applicable the report keeps only the count.

Disabled items keep a table with their reasons, because REQ-040 requires a recorded reason to stay visible. A link to an item that is only counted leads to the sentence about the count.
