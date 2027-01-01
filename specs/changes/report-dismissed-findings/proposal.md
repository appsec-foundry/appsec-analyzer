---
reason: The report counted and described findings that its own evidence review had contradicted. In a saved assessment of a training application 15 of 135 findings were contradicted, among them 7 of 10 Critical ones, and 5 of 8 attack walkthroughs described such a finding. Readers also met two different totals, repeated statements and notes about the analysis itself before the findings.
affected_ids: [REQ-040, REQ-047, REQ-012, REQ-056]
compatibility: Reports show fewer findings than earlier reports of the same model, because contradicted ones are listed apart and count nowhere. The finding totals on the console and in the overview fall likewise. The saved model, SARIF and the exit codes stay the same. The report no longer has the section Critical Findings by Root Cause, so links to it and the fragment ms-critical-attack-tree.json lose their target; the fragment type critical-attack-tree is no longer accepted. The Reliability line of a finding card is part of its Code check line. Earlier saved assessments can be rendered again.
verification: Cover a contradicted finding in the counts, the threat paths, the walkthroughs, the mitigation register and the list at the end of the register, a path and a measure that only such findings support, and a report without one. Render sections of a saved assessment before and after. Run make check-specs and the tests of the changed modules. No model run.
---

# List contradicted findings apart and shorten the report

On 2026-12-31 the user asked how the result reports can be made shorter and clearer for their readers, limited to places where it helps, such as needless technical detail. The user approved the list of changes and then the new wording of REQ-040.

The user was told this risk: when the evidence review is wrong, a real weakness is less visible than before. Each contradicted finding therefore stays in the report with its location and reason, the verdict names their number, and YAML and SARIF keep them with all details. Findings the review left undecided are unaffected and keep counting.

Unchanged on purpose: the security architecture chapter, abuse cases, appendices, mitigation register layout, code excerpts, data flows and proposed changes.
