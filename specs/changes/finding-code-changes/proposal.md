---
reason: Developers could not see what to change in their code. In the Juice Shop assessment of 2026-11-12, 164 of 168 fixes repeated a single finding, none showed code, and the concrete steps for a finding stood about 3,000 lines away from it in the Mitigation Register.
affected_ids: [REQ-012]
compatibility: Saved assessments without proposed changes stay readable and show their steps. Fix IDs stay stable for exports and the review handoff. Proposing changes adds model output and may read more source of the assessed repository; analysis jobs whose request changes run again on --resume.
verification: make check-specs BASE=7163551c and the tests that read the changed specification files. The implementation needs intended and negative cases for source matching, unknown helper locations, runs without a catalog, proposed code that tries to end its block, and older assessments. No live assessment runs for this change.
---

# Show the fix on the vulnerable code

On 2026-12-05 the user approved this REQ-012 wording: "Findings describe how an attack could work and what damage it could do, mark the vulnerable code, and show the fix as a change to that code, built from what the project already uses and, when a requirements catalog is configured, from its requirements." It replaces "Findings describe how an attack could work, what damage it could do, and what developers need to change."

The approved acceptance points are in the acceptance contract: affected lines with line numbers at every severity; the fix as a change on those lines that must match the examined source, with steps when it cannot; frameworks, helpers, and conventions found in the repository; catalog requirements and prescribed implementations only when a catalog is configured; and an untested label, a check for every fix, and each fix shown once with its finding. The contract adds two rules from the demo the user reviewed: a finding that an existing control may already prevent gets no proposed change, and model-proposed code is validated, encoded, and never run.

The user was shown these risks before approving:

- Model cost: proposed changes add model output and possibly a step that reads route registrations, helpers, and catalog guidance. The amount is not measured yet. A first stage limited to Critical and High findings (71 of 126 in the Juice Shop assessment) was offered to cap cost. The user questioned that limit, and the approved wording applies at every severity. The first live run the user starts measures the cost.
- Data: there is no new recipient. The model may read more source of the assessed repository under the existing source admission and secret filtering. Catalog text already reaches the survey.
- Wrong fixes: developers may copy a plausible but wrong change. Source matching, the existence check for named helpers, the untested label, and the check step limit this risk; they do not prove a change correct.
- Report safety: proposed code is untrusted model output and must not end its code block or add markup.
- Compatibility: older assessments show their steps. Fix IDs remain for SARIF, pentest tasks, the review handoff, and the priority tables. A changed request identity reruns accepted analysis jobs on --resume.

This change records the requirement only. The REQ-012 binding keeps its partial coverage; the implementation adds its guards.
