---
reason: Seven decision-register rows cited test files, documents, or a constant that this repository does not contain, so readers followed dead links and the register tests failed.
affected_ids: [CR-1, OR-1, FE-5, MR-1, AS-1, EX-1, EX-2]
compatibility: No decision, behavior, or saved result changes. Only references change, and OR-1 loses the clause naming `AGENT_TOOL_OWNERS`.
verification: tests/test_decision_register.py and make check-specs.
---

# Remove dead references from the decision register

The operator confirmed this wording on 2026-12-08.

- CR-1, FE-5, MR-1, and AS-1 no longer name a rationale document.
- OR-1 no longer names a rationale document, marks its guard as not located, and reads: "Within an assessment, the deterministic controller launches every model role itself; no agent may recurse through `Agent`".
- EX-1 keeps `tests/test_org_profile_schema.py` as its only guard.
- EX-2 marks its guard as not located.

OR-1 and EX-2 therefore show openly that no test is known to protect them.
