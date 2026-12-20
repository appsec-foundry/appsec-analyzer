---
reason: The reference Juice Shop run (GitHub Actions 50519315844, 2026-12-19) recorded runtime-test details for only 53 of 144 findings, but neither the report nor the verifier could tell a finding without details from one without a request variant. The user asked to show these counts in the findings register so progress on missing details can be measured, and approved the wording on 2026-12-20.
affected_ids: [REQ-049]
compatibility: Newly rendered reports get one count line in the findings overview and an open-questions line on cards whose context has its own unknowns or variants. YAML, SARIF, pentest tasks and saved Markdown stay unchanged; `export` keeps reusing saved Markdown. No model calls, schema fields or data sent to hosts are added. Older assessments without `verification_context`, or with the gap note, count as without details.
verification: tests/test_compose_threat_model.py checks the four context states (missing field, gap note, real empty list, variants) count 1 / 1 / 2, that the gap note never appears as an open question, that model text stays text, that rendering twice gives the same counts without changing the model, and that an empty register shows no count line. tests/test_verification_context.py checks the classification and that a gap note gives way to another part's context when findings are combined. make check-specs checks the changed requirement, acceptance section and this proposal.
---

# Runtime-test details in the findings register

Extends REQ-049 by one half sentence in `requirements.md` and one paragraph in its acceptance section. Plan: `../appsec-analyzer-test/docs/umsetzungsplan-analyzer-evidenz-und-verifikationskontext.md`, work package C.

## Decisions

Approved by the user on 2026-12-20:

- Wording: "and the findings register shows for how many findings these details were recorded."
- Categories: with variants, without a variant, without details. The controller's gap notes (no context supplied, context removed after validation failed) count as without details, never as "no variant".
- The counts sit next to the findings overview and say that they are not test results. Cards show the context's own open questions as text.

## Risks raised

- No model cost and no data sent to models or other hosts.
- Saved results stay unchanged; only newly rendered reports show the line. `export` reuses saved Markdown, so older reports show the counts only after a new render.
- A higher count of findings with variants says nothing about detection quality or later runtime confirmation.
- Simpler variant considered: an offline counting script instead of a report feature.
