---
reason: The report did not show whether a finding's exploitation is confirmed or only an insecure practice is shown, and it did not show the traced data flow of a confirmed injection finding. Both were stored in the structured result only.
affected_ids: [REQ-008, REQ-054]
compatibility: No command, option, or saved-result format changes. Re-rendering or exporting a saved result shows the evidence tier on each finding and, where present, the stored trace, so finding cards become a few lines longer. SARIF results gain the tier as a property. No model calls.
verification: Not implemented yet. Implementation needs intended and negative cases for a card with a trace, a card without a trace, an insecure-practice card without CVSS, trace text containing Markdown or HTML that stays plain text, matching output in Markdown, HTML, and PDF, and the SARIF property. This change ran make check-specs and the tests that read the specification files.
---

# Show the evidence tier and the traced data flow in the report

The user asked how the report presents injection findings after the [REQ-009 change](../injection-evidence-tier/proposal.md), and approved the added REQ-008 and REQ-054 sentences in the conversation. Implementation was not requested yet.

## Findings that led to the change

The Markdown report rendered offline from the recorded Juice Shop run (`tests/fixtures/full-run/juice-shop-20261209`) showed:

- No renderer reads `mechanism_trace`. For F-008 the stored trace from `routes/search.ts:21` through the ineffective truncation at line 22 to the query at line 23 appears only in the YAML; the card shows the model's issue text.
- The card does not show the evidence tier. F-025 has the tier insecure practice, yet its card reads "High" and "Reliability: High · confirmed by a model review", like a confirmed exploitable finding.
- Findings the review could not confirm are already clearly marked, as on F-037.

## Decisions

- Show the tier on every finding and the trace on every finding that has one, in HTML, Markdown, and PDF, and carry the tier in SARIF.
- Reliability (REQ-047) stays separate: it says how sure the report is that the weakness is real, while the tier says whether exploitation is shown.

## Risks raised

- Finding cards become two to four lines longer.
- The trace contains model and repository text and must render as plain text.
- Saved results look different after a new export; their format does not change.
