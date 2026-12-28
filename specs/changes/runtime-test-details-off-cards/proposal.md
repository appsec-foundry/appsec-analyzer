---
reason: Finding cards printed the unknowns of `verification_context` as "open questions". In the Juice Shop run of 2026-12-23, 70 of 112 cards carried 98 such notes, mostly about source the model was not given ("not served", "not read"). They say nothing about the application and readers could not understand them. The user asked to improve the Analyzer so that reports no longer contain this line.
affected_ids: [REQ-049]
compatibility: Newly rendered reports omit the "Runtime-test details" line on finding cards. The count in the findings overview, YAML, SARIF and pentest tasks stay unchanged, so runtime tests keep every recorded detail. Saved Markdown is not rewritten. No model calls, schema fields or data sent to hosts change.
verification: tests/test_compose_threat_model.py checks that the overview still counts the four context states, that no card shows variants, unknowns or the gap note, and that rendering leaves the model unchanged. make check-specs checks the acceptance section and this proposal.
---

# Keep runtime-test details off finding cards

Changes the acceptance rule of REQ-049 for finding cards. The requirement text stays as it is: it promises the details to people who plan a runtime test and the count in the findings register, and both remain. Replaces the card part of [runtime-test-details-overview](../runtime-test-details-overview/proposal.md).

## Decisions

- The line is removed rather than reworded. Rewording would need changed model instructions and would keep long cards.
- "Exploitation" and "Check first" on the card still state what is unconfirmed and what the reader should check.

## Risks raised

- A few notes that could help a reader, such as a server-side check that was not read, appear only in YAML.
