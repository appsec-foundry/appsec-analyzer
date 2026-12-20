---
reason: Injection findings, especially SQL injection and cross-site scripting, kept their full rating when the inserted values came only from constants or configuration that users cannot change. Reachability lowered no rating below High, and an unconfirmed SQL injection could still be promoted to Critical.
affected_ids: [REQ-009]
compatibility: No command, option, or saved-result format changes. A new assessment removes injection findings whose values are shown to be untainted and lists them as insecure practices without a finding, caps findings of unknown source at Medium, and reviews more findings. Finding counts, severity summaries, scores, and comparisons with earlier runs can shift. Earlier saved results keep their ratings.
verification: Not implemented yet. Implementation needs intended and negative cases for a constant, a property or environment value, configuration editable through the application, a database value, a request value through a service layer, a mix of constant and unknown values, and the Critical promotion of an unconfirmed SQL injection, across Java with Spring, Node.js, TypeScript, and Python. This change ran make check-specs and the tests that read the specification files.
---

# Rate injection findings by the source of their values

The user asked whether reachability affects the displayed rating and asked that SQL injection, cross-site scripting, and other injection findings are not rated as weaknesses when it is clear that their values are not tainted, for example because they come from a property file or constants. Every injection should be checked for this. The user approved the changed REQ-009 wording in the conversation, after two revisions. Implementation was not requested yet.

## Current behavior

- The model sets likelihood and impact. Reachability only orders findings and decides whether SQL injection is promoted to Critical or capped at High (`data/critical-criteria.yaml`); it lowers no rating below High.
- The tier insecure practice removes the CVSS score but keeps the severity on the finding card.
- The Critical promotion skips findings whose review was refuted or ambiguous, but not findings with the tier insecure practice, so a pattern hit can become Critical.
- No step checks whether inserted values come from constants, property files, or environment variables. The evidence review samples findings by severity and depth.

## Decisions

- Values from outside the system keep their rating. Database values, uploaded files, messages, other services, and configuration editable through the application count as outside input, so second-order injection stays a finding.
- Unknown source: at most Medium, marked for manual checking, never removed.
- Values shown to come only from constants or from configuration that users cannot change: no finding; the location is listed as an insecure practice without a finding. The user chose this over rating configuration-sourced values Low, accepting that changes by operators or insiders to such configuration are not rated.
- Removal needs cited evidence for every inserted value.
- The independent review covers every injection finding that remains a finding, not the removed ones, to limit model cost.
- Lowering ratings for routes that need a login or services reachable only internally was left out and would need its own requirement.

## Risks raised

- More model calls for injection findings that today fall outside the review sample, mostly confirmed Medium findings.
- A real injection whose source the review cannot establish drops to Medium but stays visible for manual checking.
- A wrong review could remove a real finding; the location stays listed as an insecure practice.
- No new kinds of data go to models.
