---
reason: The evidence review leaves findings open when the deciding source was not in front of it, so readers have to look it up themselves. In the Juice Shop run 20261222-214156_dev_7d708f1c, 23 of 123 findings stayed open, and 17 of them name missing source as the reason. One of them, T-012, is a false positive that alone supports a main concern and a P1 fix.
affected_ids: [REQ-056]
compatibility: New requirement, not implemented yet. Once implemented, assessments at standard and thorough depth make additional model calls, and finding counts, ratings and main concerns can differ from earlier runs of the same source. Saved results stay valid. Commands, credentials and quick depth do not change.
verification: The specification check covers this change. No test covers the requirement yet, so its binding is advisory and names no guard. The implementation needs offline tests for the cases listed in the acceptance section. A comparison of runs with and without the follow-up needs the user's request and a cost limit.
---

# Follow up on open findings

Adds REQ-056: when the evidence review leaves a finding open, the assessment looks for the evidence that was missing, and the report shows the finding as confirmed, contradicted, or still open. This change adds the requirement only.

## Decisions

The user approved the wording and acceptance points on 2026-12-23.

- **A second round of the evidence review, not a new phase.** One place then covers findings of the survey, the scanners and verification, and injection findings from abuse cases. The most severe findings of the whole run do not come first; if the budget runs out, a severe finding can miss its follow-up.
- **Contradicted findings stay visible.** They keep their reason and stop counting, as contradicted verification findings already do, so a reader can catch a wrong contradiction.
- **Existing report labels.** A label such as "code verified" could be mistaken for a runtime result.
- **In Analyzer, not in AppSec Verifier.** Ratings and main concerns build on the findings, and a confirmed Verifier result means that the running application showed the weakness.

## Risks raised

- **Cost.** The estimate of USD 0.50 to 1.50 per Juice Shop run is not measured. The run named above cost USD 18.68.
- **Wrong contradictions.** A real weakness could lose its rating. A [blind trial](../../../docs/internal/analysis/open-findings-review-handover-2026-12-23.md#trial-result) with 43 open findings had none, but it was small.
- **Limited independence.** The same model reads more source; it is no second opinion from another method.
- **Data.** More source from the selected repositories reaches the model, but no other data.
- **Comparability.** Finding counts and severities differ from earlier runs.

The trial settled 24 of 43 findings, 14 of 31 for Juice Shop. Its reviewers read source freely, and its findings predate the larger read limits for injection findings of 2026-12-16, so about 45% is the more realistic expectation.

## Stop criteria

Drop the follow-up if a comparison run settles less than about a third of the open findings, contradicts a real weakness, or costs clearly more than USD 1.50 per Juice Shop run.

## Rejected alternatives

- **More read rounds for every finding in the first round.** Injection findings already get three rounds and stay open about as often as the others.
- **A separate step before findings are merged.** It could take the most severe findings first, but needs a second place for verification findings.
