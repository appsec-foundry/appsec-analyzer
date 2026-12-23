---
reason: The evidence review leaves findings open when the deciding source was not in front of it, so readers have to look it up themselves. In the Juice Shop run 20261222-214156_dev_7d708f1c, 23 of 123 findings stayed open, and 17 of them name missing source as the reason. One of them, T-012, is a false positive that alone supports a main concern and a P1 fix.
affected_ids: [REQ-056]
compatibility: Assessments at standard and thorough depth make additional model calls, and finding counts, ratings and main concerns can differ from earlier runs of the same source. The model gains the optional field meta.evidence_follow_up, and evidence_review_contradicted can now appear on survey and scanner findings. Saved results stay valid; without the field the report states no counts. Commands, credentials and quick depth do not change.
verification: Offline tests with scripted model answers cover the cases listed in the acceptance section, including one whole run up to the report. The binding is partial, because no run with a real model has measured how many findings the follow-up settles, how often it contradicts a real weakness, or what it costs. That comparison needs the user's request and a cost limit.
---

# Follow up on open findings

Adds REQ-056: when the evidence review leaves a finding open, the assessment looks for the evidence that was missing, and the report shows the finding as confirmed, contradicted, or still open. This change adds the requirement and implements it.

## Decisions

The user approved the wording and acceptance points on 2026-12-23.

- **A second round of the evidence review, not a new phase.** One place then covers findings of the survey, the scanners and verification, and injection findings from abuse cases. The most severe findings of the whole run do not come first; if the budget runs out, a severe finding can miss its follow-up.
- **Contradicted findings stay visible.** They keep their reason and stop counting, as contradicted verification findings already do, so a reader can catch a wrong contradiction.
- **Existing report labels.** A label such as "code verified" could be mistaken for a runtime result.
- **In Analyzer, not in AppSec Verifier.** Ratings and main concerns build on the findings, and a confirmed Verifier result means that the running application showed the weakness.

## Implementation choices

- **New source is required.** The code rejects a new verdict that cites only the finding's own line and the lines the first round cited. Whether a new line answers the question remains the model's judgment.
- **Postponed follow-ups.** If the reserve for unfinished component analysis blocks a follow-up, it runs later without repeating the first round. Reviews that have not run at all go first.
- **Fixed values.** If the follow-up shows that an injection inserts only fixed values, REQ-009 takes the location out of the findings. The report counts it separately when that happens.
- **No finding left to judge.** If the register holds findings but none counts toward the verdict, the run previously stopped at the Management Summary after the analysis was paid for. It now uses a fixed verdict text without main concerns and makes no model call for it. A run whose register is empty, for example because the first round refuted every finding, still stops there; that existed before and is not part of this change.
- **No proposed fix.** A contradicted finding gets no proposed code change, only a manual review entry that names the contradiction. This also applies to contradicted verification findings.
- **Failed first round.** It asked no question, so nothing follows it up, and it is not part of the counts.

## Open question

An injection finding that only an abuse case reported enters the register after its evidence review. If that review refutes it, in either round, it is not added; the abuse case shows the reason, and the counts include it. Acceptance point 3 says that a contradicted finding stays in the register. The user has not decided yet whether such a finding should be added as contradicted.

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
