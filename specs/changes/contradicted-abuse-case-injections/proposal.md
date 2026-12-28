---
reason: An injection that only an abuse case reported disappeared from the findings register when the evidence review contradicted it, although two checks disagreed. Contradicted findings from verification already stay visible.
affected_ids: [REQ-056]
compatibility: New assessments can list additional contradicted findings, which do not count toward the rating, main concerns, or fixes. A finding total can rise. Saved results stay valid. Commands, model calls, and data sent to models do not change.
verification: Offline tests with scripted review answers cover a contradicted SQL injection, a second promotion, another finding of the same weakness at the location, alone or in a group, a different weakness there, an unproven indication, fixed values, and the abuse-case row. No model run was made.
---

# Keep contradicted injections from abuse cases

Answers the open question of [Follow up on open findings](../open-findings-follow-up/proposal.md#open-question).

## Decision

On 2026-12-25 the user chose to add an injection finding that only an abuse case reported and the evidence review contradicts to the register as contradicted.

## Implementation choices

- **Only a confirmed step.** An unproven indication that the review refutes leaves no disagreement and is not added.
- **Only without another finding.** If a finding of the same weakness family already covers the location, alone or in a group, nothing is added.
- **Fixed values.** An injection with only fixed values stays an insecure practice without a finding (REQ-009).
- **Either round.** The case check read the code before the review, as verification does, so a refutation in the first round keeps the finding too.
- **The abuse case refers to the finding.** The user asked on 2026-12-25 whether the abuse case can then leave the report. REQ-011 requires a visible result for every checked case, so a case with only this step keeps one row that says "Contradicted" and links the finding instead of repeating the reason. Cases with further steps do not change.

## Risks raised

- **More to read.** A correct contradiction adds a card that someone may check. The case did not occur in the 20 saved runs in the test repository.
