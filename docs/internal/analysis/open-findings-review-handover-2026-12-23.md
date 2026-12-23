# Handover: implement the follow-up on open findings (REQ-056)

As of 2026-12-23. This document lets a new session implement REQ-056 without the earlier conversation. Read it together with the requirement, its [acceptance section](../contracts/requirement-acceptance.md#req-056-follow-up-on-findings-the-evidence-review-left-open), and the [proposal](../../../specs/changes/open-findings-follow-up/proposal.md) with the decisions, risks, and stop criteria.

## Where the work stands

- The user approved the wording and the form on 2026-12-23. The requirement is in `requirements.md` on `claude/trusting-fermat-cmmfdz`, which starts from `dev` at `68389648`. There is no pull request.
- The user asked for the implementation in a fresh session on that branch. No code for it exists yet.
- The binding is advisory and names no tests. The implementation has to change that.
- No run with model calls is approved. The comparison run needs the user's request and a cost limit.

## Agreed form

The follow-up is a second round inside the existing evidence review. It is not a new phase and not a separate step before findings are merged.

1. The first round decides a batch as it does today.
2. If it leaves findings of the batch open, a second job decides only those. It receives each finding with the first round's reason as the question to answer, and may request more source.
3. A new verdict replaces the open one only if it passes the existing citation checks. Otherwise the finding stays open, with the more specific reason if there is one.
4. If the second job fails or does not fit the budget, the first round's decision stays.

`_assessment_evidence_review` is the one function to extend. Its three callers cover survey and scanner findings, verification findings, and injection findings from abuse cases. The job runs at `standard` and `thorough` depth only.

The number of read rounds is a starting value to measure, not a decision: use the injection limits of the depth (`INJECTION_LIMITS`) for every finding of the follow-up. Use the existing `evidence_verifier` role, so its model setting applies. A separate model setting is not part of the requirement.

## Evidence for the need

The stored full run of 2026-12-09 left 31 of 123 findings open. The six standard Juice Shop runs from 2026-12-20 to 2026-12-22 in `appsec-analyzer-test` left 14 to 24 open. The reasons mostly say that the deciding source was not served.

Two open Critical findings are false positives. T-001 in the run of 2026-12-09 and T-012 in run `20261222-214156_dev_7d708f1c` claim that a client-supplied user ID is trusted. `appendUserId()` replaces that ID on every affected route. T-012 is the only finding cited for one of the main concerns in that report.

In the latest of these runs, 23 of 123 findings were open and 17 of them named missing source. The Verifier confirmed one of about 117 open findings in the six runs and did not attempt 95, so runtime tests do not close the gap.

T-012 was checked against the source: `server.ts:664` and `:665` of Juice Shop put `appendUserId()` in front of both wallet routes.

A likely cause is the read limit. `exchange_limits` in `scripts/runtime/assessment_host.py` gives a review with preloaded source and no injection finding one read round. A standard review with an injection finding gets three. After that limit changed on 2026-12-16, the open share of injection findings was 17% (29 of 175) instead of 42% (8 of 19). The share of other findings was 17% (88 of 531) instead of 24% (23 of 97). Other changes happened in between, so this does not prove the cause.

## Trial result

Six independent reviewers received 43 open findings: 31 from Juice Shop and 12 from the Spring app. They worked blind, read-only, and without solution hints. They used the same model family as the current evidence review. The expected results were fixed before the trial.

| Result | Juice Shop | Spring app |
|---|---|---|
| Confirmed | 9 | 10 |
| Refuted | 5 | 0 |
| Open, condition named | 11 | 1 |
| Open, depends on a library | 5 | 1 |
| Open, other | 1 | 0 |

- No weakness that the assistant considered real was refuted. With about 25 such findings in one pass, a wrong-refutation rate of up to about 12% is not excluded.
- All 224 cited excerpts matched the cited source line.
- T-094 (Juice Shop) was expected to be confirmed, but the expectation was wrong: `models/relations.ts` makes `BasketId` non-updatable once it is set. The data file keeps the original expectation.
- T-016 (Juice Shop) was expected to stay open and was refuted. The assistant considers the reason defensible.
- The library source supports T-019, T-030, T-070, and T-123 (Juice Shop). The assistant checked this in the published packages; the reviewers had no library source. T-017 (Spring app) was not checked that way.

The trial has these limits: the expected results are one assistant's reading, the reviewers read source freely (usually five or six files per finding), and findings that were already confirmed were not included as a control. The reviewers reported about 795,000 tokens in total. Cost in USD was not measured.

[The trial data](open-findings-review-trial-2026-12-23.json) contains the reviewer instructions and, for each finding, the question, expected result, verdict, reason, condition, and cited lines.

## Entry points in the code

Line numbers refer to `68389648`.

| Subject | Location |
|---|---|
| Evidence review of one batch, the function to extend | `scripts/orchestrator/orchestration_controller.py:3286` |
| Its callers | `scripts/orchestrator/orchestration_controller.py:2608`, `:3477`, `:3554` |
| Replacement when a review fails | `_unreviewed_evidence` in `scripts/orchestrator/orchestration_controller.py` |
| Reviews postponed for budget reasons | `_retry_deferred_reviews`, `scripts/orchestrator/orchestration_controller.py:2241` |
| Console line with the review counts | `_evidence_line`, `scripts/orchestrator/orchestration_controller.py:2890`; `appsec_analyzer/assessment/console.py:2096` |
| Read limits | `exchange_limits`, `scripts/runtime/assessment_host.py:36` |
| Choice of the injection limits and the job identity | `scripts/runtime/assessment_jobs.py:770` |
| Verdicts applied to survey and scanner findings | `merge_assessment`, `scripts/model/merge_threats.py:4117` |
| Verdicts applied to verification findings, with the contradicted state | `_join_verification`, `scripts/model/merge_threats.py:3778` |
| Verdict applied to a new abuse-case injection finding | `_review_injection` in `scripts/model/promote_verified_abuse_cases.py` |
| Evidence state rules | `scripts/shared/_finding_state.py` |
| Reliability and **Exploitation** lines | `scripts/renderers/compose_threat_model.py:16750` and `:16783` |
| Published fields | `evidence_review_unproven` and `evidence_review_contradicted` in `schemas/threat-model.output.schema.yaml` |

## Points to watch

- **A contradiction must stay visible.** A survey or scanner finding that the first round refutes gets the basis `refuted` and leaves the delivered model. A finding the follow-up refutes must instead get `evidence_check: ambiguous`, no score, and `evidence_review_contradicted` with the reason, as `_join_verification` does. The merge therefore has to know which round refuted it.
- **The review contract is closed.** `merge_assessment` validates each review against `multi-repo-evidence-review.schema.json`, which allows no additional fields. Carry the round beside the review, or extend the contract without letting the model set the field.
- **Merging.** `merge_assessment` groups findings by `evidence_check` before it combines them. A contradicted and an open finding are both `ambiguous` there, so contradicted findings need their own group. A finding contradicted at one location says nothing about another.
- **Read limits.** The limits for injection findings apply only if the batch holds one. The follow-up needs them for every finding, and they must be part of the job identity so that a resumed run does not reuse a job with other limits.
- **Instructions.** The review tells the model to follow up only on unresolved injection paths when a batch holds an injection finding, and otherwise to request missing source in one read. The follow-up needs its own text that asks for the missing evidence and for counter-evidence.
- **Failed first round.** `_unreviewed_evidence` marks every finding open with a fixed reason. That is not an open question, so do not follow up on it. A postponed review runs again later and then includes its follow-up.
- **Budget.** Use a selector of its own for the follow-up. While components still await analysis, their reserve can block it although money is left later. Check whether it needs the same postponement as the first round. Count what the budget left out for acceptance point 4.
- **Injection findings.** `_settle_input_source` removes a finding when every inserted value is a constant or fixed configuration, and lists it as an insecure practice instead. That rule of REQ-009 also applies to the follow-up's decision.
- **Abuse cases.** `_review_injection` does not add a new finding that the review refutes. Such a finding was never in the register, so check with the user before changing that for acceptance point 3.
- **Published counts.** The report needs the four numbers of acceptance point 4, also after a re-render from the saved model. Earlier results have none and must stay valid.

## Next steps

1. Check that `dev` has not changed the functions above, and merge it if it has.
2. Implement the second round with offline tests for every case in the acceptance section. Good starting points are `tests/test_injection_depth.py`, `tests/test_evidence_exploit_conditions.py`, and in `tests/test_multi_repo_assessment.py` the tests at lines 2569, 2706, and 4399.
3. Apply the contradicted state in the merge, then add the counts to the report.
4. Set the binding to partial and name the tests. Update `compatibility` and `verification` in the proposal, [docs/security-assessment.md](../../security-assessment.md), [orchestration actions](../contracts/orchestration-actions.md), and the changelog.
5. Run the checks `AGENTS.md` names for these files and `make check-analyzer BASE=68389648` once at the end.
6. Report to the user and propose the comparison run with a cost limit. It measures settled findings, wrong contradictions, and cost, and includes findings that are already confirmed as a control.

## A separate defect

The report contradicts itself on findings that are not confirmed. For T-012 in run `20261222-214156_dev_7d708f1c` the card says "not confirmed", while the walkthrough says "Exploit succeeds" and "is exploitable". `scripts/renderers/walkthrough_renderer.py:1282` and `:1592` do not check the evidence state. The fix is independent of REQ-056 and belongs on its own branch from `dev`. The user has not answered yet whether to make it.
