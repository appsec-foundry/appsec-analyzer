# Handover: second review of open findings (REQ-056 draft)

**Update, 2026-12-23:** The user approved REQ-056 in a revised form, and it is now in `requirements.md`. Nothing is implemented. The [proposal](../../../specs/changes/open-findings-follow-up/proposal.md) records the decisions and replaces the draft wording, the open decisions, and the placement described below. The evidence, trial result, and code locations still apply.

This document lets a new session continue the work without the earlier conversation. The rest of it describes the state before that approval.

## Where the work stands

The user asked whether the AppSec Verifier should also verify findings from code alone when no running application is available. The recommendation is to add a separate static verification step to AppSec Analyzer and to leave the Verifier as a runtime test tool. The user called a separate step sensible, even a purely static one, and asked for the trial below. The user has not approved the REQ-056 wording, the branch, or an implementation.

The reasons for placing the step in Analyzer are:

- Ratings, main concerns, and the summary build on the findings, so the step has to run before them.
- The Verifier never changes Analyzer's rating (VER-039) and always needs a target (VER-001). A false positive would stay in Analyzer's report.
- "Confirmed" in the Verifier means that the running application showed the weakness. A static result would weaken that meaning.

## Open decisions

Ask the user these questions before editing `requirements.md`:

1. Is the REQ-056 wording below approved?
2. Should the work use a feature branch from `dev`? This is the recommendation, because an implementation takes several steps. This handover is on `claude/trusting-fermat-cmmfdz`, which starts from `dev` at `68389648`.
3. Should results use the existing report labels? This is the recommendation, and the last question the user was asked.

## Proposed requirement

> **REQ-056:** **Settle findings the first review left open.** When the evidence review leaves a finding open, a separate verification step looks, within the budget, for the specific evidence that was missing and for evidence against the finding. The report then shows the finding as confirmed, contradicted, or still open. For a finding that is still open, it names what is missing or the condition under which the weakness could be exploited, such as a deployment setting, browser behavior, or the behavior of a library.

Proposed acceptance points:

1. Only open findings are reviewed again, the most severe first. Confirmed and refuted findings stay unchanged.
2. A finding is confirmed or refuted only with source that answers its open question. It is refuted only if that holds for all its locations.
3. If exploitation depends on a condition, the finding stays unconfirmed and unscored and names the condition. REQ-009 requires evidence that a weakness can be exploited where the system runs.
4. The report shows how many findings were confirmed, refuted, left open, or not reviewed for budget reasons. Refuted findings remain readable with their reason.
5. The step runs at `standard` and `thorough` depth, not at `quick`.

Risks to record in the proposal:

- **Model cost:** The estimate of USD 0.50 to 1.50 per Juice Shop run is not measured. The current evidence review cost USD 3.43 of USD 18.68 in run `20261222-214156_dev_7d708f1c`.
- **Wrong refutations:** A real weakness could lose its rating.
- **Data sent to models:** More source from the selected repositories reaches the model, but no other data.
- **Comparability:** Finding counts and severities differ from earlier runs.

A simpler variant raises the read rounds of the first review for all findings. It asks no targeted question and may add cost to findings that are not open. Measure it in the same comparison.

## Report labels

The recommendation is to add no label such as "code verified", because readers could mistake it for a Verifier result.

| Result | Existing presentation to use |
|---|---|
| Confirmed, attack path shown in code | "confirmed by static analysis" on the **Exploitation** line |
| Confirmed as an insecure practice only | Finding supported, exploitation not confirmed |
| Refuted | Marked as contradicted, with the reason, and not counted in the rating |
| Still open | Unconfirmed, with the specific reason or condition |

A finding counts as confirmed exploitable only with the evidence tier `confirmed-exploitable` and an established basis. Changing only the basis is not enough. If Analyzer stores the result in the existing evidence fields, the Verifier can show "confirmed in code" (VER-081) without a change.

## Evidence for the need

The stored full run of 2026-12-09 left 31 of 123 findings open. The six standard Juice Shop runs from 2026-12-20 to 2026-12-22 in `appsec-analyzer-test` left 14 to 24 open. The reasons mostly say that the deciding source was not served.

Two open Critical findings are false positives. T-001 in the run of 2026-12-09 and T-012 in run `20261222-214156_dev_7d708f1c` claim that a client-supplied user ID is trusted. `appendUserId()` replaces that ID on every affected route. T-012 is the only finding cited for one of the main concerns in that report.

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
| Read limits | `scripts/runtime/assessment_host.py:36` |
| Current evidence review | `scripts/orchestrator/orchestration_controller.py:3286` |
| Batch size: 15 findings, 8 windows | `scripts/orchestrator/orchestration_controller.py:3581` |
| Stored open question, `evidence_review_unproven` | `scripts/model/merge_threats.py:3938` and `:4250` |
| Abuse cases that already settle open findings | `scripts/model/promote_verified_abuse_cases.py:394` |
| Evidence state rules | `scripts/shared/_finding_state.py` |
| **Exploitation** line | `scripts/renderers/compose_threat_model.py:16776` |

Three design questions are open:

- The step has to run after findings are merged and before ratings, abuse cases, and the summary. The exact place is not decided.
- `is_refuted` removes a refuted finding from the delivered model. Acceptance point 4 needs it to stay readable, as contradicted verification-only findings do now.
- The model for the step should be configurable separately, because the same model reading the same source is only partly independent.

## Next steps

1. Get the user's answers to the [open decisions](#open-decisions).
2. Add REQ-056 with its acceptance section, binding, and proposal as `AGENTS.md` describes, and run `make check-specs BASE=<base-commit>`.
3. Implement only if the user asks for it.
4. Compare a run with the step against one without it. Measure settled findings, wrong refutations, and cost, and include already confirmed findings as a control. A run with model calls needs the user's request and a cost limit.
