# Measurement: why the variants of a current Juice Shop run end inconclusive (2026-12-09)

Follows `inconclusive-results-2026-12-08.md`, whose proposals assumed that most inconclusive variants end at the step bound. Measured offline with `tests/tools/inconclusive_causes.py` on the maintainer's run of 2026-12-09 (Verifier 8e407b4e, after PR #3; safe mode; `claude` profile, Sonnet 5.5; cost limit $10; identities account-1 and account-2, no admin account; 66 results, 4 confirmed, 5 inconclusive, 57 not attempted; $6.55 of model calls in the action log). No target or model was contacted for this analysis. One run with five undecided variants is a small sample; the conclusions below hold for this run and need a second run, preferably intrusive and with an admin account, before they are generalised.

## Causes

All five inconclusive variants ended at the proof check, none at the step bound, by stagnation, at the cost share, at the time limit or in safe mode.

| Variant | Class | Decisions | Plan at | Reads | Refused | Proof feedback | Verdict refused | What the check said last | Cause |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- | --- | --- |
| T-037 v1 | injection | 9 | 2 | 0 | 0 | 2 | not-reproducible | the cited experiment of step 26 (a timing plan) has no true and false controls | negative verdict cites steps the check does not take |
| T-038 v1 | injection | 12 | 7 | 1 | 1 | 2 | not-reproducible | step 5 precedes every plan (the same feedback twice) | negative verdict cites steps the check does not take, and one declared context only |
| T-038 v2 | injection | 12 | 4 | 4 | 1 | 2 | not-reproducible | true and false controls answer differently, so no negative result | the evidence does not support a negative; correctly undecided |
| T-054 v1 | access control | 10 | 8 | 0 | 1 | 2 | confirmed | a privileged comparison needs a privileged account | prerequisite: the run had no admin account |
| T-058 v1 | access control | 12 | 1 | 3 | 2 | 1 | confirmed | cite account-1's read of its own record | prerequisite: no owner anchor (`whoami` answers an empty user, handover task 8); the step bound also cut the second repair |

Decisions are model decisions of the agent loop; reads are `read_context`, `read_source`, `read_response`, `check_prerequisite` and similar; plan at is the decision of the first accepted plan. T-038 v1's first step was a model refusal (`model_refused`, cyber) that technical QA restarted (handover task 14); it cost one decision and the QA call.

Grouped: 3 of 5 are injection negative verdicts the check refused, 2 of 5 are access-control proofs without a prerequisite the code can supply. Of the three negatives, T-037 and T-038 v1 were refused for which steps they cited, not for what the target answered; T-038 v2 was refused for what the target answered.

## What the proposals of 2026-12-08 would have changed in this run

| Measure | Variants affected | Variants rescued | Added model cost |
| --- | --- | --- | --- |
| a) Read allowance of about six outside the step bound, prompt "plan first" | T-038 v1 (+1 decision), T-038 v2 (+4), T-058 (+3) | none: T-038 v1 and v2 have no negative to prove (sanitised echo, differing controls), T-058 has no owner anchor | up to 8 more decisions in this run, about $0.70 at the run's $0.09 per decision |
| b) Second attempt with a code-built summary | all 5 are eligible (rejected proof) | at most T-037, and only if the second agent cites what the first ignored; a code signal in the first attempt reaches the same at no extra call | about 2/3 of the first attempt per variant at a bound of 8: about $3.10 for this run, +47 % on the run's $6.55 |
| c) Cost share by number of variants | none hit the share; T-038 used $2.23 of $2.50 for two variants | none | none |
| d) QA follow-ups that cost steps no proof uses | QA asked in 4 of 5; one unused step in T-054; T-038 v1's 7 steps after QA are the restarted test itself | none | QA's review calls are part of the cost: for T-038 v1 $0.44 of $1.20 |

None of a to d rescues a variant of this run. The measurement of 2026-11-22 (65 of 243 variants at the step bound) came from runs before the step reserve of an accepted plan (VER-015) and before PR #3; this run shows no variant at the step bound.

## Where the levers are in this run

1. **The agent does not act on precise feedback for a negative verdict; the code could say when the recorded steps already meet it.** T-038 v1 cited step 5, its own request before any plan, in all four verdicts ([5, 8–17]), although the feedback named step 5 twice; its controls also differed because the target echoed a sanitised id, so no citation would have made it a negative. T-037 removed step 1 after the first feedback but kept citing the timing plan of step 26 (steps 27–30) after the second feedback and after technical QA named the two boolean experiments to cite (steps 3–12 and 15–24, plans at steps 2 and 14). Those two experiments are on one input, in two declared contexts, with a stable non-empty baseline and every control answering 200 with the same empty `/data`, which is what `_injection_negative` asks. An offline replay through `check_proof`, with the history and control values from the action log and the recorded answers from `verification.yaml` (identical ETags for every answer of the same length), reproduces both refusals of the run word for word and accepts steps 3–12 and 15–24 as not reproducible: "the true and false controls answered alike in 2 declared contexts (step 2: `1 && {{predicate}}`; step 14: `1' && {{predicate}} && '1'=='1`); a syntax error the target answers like an empty result is not excluded". Either experiment alone is refused for want of a second context. Naming more conditions in the feedback (first idea of this analysis) would not have changed either variant. What VER-043 already promises for a confirmation, that the Verifier tells the agent when the recorded steps meet the proof (`proof_ready`), does not exist for a negative verdict: the experiment feedback at step 25 could have said that steps 3–12 and 15–24 meet a not-reproducible verdict.
   Done as a fix (restores VER-043, no new requirement): the experiment feedback, and the proof feedback after a refused injection negative, carry `negative_ready` with the verdict and the steps to cite (`negative_ready` in `agent/proof.py`). Replayed on T-037 it appears at step 25 with steps 3–12 and 15–24, not after the first experiment, and again in the proof feedback. Whether the agent then cites them is for the next run to show.
2. **Access-control prerequisites the run lacks.** T-054 needs an admin account (`--admin-account`), an option of the run; the report already says so. T-058 needs an owner anchor; handover tasks 8 (a session some applications read from a cookie) and 9 (records without an anchor) are the open causes and change credential use, so they need a requirement first.
3. **Presentation of an inconclusive verdict.** Four of the five variants spent a decision and a model call on `presentation_request` after an inconclusive verdict that cites steps (VER-059). It rescues nothing and costs about $0.08 to $0.13 per variant; whether an inconclusive verdict needs a presentation is a separate question for VER-059.

## Second run with the fix (branch at 1994b182, stopped by the operator)

Same assessment, safe mode, Sonnet 5.5, $10 ceiling, now with an admin account (`admin-1`). The operator stopped the run after about 16 minutes at $8.75 of model cost, so it wrote no `verification.yaml`; `tests/tools/inconclusive_causes.py` now reads such a run from `agent-log.jsonl` alone (the terminal record's verdict and stop reason, the cited steps are not in the log). The three variants the stop ended (T-044, T-045, T-102: cause `time`, reason "the run was interrupted") are left out below.

| Finding | 2026-12-09 | This run | Why |
| --- | --- | --- | --- |
| T-054 v1 | inconclusive | confirmed (7 decisions, $0.29) | the admin account the report asked for |
| T-122 v1 | not attempted | not reproducible (36 steps, 9 decisions, $1.07) | `negative_ready` appeared in the experiment feedback of step 34 with steps 11–20 and 24–33; the next decision submitted exactly those and the proof passed |
| T-037 v1 | inconclusive, proof rejected | inconclusive, proof rejected (12 decisions, 2 refused plans, $1.40) | see below: the second context never ran, so `negative_ready` had nothing to name |
| T-038 v1 | inconclusive, proof rejected | inconclusive, agent gave up (12 decisions, 9 reads, no plan, $1.80) | searched the source eight times for an existing order id; both accounts have no orders, the admin got 403; QA then asked for the test the agent never sent |
| T-038 v2 | inconclusive, proof rejected | inconclusive, finding cost (8 decisions, 5 reads, no plan, $0.73) | the same search again until the finding's $2.50 share ran out |
| T-058 v1 | inconclusive, proof rejected | inconclusive, agent gave up (12 decisions, $0.99) | decisions 4–10 looked for account-1's own id (`whoami` 11 bytes, empty); the agent then read user 1 as account-1 without an own-record control |

T-122 and T-037 test the same route (`/rest/products/:id/reviews`, `id` in the path) with the same first plan (`1 && {{predicate}}`). They part at the second context:

- T-122 declared `1' && {{predicate}} && '1'=='1`, which was accepted.
- T-037 declared `abc' && {{predicate}} && 'xyz`, which was refused with "the template starts with the baseline that finds a record and contains no ||; for a negative verdict's second context, declare your own positive and negative values without a template" (`js_controls` in `agent/experiments.py`).

The template did not start with the baseline `1`. The refusal states the rule as if it described the template it refuses, and it does not say which part failed. The agent then sent the quoted predicate by hand (refused: not one of the plan's sink values), cited a `read_response` step and ended inconclusive. The rule is right; the message is not.

The template was the second example of the CWE-943 prompt, `abc' && {{predicate}} && 'x'=='x`. That example meets the rule only for a baseline `abc`, so the prompt contradicted the code and VER-011's table (`docs/specification.md`).

Done as a fix (restores VER-011, no new requirement):

- The prompt now gives both examples for baseline 1: `1 && {{predicate}}` and, quoted, `1' && {{predicate}} && 'x'=='x`. The prompt grows by 8 characters, to 24,768.
- The refusal names the plan's baseline and the template's start, and gives a quoted example for that baseline.
- A template with `||` gets its own refusal.
- Tests check that the prompt's examples and the refusal's example pass `js_controls`.

The rule is unchanged. Model cost is a few tokens per prompt and no extra step. Whether T-037 then ends with a checked verdict is for a targeted run (`--only T-037`) to show.

Orientation before the plan is now the larger cost:

- T-038 spent 13 read decisions and $2.53 without sending a test request.
- T-064 took 8 decisions before its plan, though it was confirmed.
- T-008 needed 4 reads and 2 refused plans before its first accepted plan; on 2026-12-09 its first decision was the accepted plan.

### T-038 across both runs

The finding is a quoted `$where` sink (`/rest/track-order/:id`, `id` in the path).

**Run of 2026-12-09.** Both variants sent a quoted template within five decisions, using a made-up id (`testorder123`, `abc123`). The route answered every id with the id echoed and every non-word character stripped (`abc123488645488645xx`). As a result:

- In v1 the true and false controls answered alike but unlike the baseline.
- In v2 they differed only by the echoed numbers.
- Neither was a negative the check accepts. Technical QA read the stripping as the sanitising branch, and the finding's source gates its vulnerable branch behind an application setting.

**This run.** No variant sent a request to the finding's route:

- v1 spent nine decisions (one source read, eight content searches, $0.82) looking for an existing order id. It then asked `/rest/order-history` (empty) and reached the step bound, with QA asking for the test it never sent.
- v2 read and searched four times, then asked the order history of both accounts (empty) and the admin's (403), and hit the finding's $2.50 share.

Searches rose from $0.04 to $0.12 a decision as the context grew. The action log keeps no match count for `search_source`, so whether the searches found anything is not recorded.

**Generic causes:**

1. Nothing tells an agent that has read for several decisions without touching the finding's route that an answer to the plain request is itself evidence, here an echo of a not-found id.
2. An echoed, sanitised input makes the controls of a negative differ by the echo alone. That is a proof question and is not addressed here.

**Effect of a fix for cause 1.** It would save decisions; it would not rescue a verdict on this instance, since the 2026-12-09 run shows the route reached that way still ends inconclusive.

## Targeted run T-037 a (2026-12-10, Verifier d213dcd8)

`--only T-037`, safe mode, `claude` profile, `--cost-limit 3`, accounts and admin account as in the second run. Result: inconclusive, stopped by the finding's spend cap after 18 steps, 8 model calls and $0.79. The run says nothing about 48ef92c: the agent never declared a second context.

| Step | What happened |
| --- | --- |
| 1 | `read_source` of `routes/showProductReviews.ts` |
| 2–3 | plan `1 && {{predicate}}`, refused once for a missing observation, then accepted with pointer `/data/0` |
| 4–13 | baseline `1` answers 200 with 395 bytes, every true and false control 200 with 30 bytes |
| 14 | experiment: "the true predicates produced an empty observation"; the feedback names the second context a negative needs |
| 15 | `read_response` of steps 5 and 6 |
| 16 | the agent submits inconclusive; technical QA returns two questions (check whether the challenge is enabled; rule out a parse error) |
| 17 | `search_source` for `noSqlCommandChallenge` |
| 18 | per-finding spend cap of $0.75 reached |

Causes:

1. **The cap of the test setup.** The finding's share is 25 % of the run ceiling, so `--cost-limit 3` gives $0.75, against $2.50 in both Juice Shop runs. T-037 spent $1.40 in the second run. Technical QA's review call alone cost $0.26 here. The handover's `--cost-limit 3` was the wrong advice for a targeted run; run b uses `--cost-limit 10`, which keeps the cap comparable and spends only what one finding needs.
2. **The agent read the empty controls as a missing prerequisite,** not as the first half of a negative. It reasoned that the disabled challenge coerces the id with `Number()`; QA's questions then led it to the source, away from the second plan the experiment feedback asked for.
3. **Pointer `/data/0` cannot carry a negative.** In the boolean check an absent field counts as no value (`_observe_or_absent`, VER-011), but the negative check (`_no_split` in `agent/proof.py`) reads it with `observe` and refuses "the selected JSON field is absent in a control answer". A second context with the same pointer would therefore not have produced `negative_ready`; the agent would first have to switch to `/data` with `revise_observation`, which no feedback suggests for a negative. Both runs of 2026-12-09 used `/data`, where the controls show `[]`. Whether the negative check should read an absent field as the boolean check does is a proof-rule question and is not changed here.
4. **Every model call fell back.** All 8 calls carry `fallback_model: claude-sonnet-5` with `refusal_category: cyber`: the chosen Sonnet 5.5 refused each one and Sonnet 5 answered. The run therefore measures Sonnet 5, not Sonnet 5.5. The earlier logs of 2026-12-09 are not in the repository, so whether they fell back too is not checked here.

## Targeted run T-037 b (2026-12-10, Verifier d213dcd8)

Same command as run a with `--cost-limit 10` (finding cap $2.50). Result: **not reproducible, proof checked**, 36 steps, 11 model calls, $1.27 (the second run of 2026-12-09: inconclusive, $1.40).

| Step | What happened |
| --- | --- |
| 1 | the first decision ended without a test; technical QA called it a tooling or model failure and sent the agent back (as T-038 v1 on 2026-12-09) |
| 2 | `read_source` |
| 3–8 | timing plan `0\|\|sleep(3000)`, no delay; experiment "negative-only" |
| 9 | plan with both prompt examples as a list, refused by the schema (no `baseline`, no observation) |
| 10–21 | plan `1' && {{predicate}} && 'x'=='x`, baseline `1`, pointer `/data`, **accepted**; all controls 200 with `[]` |
| 22 | `read_response` |
| 23–34 | plan `1 && {{predicate}}`, accepted; same answers; the experiment feedback carries `negative_ready` with steps 11–20 and 24–33 |
| 35–36 | the agent submits not-reproducible citing exactly those steps; the check accepts it in two declared contexts |

What this shows:

- **48ef92c works as intended here.** The quoted context is the prompt's new example, character for character, and the plan was accepted at the first attempt with a baseline.
- **`negative_ready` led straight to the verdict**, as for T-122: one decision after the feedback.
- **The order is not the one the success criterion assumed** (quoted first, numeric second); the check does not care, and neither should the criterion.
- **Cost that rescues nothing:** the timing plan ($0.05 and 4 requests), the restart at step 1 (about $0.10), the schema refusal ($0.06), `presentation_request` after a negative verdict ($0.13), and technical QA's review ($0.46, the largest single call). QA again asked for `check_prerequisite` and to exclude a swallowed syntax error; the proof's scope already states the latter.
- **10 of 11 model calls fell back** to Sonnet 5 after a cyber refusal of Sonnet 5.5, as in run a. The result is Sonnet 5's.

Runs a and b together: with the finding's usual share the agent reaches a checked negative; with a $0.75 share it does not get to the second context. Two runs are still a small sample.

## Full run of 2026-12-10 (Verifier d213dcd8)

Same assessment as the T-037 runs (`20261209-175251`), safe mode, `claude` profile, `--cost-limit 10`, account-1, account-2 and admin-1, four findings in parallel. 134 results: 8 confirmed, 1 not reproducible, 17 inconclusive, 108 not attempted; $9.99 of model calls in 188 calls. The run of 2026-12-09 had 66 results from an assessment this document does not name, so totals are not compared; the variants both runs tested are.

The run ended at its cost ceiling after about 21 minutes. The `claude` CLI stops a call at the allowance it is given; near the ceiling the allowance left was too small, three calls in a row failed with `budget_exhausted`, the Verifier stopped all model calls, and the ten variants under test or about to start ended inconclusive with "Claude CLI stopped for this run". The report names no limit for them and the cost question of VER-015 was not asked. `tests/tools/inconclusive_causes.py` had counted them as `model-refused`; it now counts them as `run-limit` (cost). The 108 not-attempted results are not a budget effect: every one names a missing proof method, safe mode, the missing proof browser or a scope prerequisite, so the ten were the last testable variants.

Checked against the action log: at $9.991 three calls ran one after another, each alone with the $0.009 left (`--max-budget-usd 0.01`), and each failed with `budget_exhausted` within 30 ms; the third broke the host for the run (`MAX_FAILED_CALLS`). The report's `limits_hit` is null for all ten, and `meta.limits` has no `cost_limit_raises`.

Done as a fix (VER-015, one sentence added to the `--cost-limit` row): with a host that stops a call at its allowance, a `budget_exhausted` call that was given all that is left of the ceiling reaches the ceiling (`call_reached_ceiling` in `limits.py`, used in `agent/hosts.py`). In a terminal the run asks for a higher limit and runs the call once more; otherwise it stops with `limits_hit: cost` like any other ceiling. It no longer counts as a failed call. A call stopped at its share beside other calls stays a failed call. No model cost.

| Variant | 2026-12-09 | This run | Cause |
| --- | --- | --- | --- |
| T-037 v1 | inconclusive | not reproducible (12 decisions, $1.10) | two contexts and `negative_ready`, as in targeted run b |
| T-054 v1 | inconclusive | confirmed ($0.31) | admin account |
| T-122 v1 | not attempted (not reproducible in the stopped run) | inconclusive, proof rejected ($1.45) | one context only (`1 && …`), then `check_prerequisite` and a cited timing plan; the second context of targeted run b never came. QA named the missing second context |
| T-038 v1 | inconclusive | inconclusive, proof rejected ($1.26) | a plan this time (decision 6); the complementary true forms answered differently: the echo |
| T-038 v2 | inconclusive | inconclusive, finding cost ($1.31) | first plan at decision 10 |
| T-058 v1 | inconclusive | inconclusive, agent gave up ($0.80) | no own-record anchor |
| T-044 | not attempted | inconclusive, proof rejected ($0.23) | the readable file is `jwt.pub`, a public key; QA called it non-sensitive. Correctly undecided |
| T-109, T-114 | not attempted | inconclusive ($0.14, $0.11) | `/metrics` answers without credentials, but its counters change between requests, so the identical-answer comparison can never hold |

Of the 16 variants that ran to their end, 9 were decided and 7 stayed inconclusive. Of those seven, three are target-bound (T-038 ×2, T-044), one needs a requirement (T-058), one is the agent not declaring a second context (T-122), and two are a proof rule that cannot fit changing content (T-109, T-114).

**The fallback model.** 72 of 188 calls fell back to Sonnet 5 after a cyber refusal of Sonnet 5.5. They are almost all injection calls: T-008, T-037, T-038 and T-122 made 64 calls, 63 of them on the fallback; access-control findings made almost none. The four injection findings cost $6.50 of the $10.

**Cost without effect.** Technical QA's reviews cost about $1.40; `check_prerequisite` $0.67; `presentation_request` and its feedback $0.61.

**What this run says about the fixes.** T-037 ended not reproducible in two of three runs with 48ef92c; the third stopped at a $0.75 share. T-122 ended not reproducible in one of two runs with `negative_ready`. The fixes work when the agent declares the second context; whether it does varies from run to run.

## Second full run of 2026-12-10 (Verifier e24fd826)

Same command, assessment and accounts as the first full run. At $10 the run asked for a higher cost limit (the VER-015 fix) and the operator typed $40; it spent $15.15 in 275 model calls and about 27 minutes, and every testable variant ran. 134 results: 9 confirmed, 17 inconclusive, 108 not attempted (the same 108 as before: no proof method, safe mode, no proof browser, a scope prerequisite). No call failed with `budget_exhausted`.

The new outputs work as specified: `meta.model_calls: 275`, `meta.model_fallbacks: [{model: claude-sonnet-5, refusal_category: cyber, calls: 92}]`, and the reason for T-109 and T-114 now names the `test_resources` entry with `anonymous_only: true`.

| Variant | First full run | This run | Cause |
| --- | --- | --- | --- |
| T-037 v1 | not reproducible | inconclusive, 1 decision | the first call was refused (`model_refused`, cyber) and no fallback answered; QA's review then failed as well |
| T-122 v1 | inconclusive, proof rejected | inconclusive, stagnation | three experiments, none with the second context |
| T-072 v1 | budget stop | confirmed | |
| T-131 | budget stop | inconclusive, refused at decision 7 | `model_refused` (cyber) |
| T-130, T-135 | budget stop | inconclusive, proof rejected | the check asks for account-1's read of its own record; T-135 found `whoami` empty |
| T-058 v1 | inconclusive | inconclusive, agent gave up | `whoami` empty, no own-record anchor |
| T-129 | budget stop | inconclusive, proof rejected | cited a step that is not a request |
| T-137 | budget stop | inconclusive | QA left the intended restriction unresolved |
| T-128 v1 | budget stop | inconclusive, agent gave up | needs two accounts whose e-mails collide after masking |
| T-033 v1, v2, T-039 | budget stop | inconclusive | v2 needs a write (safe mode); v1 stopped at the run's 30 minutes; T-039 the challenge gate |
| T-038 v1, v2, T-044, T-109, T-114 | inconclusive | inconclusive | as before |

Net: one more confirmation (T-072), one checked negative lost (T-037 to a refusal). The fixes of this branch change what the report says, not how many verdicts the agent reaches.

Two causes now carry several variants each:

1. **Model refusals.** 92 of 275 calls fell back to Sonnet 5; two variants ended at a refusal no fallback answered (T-037, T-131). Not a code task: the account's access for authorised security testing is the lever.
2. **No own-record anchor.** T-058, T-130 and T-135 fail on the read of account-1's own record. Checked step by step, the cookie would not rescue all three: T-135's accounts own no complaint, and creating one is a write (safe mode refused `POST /api/Complaints`); T-130 read basket item 1, which neither account owns, and an empty `whoami` is only one reason it found none of its own; T-058 had the ids in its own read of `/api/Users` (6,911 bytes, both accounts) and did not use them. So the cookie rule below would help at most T-058 and perhaps T-130. Juice Shop's `/rest/user/whoami` reads the session from the `token` cookie while the Verifier sends the token as a header (handover task 8 of 2026-11-22). A generic rule for when a token login also sends the token as a cookie changes credential use and needs a requirement first.

## Not measured

Whether the findings are exploitable on this Juice Shop instance (several NoSQL paths depend on the application's challenge settings); intrusive runs; runs with an admin account; other targets. The DVWA runs of 2026-11-13 to 2026-11-15 predate the step reserve and PR #3 and were not used.
