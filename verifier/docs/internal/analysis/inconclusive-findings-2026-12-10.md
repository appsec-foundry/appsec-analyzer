# Findings: why results stay inconclusive, and where to go next (2026-12-10)

A standalone summary of four Juice Shop runs measured on 2026-12-10, to continue from. The full per-run measurements and the step-by-step evidence are in `inconclusive-causes-juice-2026-12-09.md` and `inconclusive-causes-handover-2026-12-09.md` on branch `claude/tender-wright-7hm35y` (pull request #6); earlier context in `inconclusive-results-2026-12-08.md` and `inconclusive-causes-juice-2026-12-09.md` on main.

## Goal and guardrails

The goal is fewer inconclusive results through a better agent, not by raising budgets.

- Fix the cause, not the case: no routes, fields or findings of one target go into code.
- Never loosen a code-checked proof, scope rule, budget or write lock.
- New behaviour gets VER wording first and waits for approval; one change at a time, with its model cost.
- Tests run offline with fakes; the operator runs targets and real model calls.
- Never commit run directories or credentials; leave ENGINE_VERSION and INTERFACE_VERSION alone.
- Run `graphify update .` locally after code changes.

## The runs

All on the same Juice Shop assessment (`20261209-175251`), safe mode, `claude` profile (Sonnet 5.5), accounts jim and bender, admin account admin.

| Run | Verifier | Limit | Result | Cost |
| --- | --- | --- | --- | --- |
| T-037 a (`--only T-037`) | d213dcd8 | $3 | inconclusive: the finding's share ($0.75, 25 % of the limit) ran out before a second context | $0.79 |
| T-037 b (`--only T-037`) | d213dcd8 | $10 | not reproducible, proof checked: the prompt's new quoted example was accepted, `negative_ready` named the steps, the agent cited them | $1.27 |
| full 1 | d213dcd8 | $10 | 8 confirmed, 1 not reproducible, 17 inconclusive (10 of them a budget stop the report mislabelled), 108 not attempted | $9.99 |
| full 2 | e24fd826 | $10, raised to $40 | 9 confirmed, 17 inconclusive, 108 not attempted; every testable variant ran | $15.15 |

The 108 not attempted are the same in both full runs and are not a budget effect: no proof method for the CWE, safe mode, no proof browser or a scope prerequisite. A targeted run needs `--cost-limit 10` or more, or the finding's share is too small to finish.

## What changed (pull request #6)

| Change | Requirement | Effect seen in full run 2 |
| --- | --- | --- |
| A `claude` call stopped at all that is left of the cost limit (`budget_exhausted`) is the cost limit, not a failed model call | VER-015 | the run asked for a higher limit instead of ending ten variants inconclusive |
| The first row of the findings under test shows `running` in the ID column | VER-026 | the block no longer reads as part of the log entry above |
| Console and report name the fallback model that answered after a refusal (`meta.model_calls`, `meta.model_fallbacks`) | VER-017 | `92 of 275 model calls answered by claude-sonnet-5 after a refusal (cyber)` |
| A failed comparison without credentials whose anonymous answer had content names the `test_resources` entry with `anonymous_only: true` | VER-057 | T-109 and T-114 carry the hint |

From #4 (already on main): `negative_ready` for injection negatives (VER-043) and the CWE-943 prompt examples for baseline 1 (VER-011). They work when the agent declares the second context; whether it does varies from run to run (T-037 checked negative in 2 of 3 runs, T-122 in 1 of 3).

None of these changes the number of verdicts much: they make the report say what happened.

## Causes of the remaining inconclusive results

From full run 2, every variant ran to its end.

| Cause | Variants | Lever | Certainty |
| --- | --- | --- | --- |
| Model refusal (`cyber`) | T-037, T-131 ended at a refusal no fallback answered; 92 of 275 calls, nearly every injection call, were answered by Sonnet 5 instead of Sonnet 5.5 | the account's access for authorised security testing, with the provider; not code. Rewording prompts to pass the safety check is not an option | high: both full runs show it, and it makes injection results vary between runs |
| Target behaviour | T-038 v1/v2 (the route echoes the id sanitised), T-044 (the readable file is a public key), T-033 and T-039 (a challenge setting gates the sink; v2 needs a write) | none in code; the verdict is correct or needs intrusive mode | high |
| Changing answer anyone can read | T-109, T-114 (`/metrics` counters) | operator: a `test_resources` entry with `anonymous_only: true`, a stable text such as a metric name, `restriction` and `source` | high: VER-057 states it; the report now names it |
| No own-record anchor | T-058, T-130, T-135 | partly the agent (T-058 had the ids in its own `/api/Users` read), partly the target (T-135's accounts own no complaint, creating one is a write), partly the session: Juice Shop's `/rest/user/whoami` reads the `token` cookie while the Verifier sends a header (handover task 8 of 2026-11-22) | medium: a cookie rule would help at most T-058 and perhaps T-130 |
| Second injection context not declared | T-122 (stagnation after three experiments) | agent behaviour; varies between runs | medium |
| Other | T-129 (cited a step that is not a request), T-137 (QA left the intended restriction open), T-128 (needs two accounts whose e-mails collide after masking), T-033 v1 (run time limit) | none proposed | — |

## Next steps, in this order

1. **Model refusals, outside the code.** Ask the provider whether the account can be enabled for authorised security testing. Until then injection results vary with refusals, and agent changes are hard to measure. The report's `Fallback model` line shows the share in each run.
2. **A second target before more code.** Four runs on one application have found mostly causes bound to that application; more code for them would fit one case. Run the same measurement on `VulnerableSpringApp3` (Spring Boot; assessment in `/home/mrohr/assessments/VulnerableSpringApp3`) or DVWA, with `--cost-limit 10`, and measure with `python tests/tools/inconclusive_causes.py RUN_DIR`. Change code only for a cause both targets show.
3. **Held until a second target shows the same pattern:**
   - a session cookie for token logins (T-058, T-130; changes credential use for every target, needs a requirement);
   - a note after several orientation steps without a request (T-038 in the run of 2026-12-09; saves decisions, rescues no verdict);
   - technical QA cost: $0.26 to $0.46 per finding for questions that changed no verdict in the T-037 runs;
   - `presentation_request` after a negative or inconclusive verdict (about $0.10 per variant, VER-059).

## How to measure a run

Install the branch or main with `pipx runpip appsec-verifier install --force-reinstall --no-deps --no-cache-dir "git+https://github.com/appsec-foundry/appsec-verifier.git@BRANCH"` and check `appsec-verifier --version`. Run `appsec-verifier verify` with `--assessment`, `--url`, `--source`, `--account USER=ENVVAR` (twice), `--admin-account USER=ENVVAR`, `--profile claude`, `--cost-limit 10` and `--output DIR`; placeholders in the command must not keep angle brackets, which the shell reads as a redirection. Then measure `DIR` with `python tests/tools/inconclusive_causes.py DIR [--all] [--json]`; a run stopped with Ctrl-C is read from `agent-log.jsonl` alone. For the model's share, read `meta.model_fallbacks` in `verification.yaml` or the `fallback_model` entries in `agent-log.jsonl`.

## Intrusive run of 2026-12-10 (evening)

Same assessment (`20261209-175251`), accounts and profile as the full runs above, Verifier e24fd826, with `--allow-intrusive`, a scope file (writes allowed, `marker_file`, built-in callback listener, an `anonymous_only` test resource for `/metrics` on the exposure finding T-109), `--cost-limit 40` and `--max-duration 5400`. No proof browser. The run was started with a helper script on a fresh local container; it was measured offline from its `verification.yaml` alone (no `agent-log.jsonl`, so no per-step counts and no cost per variant).

| | full 2 (safe) | intrusive |
| --- | --- | --- |
| confirmed | 9 | 12 |
| not reproducible | 0 | 2 (T-037, T-122) |
| inconclusive | 17 | 21 |
| not attempted | 108 | 99 |

377 model calls; 228 of them (60 %) were answered by `claude-sonnet-5` after a `cyber` refusal (full 2: 92 of 275, 33 %), and two variants ended at a refusal no fallback answered (T-005, T-062).

### Why 99 stayed not attempted

| Reason | Results | Lever |
| --- | --- | --- |
| no proof method for the CWE | 64 | code only; the same 64 were in full 2's 108 |
| the run's time limit, reached by an earlier finding | 22 (20 findings) | scheduling; a rerun with `--only` |
| no proof browser | 8 (XSS) | operator: Playwright and Chrome |
| no operator-identified session cookie in `session_checks` | 3 | operator: scope entry |
| already confirmed through another variant | 2 | none, intended |

This corrects an assumption made before the run: for this assessment safe mode was not the largest share of the 108. About 44 depended on a setting; 64 lack a proof method and stay untested in every mode. "Safe mode" no longer appears as a reason.

Unsupported CWEs among the 64, by count: CWE-915 6, CWE-347 4, CWE-307 4, CWE-798 3, CWE-204 3, CWE-352 3, CWE-770 3, CWE-640 2, CWE-1427 2, CWE-345 2, CWE-916 2, CWE-611 2, CWE-521 2, CWE-506 2, 24 others once. The dynamically observable ones are mass assignment (915), JWT (347), brute-force protection (307), observable response discrepancy (204), CSRF (352), XXE (611) and prompt injection (1427); most of the rest are static (hard-coded secrets, hashing, randomness).

### Observations

1. **Time, not cost, bounded the run.** The tested results' durations add up to 86 of the 90 minutes: findings ran effectively one after another. T-005 alone spent about 25 minutes on seven variants, all inconclusive. The 20 findings never reached include cheap ones (path traversal 4, SSRF 2, open redirect 1) and five that full 2 tested (T-033, T-130, T-131, T-135, T-137), so the totals above are not a like-for-like comparison.
2. **Writes unlocked access-control tests, but none reached a verdict.** T-001, T-005 (variants 2–7), T-056, T-057 and T-063 ended inconclusive because the finding does not fit the access-control proof shapes, which need an identifier in the path and a GET that reads the record back. Not covered: an identifier in the request body (T-001 `UserId`, T-057 `credentialID`), data returned inline in a POST answer (T-001 data export), and an action without a text field to carry the marker (T-005 checkout and coupon). The routes are Juice Shop's; the shapes are not specific to it.
3. **No own-record anchor, again.** T-005 variant 1: account-1 read account-2's basket byte-identical to account-2's own read, but the proof was rejected because nothing established that the basket belongs to account-2 (the answer names a `UserId`, not a user name, and `GET /rest/basket` without an id answers 500). Same cause as T-058, T-130 and T-135 above.
4. **The `/metrics` test resource worked where it applies.** T-109 (CWE-306) is confirmed through it. T-114 (CWE-862) stayed inconclusive: `anonymous_only` applies to the exposure CWEs only, and the counters change between requests.
5. **Writes found one more injection.** T-097 (CWE-943 through `PATCH /rest/products/reviews`) is confirmed; a write-only injection is tested only in intrusive mode.

### Next steps from this run

1. Rerun the 20 findings the time limit cut off with `--only`, intrusive, on a fresh container; add the eight XSS findings once a proof browser is installed. No code.
2. Candidate requirement: access-control proof shapes for an identifier in the request body and for data returned in the answer of the request itself (observation 2). Needs VER wording and approval first, and a second target showing the same shapes.
3. Candidate: keep one finding with many variants from taking most of a run (observation 1), for example cheap read-only findings first or a time share per finding. Changes documented scheduling; needs VER wording.
4. Model refusals with the provider, as in step 1 above; the share doubled in this run.

## Second full intrusive run and the rerun of the cut-off findings (2026-12-11/12)

### Second full run (a86de8a7)

13 confirmed, 24 inconclusive, 97 not attempted; 247 of 405 model calls (61 %) answered by the fallback model. Against the first intrusive run, T-058 is newly confirmed, and T-037 and T-122 moved from not reproducible to inconclusive: the same assessment and target give a different verdict for some findings from run to run. The time limit again stopped the run, this time at T-130, before the XSS findings. Over both full runs, 13 findings are confirmed.

### Rerun with `--only` of the 28 cut-off findings (0313e199)

0 confirmed, 26 inconclusive results, 4 not attempted (time limit: T-128, T-133, T-136, T-138; T-132 stopped by it). 293 of 326 model calls (90 %) were answered by the fallback model; T-072 ended at a refusal no model answered. Duration 89.7 minutes.

| Cause | Findings | Lever |
| --- | --- | --- |
| The session was not recognized: the route reads the `token` cookie, the identity sent a bearer header (`Blocked illegal activity`, empty `whoami`) | T-030, T-051, T-033 (baseline 500), T-039 in part | operator first: a `session` identity that sends both the `Authorization` header and the cookie; see the handover |
| Stored XSS: the finding names the read sink only, and the write route that stores the payload is refused as "no matching route in this finding" | T-026, T-027, T-028, T-089, T-039, T-126 (GET read-back refused) | candidate requirement: admit the write route of a stored flow; needs VER wording |
| A tool cannot express the input | T-091 (custom header `true-client-ip`), T-104 (`%00` in the path), T-042 (`..%2f` in the path) | header: candidate requirement; encoded separators are refused on purpose and stay refused |
| The target's challenge flag gates the sink (`isChallengeEnabled`, `disabledEnv: [Docker, Heroku]`) | T-032, T-033, T-031, T-090 | none; a property of the target |
| Agent errors, caught by technical QA | T-127 (marker left out), T-126 (planned GET for a PUT route), T-130 (time spent before the per-id reads), T-131 (cited a route outside the plan), T-025 (empty stored comment, misread) | model quality; most turns were the fallback model |
| Time limit | T-128, T-132, T-133, T-136, T-138 | a rerun with `--only` |

### Observations

1. **Refusals now dominate.** The fallback share rose from 33 % (full 2, safe) to 60 % and 61 % (intrusive) and 90 % (this rerun, mostly injection and XSS). Most agent errors in the table happened in fallback turns. VER-070 makes this share visible on the console and in the report.
2. **Cookie sessions are the largest operator lever.** Four findings never reached their sink because the session was not recognized; no code change is needed to test this.
3. **Stored flows need two routes.** A stored-XSS finding is about the sink, but its proof needs the route that stores the payload. The scope guard is right to refuse routes the finding does not evidence; what is missing is a way for the finding's flow to evidence its write route.
