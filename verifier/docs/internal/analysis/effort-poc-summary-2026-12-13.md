# Effort PoC: summary and recommendation for the maintainer (2026-12-13)

Status: proposals 1–3 implemented on `claude/dazzling-cerf-11yt1f` (2026-12-13, VER-023 amended) for the
maintainer's review in a pull request; nothing merged. Numbers and log details: [`effort-poc-analysis.md`](effort-poc-analysis.md);
background: [`effort-poc-handover-2026-12-12.md`](effort-poc-handover-2026-12-12.md).

## Bottom line

- **`low` is enough for almost everything we could measure.** Over 16 finding runs per level, `low` confirmed 5,
  `medium` 5, `high` 7, at $0.37, $0.50 and $0.66 per finding and 1.7, 3.0 and 4.3 minutes per finding.
- **Only one finding (T-058) needed `high`, and that held in both rounds.** At the other seven, effort had no
  effect, or an effect that the two rounds did not agree on.
- **`medium` is the worst trade:** it confirmed no more than `low`, cost 35 % more and took almost twice as long.
- **Proposal:** set `low` as the `claude` profile's default effort, with `claude-sonnet-5` as its model. Keep
  `--effort high` as the documented way to re-run findings that stay inconclusive. Do not split effort by call kind.

## What was measured

| Item | Value |
| --- | --- |
| Target | OWASP Juice Shop in Docker on the operator's laptop, reset and seeded (one order and one complaint per account) before every run |
| Assessment | recorded Juice Shop assessment of 2026-12-09 |
| Model, profile | `claude-sonnet-5`, `claude` profile (subscription login), Claude CLI 2.1.346 |
| Levels | `--effort low`, `medium`, `high`; 2 rounds, round 2 in reverse order; `--no-earlier-hints` |
| Findings | 8: T-054, T-058, T-130, T-131, T-135, T-137 (access control), T-038 (NoSQL injection), T-072 (open redirect) |
| Limits per run | $15, 120 min, ≤ 12 steps per finding |
| Validity | 6 valid runs; 0 target errors and 0 failed model calls in each. Four earlier runs were void (Juice Shop crashed, 60-minute limit, subscription usage limit) and were repeated |

USD is Σ `model[].usd` of the action logs at API prices. The subscription runs pay no USD, so the figures only
compare the levels with each other.

## Results

| | low | medium | high |
| --- | --- | --- | --- |
| Confirmed (round 1 / round 2) | 2 / 3 | 2 / 3 | 4 / 3 |
| Confirmed of 16 | 5 | 5 | 7 |
| USD per finding | 0.37 | 0.50 | 0.66 |
| Minutes per finding | 1.7 | 3.0 | 4.3 |
| Output tokens per call (largest) | 763 (3551) | 1218 (6085) | 2522 (14,972) |
| Run of 8 findings (round 1 / round 2) | 14 / 13 min | 28 / 22 min | 39 / 36 min |

| Finding | Effect of effort (both rounds) |
| --- | --- |
| T-054 user list without role check | none: confirmed at every level, ~$0.32, 1 min |
| T-058 any user record | **`high` confirmed it in both rounds, `low` in neither, `medium` in one** |
| T-038 NoSQL `$where` | `low` and `high` confirmed it in both rounds, `medium` in neither. Higher effort did not do better here. `low` did it for $0.38 in 1 min, `high` for $1.16 in 3 min |
| T-072 open redirect | depends on guessing an allowlist entry the agent cannot see: low 1/2, medium 2/2, high 1/2 |
| T-130, T-131, T-135 | inconclusive at every level: the Verifier's form login sends no session cookie, so Juice Shop's `whoami` is empty and the own-record anchor of the proof is missing (issue 7 below) |
| T-137 admin endpoints | inconclusive at every level: access was observed, but no scope rule says it should be refused (issue 10) |

## Reading

- On findings the Verifier can prove at all, `high` added one confirmation (T-058). It got there by creating its own
  marked record, which avoids the missing session cookie. Seen across 16 runs per level, that is 2 more
  confirmations for 78 % more cost and 2.5 times the time.
- At `high`, the extra cost is spread over steps and reviews. Reviews took 21 calls at `high` (9 at the other
  levels), at 5 times the output tokens. The confirmation `high` added came from the steps, so "steps `low`,
  reviews `high`" has no support here.
- Cost is not the issue at any level: all stay well under the target of about $1 per finding. Time is: `high`
  needed the 120-minute limit for 8 findings and single answers of up to 2m42s.
- Versus today's behaviour: the `claude` profile currently sends no `--effort`, so the Claude CLI's own default
  applies. According to the Claude Code documentation (code.claude.com/docs/en/model-config, read 2026-12-13), a
  model's default effort is `medium` for Sonnet 5.5, Opus 5.5, Haiku 5.5 and Fable 5.2, and `high` for the other
  models, `claude-sonnet-5` among them. The PoC's `high` level is therefore probably what the `claude` profile does
  today with `claude-sonnet-5`. This is not verified for CLI 2.1.346. The API documentation gives `high` as Sonnet
  5.5's default, which contradicts the CLI page. It was not run in this PoC (decided with the operator, 2026-12-13). Its cost and time are known from earlier
  measurements: in the model probe, 1866 output tokens and 22 s per call against 424 and 6 s at `low`; in the A/B
  run with `--model claude-sonnet-5`, $0.73 and 6.6 minutes per finding (5 other findings, so not directly
  comparable). The default model, `claude-sonnet-5-5`, is refused by the CLI on many security calls (`cyber`) and
  falls back to `claude-sonnet-5` with a cold cache: $1.01 per finding, 14 minutes for 5 findings.

## Proposals (each needs VER wording first)

1. **Default effort of the `claude` profile: `low`.** VER-023 already says "without it the profile's documented
   effort applies"; the change is to document `low` for `claude` and send it. A possible wording for the profile
   table: "`claude`: reasoning effort `low` unless `--effort` names another."
2. **Default model of the `claude` profile: `claude-sonnet-5`.** The argument against it in the A/B run (2.3 times
   slower) came from the CLI's default effort. At `low` it was the fastest and cheapest configuration measured. It
   also removes the refusal fallback of `claude-sonnet-5-5`, and with it the open "sticky fallback" proposal.
3. **Document `--effort high` as the second try** for findings that stay inconclusive: one re-run of those ids
   (`--only`). Not automatic. An automatic escalation would be a new behaviour with its own VER item, and this data
   (one finding) does not justify it.
4. **No effort per call kind or weakness class.** The data does not support it.

## Draft wording (for the maintainer; nothing applied)

1. VER-023, last sentence: "The operator can set the reasoning effort of an agent CLI profile for one run; without
   it the profile's documented effort applies: `low` for `claude`, `medium` for `codex-cli` and `copilot-cli`."
2. VER-023, after "an API with a key.": "The `claude` profile uses `claude-sonnet-5` unless `--model` names another."
3. `docs/cli.md`, Model and costs (documentation only, no VER item): "A finding that stays `inconclusive` may get
   further with `--effort high`: re-run it with `--only`. It costs about twice as much and takes about two and a half
   times as long."

## Limits of this PoC

- 8 findings in one application, 2 rounds: a single differing verdict is noise. Four findings could not be confirmed
  at any level, so the PoC says little about access control beyond T-054 and T-058, and nothing about XSS.
- One model (`claude-sonnet-5`) and one CLI version. Effort levels may behave differently on other models.
- `low` and `high` were not compared against the CLI default in live runs (see Reading).

## Verifier issues found on the way

Details and evidence in analysis section 7. Each needs VER wording before code.

1. The run keeps testing after the target stopped answering and reports the rest inconclusive.
2. A test request crashed Juice Shop (T-037, `GET /rest/products/abc/reviews`): a one-request DoS, reported nowhere.
3. Proof-check messages on the console are hard to read; the report has plain wording for some, the console for none.
4. A readable course of each test in the report (draft page exists, private to the operator).
5. The progress display looks like an estimate where it is a limit (PR #14 on `main`, not yet on the PoC branch, changed the LEFT column; not checked against this issue).
6. A subscription usage limit is classified as `host_error`, not `quota_exhausted`.
7. Form logins send no session cookie, so cookie-reading endpoints (`whoami`) see no user. This blocked three
   access-control findings at every level.
8. The redirect allowlist is not in the agent's context; asking for missing context fields costs steps.
9. `submit_verdict` with a null field is refused.
10. T-137 needs a scope rule to confirm; an assessment-only run cannot.
11. Evidence reviews flag the Verifier's own rendering (truncated step lines, a mixed-unit line).

Issue 7 matters most for future measurements: with it fixed, a re-run of T-058, T-130, T-131 and T-135 would show
whether access control profits from effort at all.
