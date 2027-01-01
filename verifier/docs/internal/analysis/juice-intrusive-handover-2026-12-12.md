# Handover: intrusive Juice Shop runs and next levers (2026-12-12)

This handover lets a fresh session continue on branch `claude/happy-pascal-uxzd6z`; VER-070 and the first analysis are already merged to main through appsec-foundry/appsec-verifier#8. The measurements are in `inconclusive-findings-2026-12-10.md`, sections "Intrusive run of 2026-12-10 (evening)" and "Second full intrusive run and the rerun of the cut-off findings"; read those first.

## Guardrails (unchanged)

- **Fix the cause, not the case.** No routes, fields or findings of one target go into code.
- **Never loosen a code-checked proof, scope rule, budget or write lock.** Encoded separators (`..%2f`, `%00`) stay refused.
- **New behaviour gets VER wording first, then waits for the maintainer's approval** (AGENTS.md). Clearer messages, fixes, tests and docs need none.
- **Tests run offline with fakes.** No real runs or model calls from the cloud session; the operator runs Juice Shop on their laptop.
- **Never commit run directories or credentials.**
- **Knowledge graph:** `graphify query` before reading code. `graphify` is not installed in the cloud container; the operator runs `graphify update .` locally after code changes.
- The maintainer prefers short, plain German answers.

## State of the branch

| Commit | What |
| --- | --- |
| 83427fc | analysis of the first intrusive run |
| d4160fd | VER-070: console and report say how far model refusals shaped a run (`verify/report.py` `model_refusals`, `cli.py` `_refusal_facts`, one-time `!` line in `progress.py`) |
| 64ae357 | merge of main |
| (this commit) | second full run, the `--only` rerun, this handover |

Full test suite: everything passes except `tests/test_callback.py::test_a_local_target_without_a_callback_gets_one_on_a_free_loopback_port` (no IPv6 in the cloud container, pre-existing). ruff shows 6 pre-existing errors (long lines in `cli.py`, `e2e/gaps.py`).

## Results (Juice Shop, intrusive, 134 results)

- Full run 1 (44aa2b46): 12 confirmed, 2 not reproducible, 21 inconclusive, 99 not attempted.
- Full run 2 (a86de8a7): 13 confirmed, 24 inconclusive, 97 not attempted. 13 findings confirmed over both.
- `--only` rerun of 28 cut-off findings (0313e199): 0 confirmed; causes in the analysis table.
- Of the 97–99 not attempted, 64 have no proof method for their CWE; the rest are time limit, missing browser, `session_checks`.

## Operator setup

The maintainer runs `~/juice.sh <assessment.yaml>` (source of the last version was the previous session's scratchpad; ask them for it if needed). It starts container `juice-verifier`, logs in jim, bender and admin by e-mail (`JIM_PW`, `BENDER_PW`, `ADMIN_PW`), writes an intrusive scope with a marker file and `/metrics` test resources, dry-runs, asks, runs. `ONLY=T-…,T-…` restricts the findings; `COST_LIMIT` 40, `MAX_DURATION` 5400.

## Next steps, by expected gain

1. **Cookie session (no code, try first).** Juice Shop routes such as `/dataerasure`, `/profile`, `/profile/image/url` read `req.cookies.token`, so a bearer header alone answers `Blocked illegal activity`. Check how the script's identities log in (`form` with a JSON token gives a bearer header only). Try identities with `method: session` and `headers_env` for both `Authorization: Bearer <jwt>` and `Cookie: token=<jwt>` (docs/specification.md, identities file), then rerun `ONLY=T-030,T-033,T-039,T-051`. If that works and the form login should do it by itself, that is new behaviour: write VER wording (e.g. a form login whose JSON answer carries a token may also send it as a named cookie, declared in the identity) and wait for approval.
2. **Time-limited findings.** `ONLY=T-128,T-132,T-133,T-136,T-138` rerun; no code.
3. **Stored flows (candidate requirement).** Stored-XSS findings (T-026, T-027, T-089) name only the render sink; the store route is refused as "no matching route in this finding". Draft VER wording for letting a finding's evidenced data flow admit its write route, with the same marker and write-lock rules, and check it against a second target before proposing.
4. **Custom request headers (candidate requirement).** T-091 needs a header input (`true-client-ip`); `http_request` has none. Only as declared, finding-evidenced header inputs.
5. **Earlier candidates still open** (from the first-run section): access-control shapes for an id in the body and data returned inline; a time share per finding so one finding cannot take the run.
6. **Model refusals.** 60–90 % of calls went to the fallback model, and most agent errors fell in those turns. Not a code lever; raise with the provider.

## Open items

- The commit with this handover is pushed on the branch but has no pull request yet.
- The e2e live workflow has never run (needs `CLAUDE_CODE_OAUTH_TOKEN` in environment `e2e-live`).
