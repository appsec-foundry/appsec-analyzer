# Handover: effort PoC on the operator's machine (2026-12-12, updated 2026-12-13)

For a fresh session: what runs where and what comes next. **All results and observations are in
[`effort-poc-analysis.md`](effort-poc-analysis.md)** (living document: read it first, update it after every run,
do not re-derive it from logs). Background and the decision the PoC feeds:
[`effort-poc-handover-2026-12-12.md`](effort-poc-handover-2026-12-12.md).

Branch: `claude/peaceful-mccarthy-u5fmxg` (continues `claude/tender-archimedes-sx2hgz`, which was restarted from
`main` after PR #13; no pull request for these commits yet: the maintainer opens or merges PRs themselves and wants
none without asking).

Guardrails (AGENTS.md, unchanged): no real `verify` run or model call from a cloud session; the operator runs Juice
Shop and the Verifier on their own machine and is authorised to test it; every live run has a cost limit; never loosen a
code-checked proof, scope, budget or write lock; a new default (model or effort) is a change to model use and needs
VER wording and the maintainer's approval first; never commit run directories or credentials.

## 1. The question

Does a higher reasoning effort confirm findings that `low` leaves inconclusive, in which weakness classes, and what
does each level cost per finding and in time? Levels compared: `low`, `medium`, `high` (the maintainer's "normal" is
`medium`). The CLI default (no `--effort`) can be added as level `default`. Hypotheses and the earlier probe numbers
are in `effort-poc-handover-2026-12-12.md` section 1 and 3.

## 2. What was built (all on the branch, offline tests in `tests/test_effort_poc.py`, 10 pass)

| File | What it does |
| --- | --- |
| `e2e/effort_poc.py` | Runs `appsec-verifier verify` on the same findings once per level. Only `--ids` are tested (refuses without); the verify options after `--` must hold `--cost-limit`; it sets `--only`, `--effort` (`default` sends none), `--output OUT/rN-LEVEL`, `--no-earlier-hints --non-interactive --yes` and refuses them from the caller. `--rounds 2` reverses the order in round 2. `--prepare CMD` runs before every run (else it waits for Enter). Shows plan and maximum cost (runs × limit), asks once (`--yes` skips). Skips finished runs, repeats interrupted ones with `--overwrite`, waits on Ctrl-C until verify wrote its report. `OUT/effort-poc.json`: order, times, exit codes, no options or credentials. |
| `e2e/effort_compare.py` | Reads run directories (or a parent such as `effort-poc/`) and prints Markdown tables: per run, per level (rounds added), per class, per call kind (test steps vs evidence/technical reviews), per finding (`*` where verdicts differ). Fields: verdict, cost (Σ `model[].usd` of `agent-log.jsonl`), minutes, steps, `limits_hit`, output tokens per call (mean, max), fallbacks, technical-review objections (`needs-attention`). A finding's verdict is the best of its variants (`verification.yaml` has one result per variant; the recorded run counts 4 confirmed / 5 inconclusive results, which are 4 / 4 findings). `--ids`, `--json`. |
| `e2e/juice_seed.py` | Juice Shop only, stdlib only. Per account (`USER=VAR`, password from env): sign in, fill the own basket if empty, check out, file a complaint, then check order history and complaints list. The token goes as `Authorization: Bearer` and as cookie (`/rest/user/whoami` reads only the cookie). |
| `e2e/find_assessment.py` | Prints the assessment of the newest earlier run (`<data>/appsec-verifier/runs/*/*/verification.yaml`) whose `meta.target.base_url` has the same host and port as the URL (localhost, 127.0.0.1, ::1 count as one) and whose `meta.source_assessment` still exists and lists every requested id among its `threats`; else `--fallback FILE` if that lists them; else exit 1. |
| `e2e/juice_effort_poc.sh` | One command for the operator: `test [ID]` (default T-072, `low`, 1 round, $3, 900 s), `full IDS` (`low,medium,high`, 2 rounds, $15 per run, 3600 s), `compare [DIR]`, `reset`. Checks that the installed Verifier knows `--effort` (offers `pipx install --force --python python3.12 <repo>`), runs the Python scripts with the Verifier's own interpreter (first line of `appsec-verifier`), takes `ASSESSMENT`, else what `find_assessment.py` finds, falling back to the recorded Juice Shop assessment in `tests/fixtures/full-run/juice-shop-20261209/`; takes the passwords of jim@, bender@, admin@juice-sh.op from `JIM_PW`, `BENDER_PW`, `ADMIN_PW`, else from `VERIFIER_JIM_PASS`, `VERIFIER_BENDER_PASS`, `VERIFIER_ADMIN_PASS` (must be exported), else asks hidden; uses `<itself> reset` as `--prepare` (docker restart of the container whose image names juice-shop, or `JUICE_RESET_CMD`; wait for `/rest/admin/application-version`; seed jim and bender), writes the comparison to `DIR/compare.md`. Env: `JUICE_URL`, `JUICE_CONTAINER`, `JUICE_RESET_CMD`, `ASSESSMENT`, `MODEL` (default `claude-sonnet-5`), `MAX_DURATION`. |

Added since (all tested offline): `effort_compare.py` columns "unlogged calls" (`meta.model_calls` minus logged
calls), "target errors" (`request failed: …` in the action log), "model failed" (findings ended by a failed model
call); `--ids` also filters these. `effort_poc.py` prints the comparison command with its own interpreter. The
wrapper: `LEVELS` chooses the levels of `full` (`default` = no `--effort`), `MAX_DURATION` the time limit per run,
`compare [DIR [IDS]]`, and `full` compares only its ids.

`.gitignore` ignores `/effort-poc*/`. `e2e/README.md` (section Effort PoC) and `effort-poc-handover-2026-12-12.md`
section 3 point to the scripts.

Checked in the cloud container against a throwaway `bkimminich/juice-shop` container: restart resets the database
(order count back to 1), seeding works for jim and bender (bender has one pre-seeded complaint), wrong password and
missing variable are reported; the whole `test` mode ran with a stand-in `appsec-verifier` (no verify run, no model
call) and produced the expected verify command:

```
verify --assessment … --url http://127.0.0.1:3000 --account jim@juice-sh.op=JIM_PW --account bender@juice-sh.op=BENDER_PW
  --admin-account admin@juice-sh.op=ADMIN_PW --login-url http://127.0.0.1:3000/rest/user/login --allow-intrusive
  --profile claude --model claude-sonnet-5 --cost-limit 3 --max-duration 900 --only T-072
  --output effort-poc-test/r1-low --effort low --no-earlier-hints --non-interactive --yes
```

**Closed 2026-12-13:** the proposals were implemented and merged (appsec-foundry/appsec-verifier#16). The next
task is in [`session-cookie-handover-2026-12-13.md`](session-cookie-handover-2026-12-13.md); this handover stays as
the reference for the PoC tooling and the operator's machine.

## 3. State (2026-12-13, midday)

- **Both rounds done and valid** (`MAX_DURATION=7200 e2e/juice_effort_poc.sh full
  T-038,T-054,T-058,T-072,T-130,T-131,T-135,T-137`): low 5/16, medium 5/16, high 7/16 confirmed; tables and reading
  in analysis sections 3 and 6. `default` runs dropped (operator); the PoC is closed. Summary for the maintainer:
  [`effort-poc-summary-2026-12-13.md`](effort-poc-summary-2026-12-13.md).
- From this session on, the docs are updated on `claude/dazzling-cerf-11yt1f` (based on
  `claude/peaceful-mccarthy-u5fmxg`); the scripts are unchanged, so the operator's checkout of
  `claude/peaceful-mccarthy-u5fmxg` runs the next step as it is.
- Invalid runs moved out of `effort-poc/`: `~/effort-poc-r1-high-juice-down`, `~/effort-poc-r2-high-usage-limit`
  (why: analysis section 4).
- Operator's machine: checkout `~/appsec-verifier` on this branch (they `git pull` before each start); Juice Shop
  in Docker on `http://localhost:3000` (container name changes, the wrapper finds it); Verifier in pipx
  (`~/.local/pipx/venvs/appsec-verifier/bin/python`, 3.12; system `python3` is 3.10, never run the e2e scripts
  with it; a Verifier change on the branch needs `pipx install --force --python python3.12 ~/appsec-verifier`,
  the e2e scripts do not); passwords exported as `VERIFIER_JIM_PASS`, `VERIFIER_BENDER_PASS`,
  `VERIFIER_ADMIN_PASS`.
- **The runs use the operator's Claude subscription** (profile `claude · login`), the same quota as their chat with
  Claude. A run started near the limit fails ("model failed" column, analysis 4.5).
- The operator's local `main` has a stash `vor effort-poc` (`git stash push -u -- e2e/model_probe.py
  graphify-out`: a staged change to `e2e/model_probe.py`, content unknown, and graphify churn); restore with
  `git switch main && git stash pop`. Untracked `effort.jsonl`, `probe-20.jsonl` in the checkout root are their
  model probes (not analysed; analysis section 6 on reading them).
- Communication: the operator works in German, wants one concrete step at a time with complete commands (no
  placeholders: one was once typed literally), and checks the console during runs. Answer in German; write the
  repository docs in English.

## 4. Next steps

1. ~~**Round 2 tables.**~~ Done 2026-12-13 (a `limits hit` of one finding's step limit, as T-072 in r2-high, does
   not void the run; a run limit would). Original note: when the operator sends `cat effort-poc/compare.md`: check "target errors", "model
   failed", "limits hit" are 0 for every run (else the run is invalid: move it out of `effort-poc/` and rerun
   with the same command); fill in analysis sections 3, 5 and 6 (USD, tokens, per-finding verdicts of r2), and
   the change log.
2. ~~**Read both rounds**~~ Done (analysis section 6): only T-058 shows an effort effect in both rounds; `low`
   holds up. Original note: **Read both rounds** (analysis section 6): per class, does `medium`/`high` confirm what `low` does not in both
   rounds; cost and minutes per finding; reviews vs steps. A single differing verdict is noise.
3. ~~**`default` level**~~ Dropped by the operator 2026-12-13 (reason: analysis section 6). Original note: (agreed with the operator, only if `low` still holds up after round 2; if `high` clearly
   wins in both rounds it is not needed): two runs without `--effort`, today's behaviour of the `claude` profile.
   Only the four findings where levels differ, to halve time and cost (at most 2 × $15):
   `LEVELS=low,medium,high,default MAX_DURATION=7200 e2e/juice_effort_poc.sh full T-038,T-054,T-058,T-072`
   (finished runs are kept; the comparison then reads only these four ids, so compare the full set separately
   with `e2e/juice_effort_poc.sh compare effort-poc T-038,T-054,T-058,T-072,T-130,T-131,T-135,T-137`).
4. **Optional, after the PoC: cookie session for access control** (analysis 5.5): `method: command` identities
   (`auth/program.py`) whose login program signs in and prints `{"headers": {"Authorization": "Bearer …"},
   "cookies": {"token": "…"}}`; run T-058, T-130, T-131, T-135 at one level to measure what the session gap costs.
   Needs an identities file and the program (to be written here, offline-tested); the operator runs it.
5. ~~**Write up for the maintainer**~~ Done: `effort-poc-summary-2026-12-13.md`. Original note: recommendation (default effort, model, per call kind or class) with the
   numbers, and the Verifier issues of analysis section 7. Each change needs VER wording first; no default
   changes without the maintainer's approval. Ask the operator before publishing anything.
6. Speed (asked by the operator): model latency dominates; findings run one at a time in intrusive mode by design.
   Levers: fewer findings (step 3), or levels in parallel against one Juice Shop container each (runner change;
   uses the subscription three times as fast). Not built.

## 5. Open questions for the maintainer

Listed with evidence in analysis section 7 (11 items: target down, a crash the test caused, console wording, a
test-course view with a draft page, progress display, usage limit classification, session cookie, redirect
allowlist in context, `submit_verdict` null field, T-137 scope rule, evidence rendering).

## 6. Notes for the session

- `ruff check .` fails on `main` already (15 findings in `host_kimi.py`, `cli.py`, `e2e/gaps.py`,
  `e2e/model_probe.py`, `tests/test_host_kimi.py`); check changed files with `ruff check <files>`.
- Full suite in the cloud container: all pass except `tests/test_callback.py::test_a_local_target_without_a_callback_gets_one_on_a_free_loopback_port`
  and `tests/test_browser_login.py::test_unavailable_names_what_is_missing` (Playwright not installed); both
  environment, unrelated.
- graphify is not preinstalled; the committed graph is from `graphifyy==0.9.110` (a newer version rewrites the
  whole AST cache). `pip install graphifyy==0.9.110`, then `graphify update .`.
- Docker works in the cloud container after starting `dockerd` by hand; useful to test Juice Shop helpers, never for
  a verify run.
