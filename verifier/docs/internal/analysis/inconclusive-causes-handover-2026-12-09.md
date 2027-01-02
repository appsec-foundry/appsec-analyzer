# Handover: fewer inconclusive results (2026-12-09)

This handover lets a fresh session continue the work on branch `claude/tender-wright-7hm35y`. The measurements behind it are in `inconclusive-causes-juice-2026-12-09.md` (same folder), and that document comes first. Earlier context is in `inconclusive-results-2026-12-08.md`.

## Goal and guardrails

The goal is fewer inconclusive results through a better agent, not by raising budgets.

- **Fix the cause, not the case.** No routes, fields or findings of one target go into code.
- **Never loosen a code-checked proof, scope rule, budget or write lock.**
- **New behaviour gets VER wording first, then waits for approval.** Present one decision at a time and state the model cost of each change.
- **Tests run offline with fakes.** No `verify`, `preflight` or guided runs and no real model calls from the coding session; the operator runs targeted tests on their machine.
- **Never commit run directories or credentials.** Leave ENGINE_VERSION and INTERFACE_VERSION alone and create no tags.
- **Keep the knowledge graph current.** Run `graphify query` before reading code. `graphify update .` after code changes cannot run in the cloud container, so the operator runs it locally.

## State of the branch

| Commit | What |
| --- | --- |
| 87cef12 | `tests/tools/inconclusive_causes.py`: gives each undecided variant one cause and its step counts (`python tests/tools/inconclusive_causes.py RUN_DIR [--json] [--all]`) |
| ad943b4 | `negative_ready`, the counterpart of `proof_ready` for injection negatives (`agent/proof.py`, `agent/experiments.py`, `agent/loop.py`); restores VER-043 |
| fd41d97 | the analysis tool reads a stopped run from `agent-log.jsonl` alone; the second run is recorded |
| 48ef92c | the CWE-943 prompt example `abc' && {{predicate}} && 'x'=='x` contradicted `js_controls`; the prompt now gives examples for baseline 1, and the refusal names the baseline, the template's start and a quoted example (restores VER-011) |
| d213dcd | analysis of T-038 |

The full test suite passes except `tests/test_callback.py::test_a_local_target_without_a_callback_gets_one_on_a_free_loopback_port`, which fails in the cloud container for want of IPv6 and predates this work. `appsec_verifier/cli.py` has two pre-existing E501 lines (156, 849).

## Results so far (Juice Shop, safe mode, Sonnet 5.5)

- **First run (main, 8e407b4e).** 5 inconclusive variants, all with the proof rejected; the measures of 2026-12-08 (a to d) rescue none.
- **Second run (branch 1994b182, with admin account, stopped).**
  - T-054 confirmed with the admin account.
  - T-122 not reproducible through `negative_ready`; the agent followed the signal in its next decision.
  - T-037 failed on the prompt example, fixed in 48ef92c.
  - T-038 sent no request at all: 13 read decisions looking for an existing order id, $2.53.
  - T-058 has no own-record anchor (`whoami` answers empty).

## Next steps

1. **Done: the T-037 runs.** Run a stopped at a $0.75 cap before a second context; run b ended not reproducible with a checked proof, via the new prompt example and `negative_ready`. Both are recorded in the analysis, with two findings for later: every model call fell back to Sonnet 5 after a cyber refusal, and the negative check refuses a pointer whose field is absent in the controls (`/data/0`), which the boolean check reads as no value.
2. **Decision 2, proposed and not approved: a note after orientation steps (T-038).** This is an addition to VER-043, held until the T-037 runs are evaluated so that one change is tested at a time.
   - Draft: after three decisions in a row of `read_context`, `read_source`, `find_source`, `search_source` or `derive_request` since the last request or accepted plan, the third result carries a note.
   - The note says that an answer of the finding's route to the plain request, or to a value of the agent's own choice, is itself evidence (an empty answer, an error, an echo), and that a plan or that request comes next unless the proof needs a specific source line.
   - It refuses nothing, costs no step and appears at most twice per agent run.
   - Logging `search_source`'s match count comes with it (the action log keeps no result for it today).
   - It saves decisions but rescues no verdict for T-038 on this instance: the route echoes the id with every non-word character stripped.
3. **Open and not proposed yet:**
   - **T-058:** an own-record anchor derived in code. Check against VER-067; it changes how credentials are used, so it needs a requirement first.
   - **Echoed input in an injection negative:** an echoed, sanitised input makes the controls of a negative differ (T-038 on 2026-12-09). This is a proof-rule question.
   - **Evidence-review correction rounds without effect:** about $0.30–0.50 per confirmed finding.
   - **`presentation_request` after an inconclusive verdict:** about $0.08–0.13 per variant (VER-059).

## Full run of 2026-12-10

Recorded in the analysis. 9 of 16 variants that ran to their end were decided. A call stopped at the rest of the cost ceiling is now the cost limit (VER-015 fix). `/metrics` (T-109, T-114) is checked and needs no proof change: VER-057 states that an answer that changes between requests is never identical and that a `test_resources` entry with a stable text proves it instead (`anonymous_only: true`, the exposure comparison of `access_observation.py`); an agent-chosen text would loosen a code-checked proof. Done: when the request without a login got a 2xx answer with content that is not the account's identical one, the reason (experiment feedback, proof check, report) now names that entry (`signed_in_check` in `agent/experiments.py`, VER-057). Open after it: injection calls running on the fallback model (63 of 64).

## Second full run of 2026-12-10

Recorded in the analysis: the cost question, the fallback count and the `/metrics` hint work; verdicts unchanged in sum. Next candidates: the session cookie for token logins (T-058, T-130, T-135; needs a requirement, see handover task 8 of 2026-11-22) and the account's access for authorised security testing (refusals; not code).

## Queued after the full run of 2026-12-10

- **Done: running findings in the progress display (VER-026).** The first row now shows `running` in the ID column; the rows still start in the DETAIL column as in AppSec Analyzer. With findings tested in parallel, the rows of the running findings (`_unit_row` in `appsec_verifier/progress.py`) start in the detail column with no time and no id, right under the last log line, so they read as a continuation of that line's finding (seen as "T-038 step 22" followed by rows for T-038, T-045, T-102, T-105). Give the block its own label in the id column or set it off from the log. Display only; no agent behaviour or model cost.
- **Done: the model that answered (VER-017).** A step the fallback model chose names it in the console in place of `model`; the report's run facts give `Fallback model: N of M model calls answered by … after a refusal (…)`, and `verification.yaml` carries `meta.model_calls` and `meta.model_fallbacks`. The status line's `Sonnet 5.5 plans` still names the chosen model, since it is shown before the call answers. Was: "Sonnet 5.5 plans" is the configured model (`self._model`); when the fallback model answered after a refusal the display still names the configured one. Decide whether the display, like the action log, names the model that answered.

## Operator's targeted run

The operator installs the branch with `pipx runpip appsec-verifier install --force-reinstall --no-deps --no-cache-dir "git+https://github.com/appsec-foundry/appsec-verifier.git@claude/tender-wright-7hm35y"`; `make install` installs main. `appsec-verifier --version` shows the commit. A targeted run is the full command with `--only T-037 --output DIR` and `--cost-limit 10` (the finding's cap is 25 % of the ceiling; `--cost-limit 3` capped run a at $0.75, see the analysis), with the accounts given as `--account USER=VAR` and `--admin-account USER=VAR`, passwords in environment variables, and `--source` pointing at the application's checkout. A run stopped with Ctrl-C writes only `agent-log.jsonl`, which the analysis tool reads on its own.
