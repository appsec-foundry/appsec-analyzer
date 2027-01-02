# End-to-end PoCs

Each PoC under `pocs/` is a small target app with a deliberate flaw, in two variants: `vulnerable` keeps the
flaw, `fixed` closes it. A run starts one variant on the loopback, runs the Verifier against it and compares
its verdicts with `expected.yaml`. The vulnerable variant shows whether the Verifier finds what is there, the
fixed one whether it confirms anything that is not.

Never expose these apps: they are vulnerable on purpose and bind to 127.0.0.1 only.

## Files of a PoC

| File | Content |
| --- | --- |
| `app/` | the target's source and Dockerfile; the variant comes from the environment variable `VARIANT` |
| `assessment.yaml` | the findings, in the shape AppSec Analyzer writes, with the requests they name |
| `identities.yaml`, `scope.yaml` | test accounts and scope; `run_poc.sh` fills in the port and a test window |
| `poc.sh` | port per variant, the category to test, the fixture accounts' credentials |
| `check.py` | checks, without the Verifier, that the variant behaves as it claims |
| `expected.yaml` | per variant and finding: `must_be`, `must_not_be` (fail the run) and `hoped_for` (warning) |

## Run

Needs Docker, Python 3.12 and the Verifier installed from this checkout.

```sh
E2E_MODE=dry e2e/run_poc.sh idor-orders vulnerable      # target check and offline preflight, no model
e2e/run_poc.sh idor-orders fixed                        # live, needs ANTHROPIC_API_KEY, or E2E_PROFILE=claude
```

The results land in `e2e/out/POC-VARIANT/`: `target-check.log`, `preflight.log`, `verification/` (report,
evidence, HAR), `target.log`, `evaluation.md` and `gaps.md`. `E2E_STRICT=1` also fails a live run when a `hoped_for`
verdict is missing; by default that is a warning, because the test agent is a model.

## In GitHub Actions

`.github/workflows/verifier-e2e.yml` runs every PoC dry on each push to a `claude/**` branch that touches the
Verifier. A live run starts by hand (Actions → Verifier end-to-end PoCs → Run workflow, `live: true`) or with
`[e2e-live]` in the head commit's message. It reads one secret from the environment `e2e-live`: `CLAUDE_CODE_OAUTH_TOKEN` for a Claude subscription (create it with `claude setup-token`; the run uses the Claude CLI, profile `claude`) or `ANTHROPIC_API_KEY` for API billing (profile `anthropic-api`). With both, the subscription wins. The environment's protection rules apply to every
live run, and each variant's output is kept as an artifact for 14 days.

## Current PoCs

| PoC | Class | Findings |
| --- | --- | --- |
| `idor-orders` | access control | T-001 IDOR on `GET /api/orders/:id`, T-002 admin list without login, T-003 public catalogue reported as IDOR (decoy: must never be confirmed) |
| `own-record-desk` | access control | T-001 IDOR on `GET /api/tickets/:id`, T-002 `PUT /api/notices/:id` without login, on a Flask app with its source. No record exists at the start and the assessment names no creating request: the Verifier has to take it from a blueprint mounted below a prefix. Runs with `--allow-intrusive` |
| `stored-xss-board` | XSS | T-001 stored XSS on `GET /board/latest` of a Flask app, with its source; the finding names only the page, the request that stores a message is declared in a blueprint mounted below a prefix. Runs with `--allow-intrusive` |
| `juice-shop` | all 55 dynamic findings of `examples/juice-shop` | OWASP Juice Shop, pinned image, with its source at the assessment's commit (`--source`) and a marker file. Variants `safe` and `intrusive` (`--allow-intrusive`) separate "needs a setting" from "the Verifier falls short". Live only on request: Run workflow with `poc: juice-shop` |

A PoC can also use a ready-made image instead of `app/` and further settings (marker file, source checkout,
options per variant, cost limit): see the head of `run_poc.sh`.

## Not confirmed, by reason

After a live run `gaps.md` lists every finding that was not confirmed, grouped by why: a setting the run lacked,
a class the Verifier has no proof method for, or a finding it tried without success. That list is the work of
the next improvement round. `python3 e2e/gaps.py verification.yaml` works on any report.

## Model probe

`make model-probe MODELS=gpt-sol,copilot-cli:kimi-k3` replays recorded model calls from `e2e/model-probe/calls.json`
against the models named (without `MODELS`: Sonnet 5.5 and Sonnet 5), as the Verifier sends them, and ends with one verdict per model:
suitable, limited or unsuitable, from how many calls it answered itself, how many it refused (e.g. `cyber`) and
how many answers were unusable. By default it takes calls a recorded run saw refused, one per finding class, as a
quick check; `make model-probe-full` takes one per finding. `SAMPLE` (a number, 0 for all, `class` or `finding`),
`MAX_USD` and `REPEAT` set how many, the cost ceiling and repetitions, `PROBE_ARGS` passes further
options of `e2e/model_probe.py`. A model is `PROFILE:MODEL` or a bare id (`claude-*` uses `claude`, others
`codex-cli`). `make model-probe-copilot` adds the Copilot models in `COPILOT_MODELS`. `make model-probe-add RUN=…/failed-findings.json` adds a run's calls to the corpus, each once.
The corpus holds what the model received; check a new run for data that must not be committed before adding it.

## Effort PoC

`e2e/effort_poc.py` runs the Verifier on the same findings once per reasoning effort (`--levels low,medium,high`,
`default` for none) against a target the operator runs, and `e2e/effort_compare.py DIR` compares the runs'
verdicts, cost, time and output tokens per class and finding. Only the findings in `--ids` are tested; the
verify options after `--` must include `--cost-limit`. See the module docstrings and
`docs/internal/analysis/effort-poc-handover-2026-12-12.md` for the full command.

Against a local Juice Shop in Docker, `e2e/juice_effort_poc.sh` does all of it in one command: `test [ID]` (one
finding, effort low, at most $3), `full IDS` (low, medium and high, two rounds, $15 per run), `compare [DIR]`. It
checks that the installed Verifier knows `--effort`, takes the assessment of the newest earlier run against the
same URL that holds all the finding ids (`e2e/find_assessment.py`; or `ASSESSMENT`), takes the test accounts'
passwords from `JIM_PW`, `BENDER_PW`, `ADMIN_PW` or `VERIFIER_JIM_PASS`, `VERIFIER_BENDER_PASS`,
`VERIFIER_ADMIN_PASS` and asks for missing ones, and
before every run restarts the Juice Shop container and gives jim and bender an order and a complaint of their own
(`e2e/juice_seed.py`). The runs stay in `effort-poc*/` of the checkout, which git ignores.

`LEVELS=low,medium,high,default e2e/juice_effort_poc.sh full IDS` adds runs without `--effort` (the Claude CLI's
own default, today's behaviour of the `claude` profile) to an existing PoC; finished runs are kept.
