# Layout

Paths without a directory lie in `appsec_verifier/`. Keep this table aligned when a module is added, moved or changes its role.

| Path | Role |
| --- | --- |
| `appsec_verifier/cli.py` | argparse entry point: `scope`, `verify`, `preflight`, `export`, `runs`, `update`; without a command the guided run (`guided.py`) |
| `loader.py`, `matchkey.py`, `locations.py` | read the assessment, classify and select findings, narrow a grouped finding to each location (VER-082) (offline) |
| `graphql.py` | GraphQL requests (VER-086): an argument as an input, mutations as writes, answers of errors alone (offline) |
| `scope/guard.py` | `ScopeGuard`: allows or refuses each host, port, path and scheme |
| `preflight.py` | confirmation gate (VER-002) and the pre-flight checks before the first finding (VER-032) |
| `run_plan.py` | the model's plan of the run before the first test: its input, the check of the answer, the order and each finding's part (VER-084) |
| `limits.py`, `budget_prompt.py` | `RunBudget`: request, model-call, cost and time caps, raises `LimitExceeded`; in an interactive run the question for a higher cost ceiling (VER-015) |
| `write_prompt.py` | in an interactive run the question for write requests safe mode does not send (VER-052) |
| `problem.py` | the message for an unexpected error and the address for reporting a possible defect |
| `invocation.py` | the command typed, `appsec-verifier` or the Analyzer's `verify`, for the logo, help and commands to copy |
| `term_style.py` | console colour and logo, adapted from AppSec Analyzer; colour only after `printable` |
| `progress.py` | `RunProgress`: the run's progress grid and live status line during `verify`, as in AppSec Analyzer |
| `run_dirs.py`, `runs.py` | without `--output`, each run's own private directory in the user data directory, and the run `--resume` continues (VER-058); the lock of a run in progress, and `runs`: list and remove runs after a yes (VER-064) |
| `readiness.py` | `check`: which tests this machine is ready for, offline; AppSec Analyzer reads its JSON (VER-091) |
| `update.py`, `version_info.py` | `update`: pipx reinstall after a yes (VER-033); `--version` from the build stamp `build-info.json` (written by `setup.py`) or Git |
| `tools/http.py` | `GuardedHttpClient`: every target request goes through scope and budget |
| `auth/` | sessions per test identity (`sessions.py`), the token of a login answer (`login_token.py`); sign-ins in the operator's browser (`interactive.py`); the operator's sign-in in a Chrome the Verifier opens, renewed from its in-memory browser state (`browser_login.py`, VER-069); the login program (`program.py`); pasted sessions and hidden input (`paste.py`) |
| `agent/` | agent loop and narrow tool set; what findings hand on about creating a test record (`preparation.py`, VER-085); model profiles (`profiles.py`), the shared action schemas and prompts (`prompts.py`), the step contract (`steps.py`), `HostPlanner` (`hosts.py`) with one `host_*.py` per CLI/API |
| `verify/` | runner (injectable, offline-testable; with `parallel.py` several findings at the same time, VER-065), probes, proof of concept per finding (`poc.py`), report/export/annotate |
| `schemas/`, `data/` | JSON schemas (YAML) and defaults (`limits.yaml`, `verifiable-cwes.yaml`, `model-catalog.yaml`, `anthropic-model-catalog.yaml`) |
| `examples/` | sample scope and identities files |
| `Dockerfile`, `container/` | container image without the proof browser (`docs/container.md`); `container/check_pins.py` reports newer Debian packages and Claude CLI |
