# AGENTS.md

These instructions apply to `verifier/`. Paths and commands here are relative to this directory unless they start with `../`. The rest of the repository is AppSec Analyzer with its own [AGENTS.md](../AGENTS.md).

AppSec Verifier is a Python CLI that tests the findings of an AppSec Analyzer `appsec-assessment.yaml` against a running application and reports per finding whether the weakness reproduces. It is an active security test tool, so its safety controls are part of the product, not optional hardening.

User-facing overview: `README.md`. For contributors: `CONTRIBUTING.md`, and `SECURITY.md` for vulnerabilities. User guide to commands and files: `docs/cli.md`. Detailed behaviour for maintainers and agents: `docs/specification.md`. Requirements and their VER-IDs: `requirements.md`. Internal analyses and handoffs: `docs/internal/analysis/<topic>-<YYYY-MM-DD>.md` (not packaged). Running record of findings, open problems, ideas and decisions about improving the Verifier: [docs/internal/improvement-log.md](docs/internal/improvement-log.md).

## Setup and checks

```sh
pip install --require-hashes -r requirements-dev.lock   # pinned, hash-checked; Python 3.12
pip install --no-deps --no-build-isolation -e .
python -m pytest -q         # must pass
ruff check .                # must be clean (config in pyproject.toml)
```

Choose checks by what the change affects. Code, schema, data and packaging changes need `ruff check .` and the tests that cover them: the test files of the changed modules and those that import them, run as `python -m pytest -q tests/test_x.py …`. Run the whole suite once before the change is reported as done or committed. Purely editorial changes to documentation or these instructions need no pytest: check the diff, the links, and that commands and flags match `--help`. Do not repeat a passing check unless what it checks has changed. Report which checks ran and which did not; never present a failing or unexecuted check as passed.

Do not run `verify`, `preflight` or the guided run against a real target, or with real model calls, to check a change. That needs an explicit request, a target the maintainer is authorised to test, and a cost limit; a request to test or verify a change is not one. `scope` and `preflight --offline` contact nothing and may be used.

## Improvement log

Before analysing a run, proposing an improvement or asking for a measurement, read [docs/internal/improvement-log.md](docs/internal/improvement-log.md) and use what it already answers. When a session ends with a finding, an open problem, an idea or a decision a later session would need, add it there as the file describes, and update the state of entries the work resolved or disproved. An entry approves nothing: a feature still starts with an agreed requirement. To measure a change, run only the findings it concerns against the recorded reference assessment, not a full scan; [docs/internal/experiments.md](docs/internal/experiments.md) says how to choose them, start the run, read the result and keep or discard the change.

## Requirements and features

Read `requirements.md` before changing observable behaviour. Keep VER-IDs stable when moving or rewording entries, and never reuse a removed ID. Keep entries short, refer to other VER-IDs instead of repeating them, and put details in `docs/specification.md`.

A new or extended feature starts with an agreed requirement, before any code. A feature is a new user outcome or a change to what a VER entry promises, such as a new command, probe class or report content, or changed target contact, model use, data sent to models, or credential use. A fix that restores what an entry already says, clearer help or messages, refactoring, tests and documentation need no new requirement. If it is unclear whether a change is a feature, ask.

1. Propose the entry as it would read in `requirements.md`: a short label and the user outcome in plain language, without file or module names. For a changed entry, show only the changed sentences.
2. Below it, name the risks and side effects that apply: target contact or state change, model cost, data sent to models, credential use, changes to existing commands or saved results. Name a simpler or safer variant if there is one.
3. Wait until the maintainer explicitly approves the wording. A request for the feature alone is not approval.
4. Add the approved entry to `requirements.md`. Implement it only if the maintainer asked for that. If it cannot be met as written, propose a revision instead of deviating silently.

## Making a change

Fix the cause, not the case. A change prompted by one run, target, finding or failing test must hold for every case with the same cause (other targets and frameworks, other findings of the class, proof forms, model hosts), so do not branch on one target's routes, field names, messages or test data. Test the triggering case and, where the cause reaches further, one that differs from it; say in the summary where the change does not apply.

Before changing behaviour, find and read the tests that cover it. If one fails afterwards, decide whether the change broke what it protects (then fix the change) or the behaviour was meant to change (then update the test and name it in the summary). Never delete, skip or loosen an assertion to make a change pass.

Check the model cost of a change to what reaches the model or how often: prompts and action schemas (`agent/prompts.py`), tool results, steps and reviews per finding. Prompt text is paid on every model call, a tool result on every later step of its finding. Prefer the variant that sends less for the same effect: replace prompt text instead of adding beside it, and offer an instruction only to the classes that need it. Raise a length bound in `tests/test_hosts.py` only with the amount and reason in its comment, and state in the summary what the change adds per call (prompt length before and after) or per finding.

## Branches

Development happens on `dev`. `main` carries only releases and changes only through a release merge from `dev` or a hotfix; never commit to it directly. Start branches from `dev` and target pull requests at `dev`, whatever base a tool offers. A hotfix branches from `main`, targets `main` and is merged back into `dev` right after its tag.

Before the first edit to a tracked file for a change, ask whether to work on a feature branch from `dev` or directly on `dev`, and wait for the answer. Recommend one with a short reason, for example a branch for a feature built over several steps and `dev` for a self-contained change of a few files. If the request names the branch, use it. The answer covers that change only. Create a feature branch in a separate git worktree, because other sessions may use the shared checkout at the same time. The choice does not authorise commits, merges or pushes.

## Dependencies

`requirements.lock` (runtime: base, `[agent]`, `[browser]`) and `requirements-dev.lock` (plus `[dev]`) pin every package, build tools included, with hashes. They were generated for Python 3.12 with pip-tools 7.6.2; the command is in each file's header. The container image (Python 3.12, without `[browser]`) installs from `container/requirements.txt` and `container/build-requirements.txt`, with the versions and hashes of `requirements.lock`; a version raised there is raised in both, and `tests/test_container_image.py` checks that they agree.

Versions are never raised automatically. Do not run `pip-compile --upgrade`, do not merge bot or tool updates unreviewed, and do not install from the version ranges in `setup.py` where the lockfiles apply. Regenerating a lockfile after a change to `setup.py` keeps the existing pins; check the diff, and revert any pin that moved without a reason. Raising a version is a change of its own: name the packages, read their changelog, check them for known vulnerabilities (OSV), run the tests with the new lockfile, and give the reason in the commit. `anthropic` stays below 1 (1.x moved to httpx2; `host_anthropic.py` is written against 0.x) until that migration is done.

Tests run offline. Network, model and agent-CLI calls are replaced by fakes (`FakeTransport`, `FakeClient`, `FakeRun`, `httpx.MockTransport`). Never let a test start a real CLI, reach a real host, or need a real API key. The only exception is opt-in: `APPSEC_VERIFIER_BROWSER_TESTS=1 python -m pytest tests/test_browser_live.py` starts Google Chrome against a fake target (needs the `[browser]` extra; still no network), which CI runs in a job of its own.

For offline analysis of real output, such as an Analyzer assessment, Verifier verdicts, logs or failed findings, start with the recorded full Juice Shop run in [tests/fixtures/full-run/](tests/fixtures/full-run/juice-shop-20261209/README.md) instead of a new live run. Add newer runs there as separate directories and keep existing ones unchanged.

## Versions and releases

Only the maintainer releases a version. Coding agents do not change `ENGINE_VERSION` or `INTERFACE_VERSION`, whatever the change (feature, fix or breaking change), and do not create tags or push, unless the maintainer asks for exactly that. If a change seems to need a new version, say so in the summary instead. A release follows the [release runbook](../docs/releasing.md).

Add a [changelog](CHANGELOG.md) entry under `Unreleased` only for changes users notice in what they can do, results, compatibility, cost or reliability; update an existing bullet for the same outcome instead of adding a second one.

## Layout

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
| `term_style.py` | console colour and logo, adapted from AppSec Analyzer; colour only after `printable` |
| `progress.py` | `RunProgress`: the run's progress grid and live status line during `verify`, as in AppSec Analyzer |
| `run_dirs.py`, `runs.py` | without `--output`, each run's own private directory in the user data directory, and the run `--resume` continues (VER-058); the lock of a run in progress, and `runs`: list and remove runs after a yes (VER-064) |
| `update.py`, `version_info.py` | `update`: pipx reinstall after a yes (VER-033); `--version` from the build stamp `build-info.json` (written by `setup.py`) or Git |
| `tools/http.py` | `GuardedHttpClient`: every target request goes through scope and budget |
| `auth/` | sessions per test identity (`sessions.py`), the token of a login answer (`login_token.py`); sign-ins in the operator's browser (`interactive.py`); the operator's sign-in in a Chrome the Verifier opens, renewed from its in-memory browser state (`browser_login.py`, VER-069); the login program (`program.py`); pasted sessions and hidden input (`paste.py`) |
| `agent/` | agent loop and narrow tool set; what findings hand on about creating a test record (`preparation.py`, VER-085); model profiles (`profiles.py`), the shared action schemas and prompts (`prompts.py`), the step contract (`steps.py`), `HostPlanner` (`hosts.py`) with one `host_*.py` per CLI/API |
| `verify/` | runner (injectable, offline-testable; with `parallel.py` several findings at the same time, VER-065), probes, proof of concept per finding (`poc.py`), report/export/annotate |
| `schemas/`, `data/` | JSON schemas (YAML) and defaults (`limits.yaml`, `verifiable-cwes.yaml`, `model-catalog.yaml`, `anthropic-model-catalog.yaml`) |
| `examples/` | sample scope and identities files |
| `Dockerfile`, `container/` | container image without the proof browser (`docs/container.md`); `container/check_pins.py` reports newer Debian packages and Claude CLI |

## Relation to AppSec Analyzer

The Verifier reads the Analyzer's `appsec-assessment.yaml` and mirrors parts of its code and data. The two programs stay separate: neither imports the other, which `../tests/test_verifier_separation.py` checks, and the Analyzer starts the Verifier only as the installed command (`../appsec_analyzer/verify.py`, REQ-069). Code both need is mirrored, not shared. The Analyzer is the reference: where the two differ, the Verifier follows, and the Analyzer is not changed for the Verifier unless the maintainer asks for it. When you work on a row below, compare it with the Analyzer's current file in the repository root. For the `annotate_assessment` row, `APPSEC_VERIFIER_ANALYZER_SCHEMA=../schemas/threat-model.output.schema.yaml python -m pytest -q tests/test_report.py -k analyzers_schema` does that check. The job `Verifier with this Analyzer` in `../.github/workflows/verifier.yml` runs it, and with `APPSEC_VERIFIER_ANALYZER_SOURCE` set to the absolute path of the repository root the test of the annotated reports, for every pull request. Deliberate differences are noted in the Verifier file's docstring or comment.

| Verifier | AppSec Analyzer (reference) |
| --- | --- |
| `loader.py`, `schemas/assessment.schema.yaml` (only the fields read) | `schemas/threat-model.output.schema.yaml`, published as `appsec-assessment.yaml` |
| `matchkey.py` | `_match_key` and `_CWE_FAMILIES` in `scripts/model/build_threat_model_yaml.py` (`MATCH_KEY_VERSION` 2) |
| `data/model-catalog.yaml` | `data/model-catalog.yaml`: same models and prices |
| `agent/host_codex_cli.py`, `agent/host_copilot_cli.py` | `appsec_analyzer/codex_cli.py`, `appsec_analyzer/copilot_cli.py`: same flags, versions and environment |
| `agent/host_claude.py` | `scripts/runtime/analyst_host.py`; the Verifier is stricter and stays so |
| `--profile` selection, cost limit and cost display in `cli.py` | `appsec_analyzer/cli.py` |
| `term_style.py`, `progress.py` | `scripts/renderers/term_style.py`, `appsec_analyzer/assessment/console.py` |
| `budget_prompt.py` | `scripts/runtime/interactive_budget.py` |
| `scripts/check_release_meta.py` | the file of the same name; both programs are released with one version and one tag ([release runbook](../docs/releasing.md)) |
| `run_dirs.py` | `data_base` and `_slug` in `scripts/shared/assessment_location.py`: same platform data directories and name rule |
| `Dockerfile`, `container/`, `docs/container.md` | `Dockerfile`, `container/`, `docs/container.md`: same base image, Claude CLI pin and hardening |
| `export`, `schemas/analyzer-annotations.schema.yaml` (VER-021) | no reader yet |
| `verify/report.py` `annotate_assessment`, `schemas/annotated-assessment.schema.yaml` (VER-027) | `threats[]` and the root of `schemas/threat-model.output.schema.yaml` must keep accepting additional fields; `threats[].verification` is the Analyzer's |
| `verify/annotated_report.py` (VER-038) | one `<a id="t-…"></a>` line per finding from `scripts/renderers/compose_threat_model.py`, the column `Code check` of its overview of findings (`_OVERVIEW_HEAD`), the line of labels under the title from `_run_labels` there; in `appsec-assessment.html` from `scripts/exporters/export_html.py` the same anchors, each before its finding's `<section class="card …">` or folded `<details class="card …">`, the labels as a paragraph of `<code>`, the contents in `<nav>`, and its content security policy (images only as `data:`) |
| `verify/report.py` severity colours and the link to a finding in the Analyzer's report (VER-020) | `BADGES` in `scripts/renderers/compact_tables.py`, `display_id` in `scripts/_severity_rollup.py` (T-NNN shown as F-NNN), the `<a id="t-…"></a>` anchor per finding |
| `static_evidence.py` (VER-081) | `is_confirmed` in `scripts/shared/_finding_state.py` and `_exploitation_card` in `scripts/renderers/compose_threat_model.py`: which finding is "confirmed by static analysis" |
| `verify/rating.py` (VER-039) | the levels of `threats[].likelihood`, `impact`, `risk` and `effective_severity` |

## Safety invariants (do not weaken)

These implement VER-001, -014 to -018, -025, -030, -040, -052, -069. A change that loosens one needs an explicit decision from the maintainer, not a workaround.

- Every request the Verifier sends goes through `GuardedHttpClient` and `ScopeGuard`. A login program the operator declares (VER-040) and the browser the operator signs in with (VER-069) run outside these controls; both are shown and confirmed before they start, and the model can neither start, change nor see either. Do not add a code path that opens connections directly. The resolved address is checked when the connection is made (`AddressCheckingBackend` in `tools/httpx_transport.py`, rule in `ScopeGuard.address_allowed`); metadata and other link-local addresses are never contacted (VER-018).
- Limits are enforced in code, outside the model. Reaching one stops the affected work. A run that tests findings at the same time (VER-065) shares one `RunBudget` and one request rate. Only the main thread can interrupt work at a deadline; a worker thread checks the deadline when the work returns, so everything a worker waits for must carry its own timeout (model call, target request), and the proof browser is called on the main thread (`verify/parallel.py`). A finding that may send write requests is tested alone.
- The agent's tools are only those in `agent/tools.py`: guarded HTTP as a named identity, and read-only source access confined to the repository, without `.env` files, keys, credential stores or `.git/`. No shell, no raw network, no file writes.
- Safe mode is the default: only GET, HEAD and OPTIONS. Write requests need `--allow-intrusive` or, in a terminal, the operator's yes for that finding or the rest of the run, asked only for a write intrusive mode would send (VER-052, `write_prompt.py`); `--read-only` and a scope file's `allow_state_change: false` forbid them and suppress the question. An injection experiment's generated controls on a write are sent only when the agent asks for them (`send_controls`), at most twice each and once per accepted plan, never on acceptance of the plan (VER-011).
- Secret values come from environment variables or, in an interactive run, from hidden input; sessions are obtained at run time from a login, a login program or the operator's sign-in in a browser the Verifier opens, whose browser state stays in memory. None of them is stored. They never appear in logs, reports, prompts or files. The agent sees role names only.
- Credentials are dropped on cross-origin redirects.
- Model hosts only plan. Agent CLIs run without tools, MCP servers, settings or session history, from an empty temp directory, with an allow-listed environment (no identity secrets, no other provider's keys). Every step goes through `steps.parse_step`; where a CLI reports tool use (`claude`, `codex-cli`), it is a breach that stops all later model calls. Keep the isolation flags at least as strict as AppSec Analyzer's adapters (see Relation to AppSec Analyzer).
- The proof browser (`tools/browser.py`) never connects by itself: every page request goes through `answer()` and the `GuardedHttpClient`, is answered from a recorded response (`render`, `render_exchanges` for screenshots with scripts off; a `document` the XSS execution check renders with scripts on, whose own subresources still go through `answer()` or are aborted), or is aborted. A rendered `document` replays the recorded response's security headers, so a content security policy still decides execution (VER-009). The browser issues no new request to obtain a rendered response, and the write that produced it stays governed by VER-052/VER-014. Chrome runs in a network namespace without network access (`unshare --user --net`); without it the browser does not start.
- The SSRF callback listener (`tools/callback.py`) binds only to loopback, is never a target of the Verifier itself (`ScopeGuard`), and keeps only time, method and source of marker hits. Path-traversal and SSRF probes may aim only at the scope's marker file and the listener (`AgentTools`); the marker file's content never reaches the model (VER-012).
- A confirmed verdict needs the proof its class requires, checked in code against the cited steps (`agent/proof.py`): XSS a `browser_check` with `executed: true`, access control a two-identity contrast, injection a response field, or a text of a page answer (VER-055), that flips with fresh controls the Verifier generates for an input declared in `injection_inputs` (a delay alone never suffices), open redirect a 3xx to the finding's `<marker>.invalid` host, path traversal a read of the marker file, SSRF a hit on the listener. The model's verdict alone never suffices (VER-009 to VER-013).
- Missing or invalid scope, identity or confirmation blocks the run. The scope is a scope file or, without one, the `--url` alone: its scheme, host and port, read-only (VER-001). Enter confirms only in the guided run, never in `verify` or `preflight` (VER-002).

Changes to these controls need tests that cover the refused case (out of scope, over limit, missing secret), not only the allowed one.

## Conventions

- `from __future__ import annotations`, line length 120, ruff rules `E, F, I, UP, B`.
- Module docstrings name the VER-IDs they implement. Keep that up to date.
- `anthropic` (`[agent]`) and `playwright` (`[browser]`, pinned) are optional and imported lazily. `scope` and `export` must work without them.
- Runtime files are found with `version_info.resource_root()`. A new runtime directory must be added to `RUNTIME_DIRS` in `setup.py`, `_RUNTIME_DIRS` in `version_info.py`, and `MANIFEST.in`.
- The version is defined in `ENGINE_VERSION` in `version_info.py`; the README version badge repeats it, and `tests/test_check_release_meta.py` checks that they agree.
- Before removing code that looks unused, check lazy imports (`anthropic`, `playwright`), the host registry (`agent/registry.py`) and profiles, tests, packaging and documented interfaces. An import search alone does not prove it is dead.
- If you change behaviour or flags, update `docs/specification.md` in the same change, and `README.md` and `docs/cli.md` where users do or see something different. Mark flags that are documented but not implemented as such.

## Writing documentation

Applies to `README.md`, `docs/`, changelog and release notes, help texts and messages users read.

- `README.md` is the overview: what the Verifier does, quick start, what it verifies, safety, model profiles, commands, output, install, limitations. `docs/cli.md` is the user guide: what each command does, the flags and files a user needs, with examples, and what the results mean; for exact rules it links to the specification. Exact flags, proof rules, file formats, limits and edge cases go into `docs/specification.md`, by command or file. A change adds to the README at most a table row or a sentence in the section it concerns, never a paragraph appended at the end, and to `docs/cli.md` only what a user needs to act. Where several files describe the same rule, the README and `docs/cli.md` only summarise it and must not contradict `docs/specification.md` or the code.
- Work a change into the existing text: rewrite the sentence or section it changes and remove what it makes wrong, instead of adding a paragraph next to it. Before adding a sentence, search the file for where it already says that.
- Write for the user: what changes for them, what they have to do, what they will see. Leave out internals (class, function and module names, refactorings, how a bug was found, implementation allowances) unless the user needs them to act. No words that age, such as "new", "now" or "currently".
- Plain, factual sentences. No promotional or inflated words ("powerful", "seamless", "robust", "comprehensive", "significantly"), no filler ("It's worth noting", "Note that", "In summary"), no closing summary section.
- Say each thing once. No extra headings, lists, tables or examples that add nothing new; a short paragraph is often clearer than a nested list. Bold sparingly, no emoji, no dashes in place of commas or full stops.
- Name things as the user sees them: command, flag, file, message text. Describe only what the code does now.
- In every Markdown file, including `requirements.md` and this one, write each paragraph and each list item on one source line, as AppSec Analyzer does. Headings, tables and code blocks keep their own lines.
- Changelog: one line per change, breaking changes first with what to do. Not "Introduced a robust self-update mechanism that significantly improves the upgrade experience", but "New `update` command: reinstalls the Verifier with pipx after you confirm."

## Commits

Subject `area: summary` (e.g. `verify:`, `agent:`, `tools+auth:`, `docs:`), body says what changed and why. Never commit `.env` files, run output directories (`verification/`, `verification-2/` and the like), or real credentials.
