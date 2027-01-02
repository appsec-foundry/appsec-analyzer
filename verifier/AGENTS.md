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

Choose checks by what the change affects. Code, schema, data and packaging changes need `ruff check .` and the tests that cover them: the test files of the changed modules and those that import them, run as `python -m pytest -q tests/test_x.py …`. Run the whole suite only on request; CI runs it for every pull request that changes `verifier/`. Name in the summary what you left to CI. Purely editorial changes to documentation or these instructions need no pytest: check the diff, the links, and that commands and flags match `--help`. Do not repeat a passing check unless what it checks has changed. Report which checks ran and which did not; never present a failing or unexecuted check as passed.

Do not run `verify`, `preflight` or the guided run against a real target, or with real model calls, to check a change. That needs an explicit request, a target the maintainer is authorised to test, and a cost limit; a request to test or verify a change is not one. `scope` and `preflight --offline` contact nothing and may be used.

Tests run offline. Network, model and agent-CLI calls are replaced by fakes (`FakeTransport`, `FakeClient`, `FakeRun`, `httpx.MockTransport`). Never let a test start a real CLI, reach a real host, or need a real API key. The only exception is opt-in: `APPSEC_VERIFIER_BROWSER_TESTS=1 python -m pytest tests/test_browser_live.py` starts Google Chrome against a fake target (needs the `[browser]` extra; still no network), which CI runs in a job of its own.

For offline analysis of real output, such as an Analyzer assessment, Verifier verdicts, logs or failed findings, start with the recorded full Juice Shop run in [tests/fixtures/full-run/](tests/fixtures/full-run/juice-shop-20261209/README.md) instead of a new live run. Add newer runs there as separate directories and keep existing ones unchanged.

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

The Verifier must work for any application. Fix the cause, not the case: a change prompted by one run, target, finding or failing test must hold for every case with the same cause, including other applications, languages and frameworks, other findings of the class, proof forms and model hosts.

- Find the cause before you change anything, and fix it where it arises, not where it becomes visible in a later step or in the report.
- Do not branch on one target's routes, field names, messages or test data, and do not tune prompts, probes or limits to improve the result of one test application.
- Look for a general solution first. Treat a technology separately only where its behaviour differs and a general solution does not work. Say why, and define what happens for all others.
- Give missing, unexpected or malformed input a defined outcome. It must not pass silently as a correct result or a verdict.
- Test the case that prompted the change, one from a different application or technology, and one the change must not affect. Say in the summary where the change does not apply.

Before changing behaviour, find and read the tests that cover it. If one fails afterwards, decide whether the change broke what it protects (then fix the change) or the behaviour was meant to change (then update the test and name it in the summary). Never delete, skip or loosen an assertion to make a change pass.

Check the model cost of a change to what reaches the model or how often: prompts and action schemas (`agent/prompts.py`), tool results, steps and reviews per finding. Prompt text is paid on every model call, a tool result on every later step of its finding. Prefer the variant that sends less for the same effect: replace prompt text instead of adding beside it, and offer an instruction only to the classes that need it. Raise a length bound in `tests/test_hosts.py` only with the amount and reason in its comment, and state in the summary what the change adds per call (prompt length before and after) or per finding.

## Branches

The Verifier is developed in `verifier/` of this repository, on `dev`. If a branch `dev-X.Y` exists for the next minor version, work for that version starts there and targets it, and so do all changes in `verifier/` as long as `dev` has no `verifier/`. Target pull requests at the branch the work started from, whatever base a tool offers. `main` changes only through a release merge from `dev` or a hotfix, which branches from `main`, targets `main` and is merged back into `dev` right after its tag; never commit to `main` directly.

Before the first edit to a tracked file for a change, ask whether to work on a feature branch or directly on the development branch, and wait for the answer. Recommend one with a short reason: a branch for a feature built over several steps, the development branch for a self-contained change of a few files. If the request names the branch, use it. The answer covers that change only and does not authorise commits, merges or pushes. Create a feature branch in a separate git worktree, because other sessions may use the shared checkout.

## Dependencies

`requirements.lock` (runtime: base, `[agent]`, `[browser]`) and `requirements-dev.lock` (plus `[dev]`) pin every package with hashes, for Python 3.12; the command that generates them is in each file's header. The container image installs from `container/requirements.txt` and `container/build-requirements.txt` with the same versions and hashes. A version raised in one is raised in the other, which `tests/test_container_image.py` checks.

Versions are never raised automatically: no `pip-compile --upgrade`, no unreviewed bot or tool updates, no install from the ranges in `setup.py` where the lockfiles apply. After a change to `setup.py`, regenerate the lockfile with the existing pins and revert any pin that moved without a reason. Raising a version is a change of its own: name the packages, read their changelog, check them for known vulnerabilities (OSV), run the tests with the new lockfile, and give the reason in the commit. `anthropic` stays below 1 until `host_anthropic.py` is migrated to httpx2.

## Versions and releases

Only the maintainer releases a version. Coding agents do not change `ENGINE_VERSION` or `INTERFACE_VERSION`, whatever the change (feature, fix or breaking change), and do not create tags or push, unless the maintainer asks for exactly that. If a change seems to need a new version, say so in the summary instead. A release follows the [release runbook](../docs/releasing.md).

Add a [changelog](CHANGELOG.md) entry under `Unreleased` only for changes users notice in what they can do, results, compatibility, cost or reliability; update an existing bullet for the same outcome instead of adding a second one.

## Layout

The entry point is `appsec_verifier/cli.py`; without a command it starts the guided run (`guided.py`). `scope/`, `tools/` and `limits.py` guard target contact, `auth/` holds the sessions, `agent/` the agent loop, prompts and model hosts, `verify/` the runner, probes, proof and report. [docs/internal/layout.md](docs/internal/layout.md) names the role of each module; read it when you look for where something belongs, and update it with structural changes.

## Relation to AppSec Analyzer

The Verifier reads the Analyzer's `appsec-assessment.yaml` and mirrors parts of its code and data. The two programs stay separate: neither imports the other, which `../tests/test_verifier_separation.py` checks, and the Analyzer starts the Verifier only as the installed command (`../appsec_analyzer/verify.py`, REQ-069). Code both need is mirrored, not shared. The Analyzer is the reference: where the two differ, the Verifier follows, and the Analyzer is not changed for the Verifier unless the maintainer asks for it. Read the [table of mirrored parts](docs/internal/analyzer-mirrors.md) before you change one of these, and compare it with the Analyzer's current file: reading the assessment, match keys, the model catalog, model host adapters, profiles and cost display, console output, run directories, the container, release files, and the annotated assessment and report. For the `annotate_assessment` row, `APPSEC_VERIFIER_ANALYZER_SCHEMA=../schemas/threat-model.output.schema.yaml python -m pytest -q tests/test_report.py -k analyzers_schema` does that check. The job `Verifier with this Analyzer` in `../.github/workflows/verifier.yml` runs it, and with `APPSEC_VERIFIER_ANALYZER_SOURCE` set to the absolute path of the repository root the test of the annotated reports, for every pull request. Deliberate differences are noted in the Verifier file's docstring or comment.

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

- `README.md` is the overview, `docs/cli.md` the user guide to commands, flags, files and results, and `docs/specification.md` holds the exact flags, proof rules, file formats, limits and edge cases. The first two only summarise a rule and must not contradict the specification or the code. A change adds at most a table row or a sentence to the README, and to `docs/cli.md` only what a user needs to act.
- Work a change into the existing text: rewrite the sentence or section it changes and remove what it makes wrong. Before adding a sentence, search the file for where it already says that, and say each thing once.
- Write for the user: what changes for them, what they have to do, what they will see. Name things as they see them: command, flag, file, message text. Leave out internals (class, function and module names, refactorings, how a bug was found) unless the user needs them to act. Describe only what the code does, without words that age, such as "new", "now" or "currently".
- Plain, short, factual sentences. No promotional words ("powerful", "seamless", "robust"), filler ("It's worth noting") or closing summary. No headings, lists, tables or examples that add nothing. Bold sparingly, no emoji, no dashes in place of commas or full stops.
- In every Markdown file, including `requirements.md` and this one, write each paragraph and each list item on one source line. Headings, tables and code blocks keep their own lines.
- Changelog: one line per change, breaking changes first with what to do. For example: "New `update` command: reinstalls the Verifier with pipx after you confirm."

## Commits

Subject `area: summary` (e.g. `verify:`, `agent:`, `tools+auth:`, `docs:`), body says what changed and why. Never commit `.env` files, run output directories (`verification/`, `verification-2/` and the like), or real credentials.
