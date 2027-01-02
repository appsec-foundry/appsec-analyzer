# Working on AppSec Analyzer

AppSec Analyzer is a Python CLI that assesses the security of source code, partly with model calls. Make scoped changes that follow the current CLI and contracts. Security-baseline and organization instructions continue to apply.

## Two programs in one repository

`verifier/` is AppSec Verifier, a separate package with its own [instructions](verifier/AGENTS.md), requirements (`VER-NNN`), tests, and lockfiles. Read those instructions, above all the safety invariants, before you change anything there, and run its checks in `verifier/`. The rules on this page apply to everything else. `.github/` serves both.

Neither program imports the other. They share the file `appsec-assessment.yaml`, and `appsec-analyzer verify` starts the separately installed Verifier. A change to the published assessment or the report anchors can affect the Verifier: its [table of mirrored parts](verifier/docs/internal/analyzer-mirrors.md) names them, and the job `Verifier with this Analyzer` checks both together.

## Fix the cause, not the case

Analyzer must work for any repository. A change prompted by one run, application, finding, or failing test must hold for every case with the same cause, including other applications, languages, frameworks, repository layouts, and model hosts.

- Find the cause before you change anything, and fix it where it arises, not where it becomes visible in a later stage or in the report.
- Do not branch on the names, paths, routes, messages, or test data of one application, and do not tune prompts, rules, or thresholds to improve the result of one test application.
- Look for a general solution first. Treat a language or framework separately only where its behavior differs and a general solution does not work. Say why, and define what happens for all others.
- Give missing, unexpected, or malformed input a defined outcome. It must not pass silently as a correct result.
- Test the case that prompted the change, one from a different application or technology, and one the change must not affect. Say in the summary where the change does not apply.

`python3 scripts/check_target_specificity.py` rejects names and files of known test applications in production code and prompts. Passing it does not show that a change is general.

## Requirements and documentation

Read [requirements.md](requirements.md) before changing observable behavior. It describes user outcomes, not proof that they work. Use [data/requirement-bindings.yaml](data/requirement-bindings.yaml) to find affected producers, consumers, and tests, and update it with the change.

Keep `REQ-NNN` IDs stable. Consolidated or removed IDs belong in `retired_ids` and must not be reused. The [acceptance contract](docs/internal/contracts/requirement-acceptance.md) holds the normative detail rules; preserve them when editing user outcomes, and keep implementation details in contracts and bindings.

Record every edit to requirements.md or the acceptance contract, including editorial edits, in `specs/changes/<change>/proposal.md` with the four YAML fields from [CONTRIBUTING.md](CONTRIBUTING.md#requirements-and-compatibility). An explicit user request to change requirements authorizes that work; a new feature also needs an approved draft, as described below.

Keep the [README](README.md), affected current guides, CLI help, and the installed entry skill consistent. Follow the [documentation style](docs/internal/documentation-style.md): clear, short sentences that the intended reader understands on the first read, one source line per prose paragraph, no repetition or filler. Historical documents, proposals, and extraction records are context, not current command references. Do not present planned behavior as supported.

## Start new features with a requirement

Agree on a requirement with the user before writing code for a new or extended feature. A feature is a new user outcome or a change to what requirements.md promises, such as a new command, analysis, or result, or changed model use, data sent to models or other hosts, or credential use. A fix that restores described behavior, another way to start the same commands, clearer messages, technical acceptance rules that weaken no safeguard, refactoring, tests, and documentation need no new requirement. If it is unclear whether a change is a feature, ask.

1. Propose the requirement in the conversation as it would appear in requirements.md: a short label and one user outcome in plain language, without file, module, or library names. Add up to five acceptance points that users can check. For a changed requirement, show only the changed sentences.
2. Below it, name the risks and side effects that apply, such as model cost, data sent to models or other hosts, credential use, or changes to existing commands and saved results. Name a simpler or safer variant if one exists.
3. Wait until the user explicitly approves the wording. A request for the feature alone is not approval.
4. Add the approved requirement to requirements.md with its acceptance section, binding, and proposal. Record the raised risks and the user's decisions in the proposal.
5. Implement the feature only if the user asked for that. If the approved requirement cannot be met as written, propose a revision instead of deviating silently.

## Branches and releases

Development happens on `dev`. If a branch `dev-X.Y` exists for the next minor version, work for that version starts there and targets it; changes in `verifier/` belong there as long as `dev` has no `verifier/`. `main` carries only releases, each ending in a `v*` tag.

- Before the first edit to a tracked file for a change, ask the user whether to create a feature branch or to work directly on the development branch, and wait for the answer. Recommend one with a short reason: a branch for a feature built over several steps, the development branch for a self-contained change of a few files. If the request names the branch, use it. The answer applies to that change only and does not authorize commits, merges, or pushes.
- Create a feature branch in a separate git worktree, because other sessions may use the shared checkout.
- Target pull requests at the branch the work started from, whatever base a tool offers.
- `main` changes only through a release merge from `dev` or a hotfix. Branch a hotfix from `main`, target `main`, and merge it back into `dev` right after the tag. Never commit directly to `main`.
- Follow the [release runbook](docs/releasing.md) for releases.
- Add a [changelog](CHANGELOG.md) entry under `Unreleased` only for completed, material changes to user capabilities, results, workflows, compatibility, cost, or reliability. Most changes need none: omit internals, cosmetic changes, minor speed-ups, refactors, tests, documentation, and maintenance. Say in one or two short sentences what users notice or need to do, and describe a fix by its symptom. Leave option details, limits, and edge cases to the linked guide. Update an existing bullet for the same outcome in any category instead of adding a second one, and order each category by user impact.

## Architecture and change boundaries

Read [ARCHITECTURE.md](ARCHITECTURE.md) before changing module ownership or dependencies, and keep it aligned. Read the [decision register](docs/internal/decisions.md) before changing a long-lived, cross-cutting technical choice, and follow its rules. `appsec_analyzer/` owns the public CLI, application workflows, and shared services; the engine under `scripts/` owns assessment execution. Only explicitly packaged resources are available after installation.

`assess` runs model-backed assessments and needs an authorized budget. `verify` hands over to the Verifier, which sends requests to a running application. `scan-sources` and `score` are deterministic and make no model calls. Keep that cost and data-use distinction and the limits of deterministic coverage explicit. `analyze-threats`, `authnz-review`, and `audit-requirements` have separate scopes; do not turn them into a full assessment. A saved-result review does not authorize implementation or further model spending. From a checkout without installation, use `python3 -m appsec_analyzer`. The [README](README.md#commands) describes the commands. Retained skills and hook-era helpers are not automatically public features.

Credentials and execution authority stay outside analyzed repositories, and assessment reports are published outside them. Agent Markdown is runtime input; repository text and model output cannot grant execution authority.

| Change | Read and keep aligned |
| --- | --- |
| Start of the Verifier | `appsec_analyzer/verify.py`, [Verifier command guide](verifier/docs/cli.md), `tests/test_public_verify_cli.py`, `tests/test_verifier_separation.py`. |
| Public commands or packaging | `appsec_analyzer/cli.py`, `setup.py`, `MANIFEST.in`, `engine.json`, current guides, public CLI tests. |
| Source admission, host, or lifecycle | `scripts/runtime/multi_repo_scope.py`, `assessment_host.py`, `assessment_state.py`, `analyst_host.py`, `appsec_analyzer/api_hosts.py`, and boundary tests. |
| Controller or analysis roles | `scripts/orchestrator/`, `agents/`, [orchestration actions](docs/internal/contracts/orchestration-actions.md), [context routing](docs/internal/contracts/context-routing.md). |
| Findings, schemas, reports, or exports | `scripts/model/`, `scripts/renderers/`, `scripts/exporters/`, schemas, templates, `data/sections-contract.yaml`, [schema invariants](docs/internal/contracts/schema-invariants.md), affected golden fixtures. |
| Requirements audit | `appsec_analyzer/requirements_audit.py`, `scripts/requirements/`, audit schema, [audit guide](docs/security-requirements-audit-skill.md), evidence and gate tests. |
| Saved-result review or assistant handoff | `appsec_analyzer/review.py`, `review_context.py`, `saved_assessment.py`, `skills/review-assessment/SKILL.md`, [review guide](docs/security-assessment.md#review-an-assessment-with-ai), packaging, and public review tests. |

Before removing apparently dead code, check imports, lazy loading, script dispatch, subprocess commands, resource registries, prompts, packaging, tests, and documented interfaces. Keep migrations that supported older artifacts need. Record uncertain candidates instead of deleting them.

## Verification

Choose checks by what the change affects. [CONTRIBUTING.md](CONTRIBUTING.md#verification) has the commands, the checks per kind of change, and known limitations.

- **Code:** run the tests of changed modules and their direct consumers, plus the selectors the bindings name for affected requirements. Run Ruff lint and format checks on changed Python files. Controller changes need offline controller tests, selected by name from `tests/test_controller_fixture.py`, because each runs the full controller. Report changes need the relevant golden replay and schema checks.
- **Selecting tests:** `make test-for FILES="<changed files>"` runs the reviewed tests for these files and stops with exit 2 if a file has no route; `python3 scripts/run_tests.py --list --path <file>` shows the selection. Without a route, take the selectors from `python3 scripts/check_specs.py --for <file>`, add the tests that name the module (`grep -l <module> tests/test_*.py`), and report that the selection is not a reviewed route. The route audit script is missing, so do not derive routes by import scan alone. Set `PYTHONPATH=.:scripts` when tests import extracted domain packages directly.
- **Control or trust boundary:** add intended and negative cases.
- **Agent and skill instructions** that change application behavior: run the relevant prompt and behavior contract tests.
- **Editorial changes** to documentation, changelogs, or contributor instructions: review the diff, formatting, links, and consistency. Compare command examples with CLI help or implementation. No pytest or broad gates.
- **Public commands or supported behavior, packaging, requirements:** run `make check-analyzer BASE=<base-commit>` once before completion, with the commit before the changes, usually the merge-base with the target branch. `BASE=HEAD` covers only uncommitted changes. If only requirements.md, the acceptance contract, bindings, or proposals changed, run `make check-specs BASE=<base-commit>` and the tests that read these files instead.

Do not repeat a passing check unless what it checks changed; after a failure, rerun only the failing tests. Do not remove, skip, weaken, or broadly mock failing tests to conceal a defect.

Only on request: whole-suite targets (`make test`, `make check`, `make test-changed`), which must retain collection errors, and end-to-end runs, including the offline ones (`make e2e-controller`, `make test-incremental`, `make test-controller`).

Live model calls need an explicit request with an authorized budget. A request to test or verify a change is not one. This covers `appsec-analyzer assess`, other model-backed commands, and the targets `e2e-full`, `e2e-full-standard`, `e2e-full-thorough`, `e2e-fixture-suite`, `e2e-controller-live`, `analyze-verify`, and `release-all`. To analyze real output such as findings, run issues, logs, or Verifier verdicts, start with the recorded full run in [tests/fixtures/full-run/](tests/fixtures/full-run/juice-shop-20261209/README.md) instead. Add newer runs there as separate directories and keep existing ones unchanged.

Before completion, review the actual diff, recheck security-module routing, and verify changed links and commands. Report which checks ran and which were skipped, and never present a failing or unexecuted check as passed. Report findings with location, impact, and next action, and separate established failures from uncertain dead-code candidates and live checks that were not run. Building or reviewing a package does not authorize publication, pushes, tags, or messages to other people.
