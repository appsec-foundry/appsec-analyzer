# Contributing

AppSec Analyzer is a standalone Python CLI with an extracted analysis engine. Start with [AGENTS.md](AGENTS.md), the [architecture overview](ARCHITECTURE.md), [product requirements](requirements.md), and the [script layout](scripts/README.md). Current user instructions live in the README and current guides; earlier Advisor guides are marked as [history](docs/history/advisor/INDEX.md).

This guide covers Analyzer. AppSec Verifier in `verifier/` is a package of its own; see its [contributor guide](verifier/CONTRIBUTING.md) and [instructions](verifier/AGENTS.md).

## Development environment

Use an isolated environment. Python 3.12+ and Git are required. Runtime dependencies are declared in `setup.py`; the requirements extra supplies retained catalog tooling. For development:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e '.[requirements,dev]'
```

The `dev` extra installs the same test, lint and build tools as CI. Activate the environment in each new shell so Make can find Ruff. The Makefile prefers `.venv/bin/python3`. Use the commands below because the inherited shell wrapper expects a missing `tests/requirements-test.txt` file.

To replace your installed `appsec-analyzer` command with a build from GitHub, run `make install` for the latest release on `main` or `make install-dev` for the current `dev` branch. Both use pipx with Python 3.12. Afterwards, `appsec-analyzer update` follows the branch you installed last. These targets do not install your local checkout; to install local changes, see [Install](README.md#install).

## Verification

Choose checks by the effect of the change. Purely editorial changes to documentation, changelogs, or contributor instructions need diff, formatting, local-link, and consistency checks. They do not require pytest or the standalone gate merely because a file mentions commands or has a test route. Corrections to command examples need comparison with CLI help or implementation and any focused tests of the changed examples. Runtime agent and skill instructions that affect application behavior need the relevant prompt and behavior contract tests.

Run the standalone gate when changing public command implementation or supported behavior, packaging, or requirements; specification-only changes use `make check-specs BASE=<base-commit>` as described below. Broader checks need an explicit request or another applicable rule for the affected behavior. The public standalone contract checks are offline and use fake model hosts. Set `BASE` to the commit before the changes being reviewed, such as the merge-base with the target branch. The gate requires an explicit revision and fails if its history is unavailable. For uncommitted changes only:

```sh
make check-analyzer BASE=HEAD
```

`check-analyzer` first checks requirements, acceptance sections, proposals, and retired IDs against `BASE`, including committed, staged, unstaged, and untracked changes. It then runs the public contract tests, current prompt and command examples, and a wheel/sdist inventory test. It does not claim the inherited whole-repository suite passes. For a branch or release review, replace `HEAD` with the actual comparison commit; `HEAD` does not review already committed changes.

Choose additional explicit test files for changed producers and consumers. Requirement bindings help locate them but do not prove that the selection is complete. For changed Python files, run `ruff check <files>` and `ruff format --check <files>`.

| Change | Additional verification |
| --- | --- |
| CLI, source selection, state, or provider boundary | Public CLI tests and affected source, state, host, cancellation, and negative-input tests. |
| Controller or deterministic stages | Affected controller tests, selected by name from `tests/test_controller_fixture.py`. Each runs the full controller. Run the entire file with `make test-controller` or exercise the CLI with a fake Claude executable using `make e2e-controller` only on request. |
| Agent or skill instructions | Relevant prompt contracts and tests of the behavior they influence. These files are runtime inputs. |
| Report, schema, or export | Producer and consumer tests, schema validation, and applicable golden replay. |
| Requirements | Catalog, audit, and affected producer tests; record the change in `specs/changes/<name>/proposal.md`. |
| Documentation or contributor instructions | Review the diff, formatting, local links, and consistency. For changed command examples, compare CLI help or implementation and run only affected documentation contract tests. Editorial changes and historical command references need no broad gate. |

Preview a focused run with `python3 scripts/run_tests.py --list --path appsec_analyzer/scanners/service.py`. Repeat `--path` for more files. Use `make test-for FILES="appsec_analyzer/scanners/service.py"` to run the selection. If a file lacks a reviewed route, this command stops before pytest. Follow the [verification guidance](AGENTS.md#verification) for those files.

With `pytest-xdist` installed by the `dev` extra, `make test-analyzer`, `make check-analyzer` and `make test-controller` use four workers. Without it, they run serially. Append `LOCAL_PARALLEL=` to run serially or `LOCAL_PARALLEL="-n 2"` to use two workers with the plugin.

The test-group catalog in `scripts/run_tests.py` assigns every test to a group and every script to a reviewed route. Some inherited tools still refer to missing Advisor files: `make lint` and `make release-check` invoke missing files. Use `make release-check-analyzer BASE=<base-commit>` for the standalone offline distribution gate. These are open extraction defects, not instructions to recreate excluded features. The [coverage workflow](.github/workflows/coverage.yml) runs the offline suite directly. This repository has no CODEOWNERS.

The active context-routing tests build the Analyzer package and run in the standalone gate. Tests dedicated to excluded Advisor hooks, plugin packaging, status helpers, and release tools have been removed. The standalone requirements catalog checker works independently of Claude hook registration.

The whole suite now collects, but execution is not green. The first current failure is a logger test expecting the excluded root `config.json`. For a complete diagnostic run that retains any future collection errors:

```sh
PYTHONPATH=.:scripts python3 -m pytest tests --continue-on-collection-errors -q --tb=short
```

Do not exclude remaining failing modules or reduce coverage thresholds to make that result pass. The inherited `make test` and `make coverage` commands measure `scripts/`. The CI command below measures both `scripts/` and the public `appsec_analyzer/` package. The [repository review](docs/internal/analysis/repository-review-2026-10-17.md) records cleanup work and verification limits. A focused green run does not qualify the complete distribution.

## Coverage and Codecov

The [coverage workflow](.github/workflows/coverage.yml) runs on pull requests, pushes to `main` and `dev`, and manual dispatch. It uses Python 3.12 and runs the offline pytest suite on four parallel workers per job. Live host tests stay disabled, and no provider credentials are supplied. Existing test failures and collection errors fail the test job; adding Codecov does not establish that the suite passes.

Pull requests and pushes to `dev` run the suite without coverage, because measuring makes it about three times slower. The full suite runs in four jobs at the same time, and each test runs in exactly one of them. Pushes to `main` and manual dispatch measure coverage in one job; the **suite** input of a manual run selects `full` or `fast` instead.

Pull requests to `dev` leave out the tests in [tests/slow-tests.txt](tests/slow-tests.txt), those of a second or longer, except a few whole runs named in `tests/conftest.py`. These slow tests run after the merge, on the push to `dev`, and in pull requests to `main`. Check the run on `dev` after a merge. `make test-fast` runs the same selection locally. A new test counts as fast until `make slow-tests` measures the whole suite and writes the list again; do that when pull request runs get slower. The check **Offline tests and coverage** is green only if all tests of the run passed, including those of the Verifier.

The same workflow runs the [Verifier's tests](.github/workflows/verifier.yml). A pull request to `dev` that changes only `verifier/` leaves out the Analyzer's tests, and one that changes nothing in `verifier/` or `.github/` leaves out the Verifier's. The tests of both programs together always run. Pushes and pull requests to `main` run everything. `make test-verifier` runs the Verifier's offline tests locally.

Pull requests and pushes to `dev` therefore get no Codecov report.

To run the check without coverage locally, with four workers if `pytest-xdist` is installed:

```sh
make test-ci PYTEST_ARGS="-n 4"
```

To run the same coverage checks locally after setting up the development environment:

```sh
make coverage-ci
```

This writes `coverage.xml` and keeps the measurement data in `.coverage-data/`. The total coverage must reach the existing 50% floor. A separate check applies the same floor to `scripts/`, so adding the application package cannot hide a regression below the engine floor. The XML report is saved as a GitHub Actions artifact for seven days, even if tests fail, provided the report was produced. A missing report fails the artifact step.

To enable Codecov in a GitHub repository:

1. Sign in to [Codecov](https://app.codecov.io/) with GitHub, grant its GitHub App access to this repository, and activate the repository. Copy its repository upload token.
2. Open the GitHub repository's **Settings → Secrets and variables → Actions → New repository secret**. Name it `CODECOV_TOKEN` and paste the token into the secret field. Keep the token out of chat, shell commands, and repository files.
3. After these files are committed and pushed, let the `main` workflow run or choose **Actions → Coverage → Run workflow** on `main`. This supplies the first comparison report. The upload job fails with a setup message if the token is missing; invalid tokens and upload errors also fail the job.
4. Review the resulting checks before requiring them in a branch rule. For pull requests from branches in this repository, require **Offline tests and coverage**, **Upload coverage**, `codecov/project`, and `codecov/patch`. The [Codecov configuration](codecov.yml) requires no decrease against the base report and at least 80% coverage of changed executable lines.

Tests run without the Codecov secret. A separate upload job consumes only the XML artifact and Git metadata; it does not install or run project code. Uploads run for pushes to `main` and manual runs on `main` or `dev`, except for Dependabot. Pull requests run tests without a report or upload. Do not require Codecov checks for them with this configuration; they may remain pending. Manual runs on other branches also skip upload.

Enabling the upload sends coverage paths, line-hit data, and commit metadata to Codecov. It does not send assessment reports or model inputs. The uploader's plugins and automatic report search are disabled, so only the named coverage report is selected. The workflow pins action commits and the Codecov CLI version and keeps the uploader's integrity checks enabled.

## Container image

The [container workflow](.github/workflows/container.yml) builds the image from the [Dockerfile](Dockerfile) and runs `tests/test_container_smoke.py` against it. It runs on pull requests and pushes that change the image's inputs, every Monday, and on manual dispatch. It needs no provider credentials, makes no model calls, and builds only `amd64`. The [Verifier's image](verifier/docs/container.md) has a workflow of its own.

The base image, the Python packages, and Claude CLI are pinned to a digest or hash, and the Debian packages that the Dockerfile names are pinned to a version. Updates of these inputs need a change in the repository:

- Dependabot opens weekly pull requests for the base image and for the Python packages in `container/`. The workflow then builds and tests the updated image.
- Debian packages and Claude CLI have no Dependabot source. The weekly **Check pinned versions** job runs [check_pins.py](container/check_pins.py) and fails when apt offers a newer package version or npm's `stable` Claude CLI release differs from the pinned one. It prints the new pins, including the Claude CLI hashes.

To run the smoke test locally:

```sh
docker build -t appsec-analyzer:dev .
APPSEC_CONTAINER_IMAGE=appsec-analyzer:dev python3 -m pytest -q tests/test_container_smoke.py
```

## Live qualification

Live tests call a paid provider and require an explicitly authorized budget. They are not part of offline review:

```sh
make e2e-full BUDGET=<authorized-usd>
make e2e-full-standard BUDGET=<authorized-usd>
make e2e-full-thorough BUDGET=<authorized-usd>
make e2e-fixture-suite BUDGET=<authorized-usd-per-fixture>
make e2e-controller-live BUDGET=<authorized-usd>
```

The driver calls the public CLI and checks published artifact digests. External fixture tests require the sibling fixture checkout; see the [fixture runbook](docs/internal/runbooks/e2e-fixtures.md). Fake-host success establishes pipeline behavior, not live host isolation, model quality, or actual cost accuracy.

## Requirements and compatibility

Write one observable user outcome per requirement, with a short label and a stable `REQ-NNN` ID. Do not renumber IDs when moving or reordering requirements. Keep detailed acceptance rules in the normative [acceptance contract](docs/internal/contracts/requirement-acceptance.md), and paths and exact test selectors in [data/requirement-bindings.yaml](data/requirement-bindings.yaml). Direct, partial, and advisory coverage describe the evidence's scope; they do not assert that a test currently passes.

Record semantic changes to requirements or their acceptance rules and compatibility implications in `specs/changes/`. The [Analyzer scope migration](specs/changes/analyzer-user-requirements/proposal.md) and subsequent [plain-ID migration](specs/changes/plain-requirement-ids/proposal.md) map the inherited catalog to the current one. Binding schema version 2 uses plain IDs for active requirements and permits the earlier format only for retirements. Keep retired IDs so old references cannot acquire a new meaning. Update current guides and public examples when commands or availability change.

Each active requirement needs exactly one nonempty `## REQ-NNN: Title` section in the acceptance contract. The checker rejects missing, duplicate, or inactive sections. Comparing against `BASE` also requires removed requirements to appear in `retired_ids`, preserves earlier retirements, and rejects reuse even if an old retirement was deleted from the current bindings.

Start each new or modified `specs/changes/<name>/proposal.md` with these four YAML fields, replacing the example text and IDs with the actual change:

```yaml
---
reason: Explain the user need or defect behind the change.
affected_ids: [REQ-018]
compatibility: Explain what changes for existing users and saved artifacts.
verification: Name the checks and relevant intended and negative cases.
---
```

The fields must contain nonempty text and a list of unique known IDs. The changed proposals together must name every requirement whose outcome or acceptance text changed, including added and removed IDs. Changed or removed decision-register rows use their decision IDs. Use `affected_ids: []` for changes to introductory text or tooling that alter no requirement or decision entry. Historical proposals that are unchanged relative to `BASE` keep their original format. Deleted, unreadable, or linked proposals cannot satisfy the check.

Every edit to the requirement catalog or acceptance contract needs a proposal, including editorial edits. The checker validates structure and declared IDs. Reviewers must still assess meaning, compatibility, and authorization; passing the check does not prove approval or working behavior. Keep requirements focused on user outcomes. When expanding a complex requirement, give its acceptance criteria individual references rather than renumbering the catalog.

For the specification checks alone, run `make check-specs BASE=<base-commit>`. The equivalent command is `python3 scripts/check_specs.py --changed-against <base-commit>`. Without that option, `python3 scripts/check_specs.py` checks only the current catalog, bindings, and acceptance sections; it does not check change history. Use `python3 scripts/check_specs.py --for appsec_analyzer/cli.py` to find requirements and test references for a file. These checks do not execute the referenced tests or establish requirement completion.

For report sections, follow the [section runbook](docs/internal/runbooks/adding-a-section.md) and [schema invariants](docs/internal/contracts/schema-invariants.md). Inspect golden changes before regeneration; do not edit expected output to conceal a producer defect.

## Repository layout

| Path | Purpose |
| --- | --- |
| `appsec_analyzer/` | Public CLI, score and focused-analysis workflows, assessment request and console, shared application services, hosts, and profiles; see the [module boundaries](ARCHITECTURE.md#workflow-ownership). |
| `scripts/` | Analysis engine, lifecycle, renderers, validators, maintainer tools. |
| `agents/` | Role instructions and shared contracts consumed by the engine. |
| `skills/` | Current entry skill and retained Advisor material; selected resources enter the wheel. |
| `data/`, `schemas/`, `templates/` | Catalogs, structured contracts, and report assets. |
| `verifier/` | AppSec Verifier, a separate package with its own code, tests, documentation, and requirements. |
| `tests/` | Offline tests, fixtures, explicitly enabled live qualification. |
| `docs/` | Current guides, technical contracts, reviews, and marked history. |
| `specs/changes/` | Requirement-change rationale and migration records. |
| `setup.py`, `MANIFEST.in`, `engine.json` | Package contents and version metadata. |

## Build and submit a change

Open pull requests against `dev`; `main` receives only releases and hotfixes, as described in the [release runbook](docs/releasing.md). Keep changes focused and describe user-visible behavior and validation in the pull request. Follow [local release preparation](docs/local-release-preparation.md) for wheel and source-archive checks. Build from a fresh checkout to avoid stale build resources, inspect archives, and test the installed CLI independently of source imports. Publication is a separate action.

Report failed runs as described in [Report a problem](README.md#report-a-problem) and follow [SECURITY.md](SECURITY.md) for vulnerabilities. Inspect diagnostic bundles before sharing them; keep confidential source and reports out of public issues.
