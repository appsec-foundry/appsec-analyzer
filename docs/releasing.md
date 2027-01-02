# Release runbook

Follow these steps in order to release `appsec-analyzer` and `appsec-verifier`. Both programs get the same version, one tag, and one GitHub release, also when only one of them changed. The [reference](#reference) covers branches, version formats, gates, and CI.

## Prerequisites

- You are on `dev` with the work for this release finished and committed. Only the first release, `0.1.0`, was made on `main` before `dev` existed; see [create `dev`](#appendix-create-the-dev-branch).
- For the live check: the `claude` CLI is on `PATH` and logged in, and you have approved a model budget for the run.

## Checklist

```
[ ] 1. Curate Unreleased, set the release version everywhere, promote to a dated CHANGELOG.md heading, commit
[ ] 2. make release-check BASE=<previous release tag>   # offline gate and release metadata of both programs
       make -C verifier release-check                   # lint and offline tests of the Verifier
[ ] 3. make e2e-full BUDGET=<USD>                       # live run with the installed CLI; costs model budget
[ ] 4. Merge dev → main, tag, push
[ ] 5. Check that the release workflow created the GitHub release
[ ] 6. Reopen dev for development (next .dev version marker)
```

## Steps

### 1. Curate the changelog and set the version

Entries under `## Unreleased` accumulate one change at a time, so review them as a whole before promoting them. Apply the changelog rule in [AGENTS.md](../AGENTS.md#branches-and-releases) to the complete list:

- Remove bullets that describe internal implementation, refactors, tests, documentation, or maintainer tooling rather than a change users notice.
- Merge bullets that describe the same user-facing outcome, including across `Added`, `Changed`, and `Fixed`.
- Move each remaining bullet to the category that fits the released result: new capability under `Added`, changed behavior under `Changed`, removed behavior under `Removed`, and corrected defects under `Fixed`. A defect in a feature added in the same release is not a `Fixed` entry; fold it into that feature's bullet.
- Order bullets within each category by user impact, most significant first.

Do the same for [verifier/CHANGELOG.md](../verifier/CHANGELOG.md), which has no categories. If nothing changed for its users, say so in one line under the release heading.

For 0.3.0, also remove the notes about `@dev` from the [README](../README.md#install) and from the quick start and installation in the [Verifier's README](../verifier/README.md#install).

Then set the release version in every place listed under [version formats](#version-formats) and move the curated notes under a dated heading such as `## 0.2.0 (2026-12-15)`. Use the same heading in both changelogs. Keep the `## Unreleased` heading and leave it empty; `scripts/check_release_meta.py` rejects both a missing heading and remaining notes. Commit all metadata changes together:

```sh
git commit -am "release: 0.2.0"
```

### 2. Run the offline gate

```sh
make release-check BASE=v0.1.0
```

Set `BASE` to the previous release tag, so the requirement checks cover every change since that release. The gate runs `make check` (requirement changes, lint, the public contract tests, the wheel and source-archive inventory, and the offline controller runs) and then the metadata checks of both programs, which also compare their versions. The controller runs alone take about 15 minutes. The gate makes no model calls.

Then run the lint and the offline tests of the Verifier, with the packages of `verifier/requirements-dev.lock` installed:

```sh
make -C verifier release-check
```

Fix failures at their source. Do not relax schemas, patch generated output, or weaken tests to pass the gate. `make fix` repairs lint and formatting only.

### 3. Run the live check

`make e2e-full` assesses the bundled synthetic fixture at `quick` depth through the installed `appsec-analyzer` command, so install the release commit before it. `pipx install --force` keeps the Python of an existing installation, so uninstall the old copy first:

```sh
pipx uninstall appsec-analyzer
pipx install --python python3.12 .
make e2e-full BUDGET=<USD>
```

The run makes model calls and spends up to `BUDGET`. Start it yourself only with an approved budget. `make release-all BASE=<previous release tag> BUDGET=<USD>` runs steps 2 and 3 in sequence and stops if the gate fails.

Optional, depending on what you changed:

| Command | When to use it |
| --- | --- |
| `make e2e-full-standard` | You changed standard-depth behavior. |
| `make e2e-full-thorough` | You changed thorough-depth behavior. |
| `make e2e-fixture-suite` | You changed language or framework detection and have the external fixture checkout. |

### 4. Merge into `main` and tag

```sh
git checkout main
git merge --no-ff dev
git tag -a v0.2.0 -m "0.2.0"
git push origin main --follow-tags
```

### 5. Check the release

Pushing the tag starts the [release workflow](../.github/workflows/release.yml). It reruns `make release-check` and the Verifier's tests on the tagged commit and then creates the GitHub release, marked as a prerelease for an `a`, `b`, or `rc` version. Confirm that the workflow is green and the release appears on GitHub.

Users install releases with `pipx install git+https://github.com/appsec-foundry/appsec-analyzer.git@main`, so a release reaches them through `appsec-analyzer update` once `main` carries it. The [Verifier](../verifier/README.md#install) comes from the same branch with `#subdirectory=verifier`, and `appsec-verifier update` updates it. Neither is published on PyPI.

### 6. Reopen `dev` for development

```sh
git checkout dev
# set the next development marker, for example 0.2.1.dev0, everywhere listed under version formats, then commit
git push origin dev
```

---

## Reference

### Branch model

- `dev`: day-to-day development and the GitHub default branch. Pull requests target `dev`.
- `main`: releases and release tags. It changes only through a release merge from `dev` or a hotfix.

A hotfix branches from `main`, targets `main`, ends in a tag, and is merged back into `dev` right after the tag. A tag points at a commit, so once a release lands on `main` it is reachable from both branches and never needs re-tagging.

### Version formats

The version uses PEP 440 spelling in every place: `0.2.0` for a release, `0.2.0rc1` for a release candidate, and `0.2.1.dev0` between releases.

| Where | Example |
| --- | --- |
| `setup.py` `version` | `0.2.0` |
| `engine.json` `engine_version` | `0.2.0` |
| `appsec_analyzer/__init__.py` `ENGINE_VERSION` | `0.2.0` |
| README version badge | `version-0.2.0-orange.svg` |
| `verifier/appsec_verifier/version_info.py` `ENGINE_VERSION` | `0.2.0` |
| `verifier/README.md` version badge | `version-0.2.0-orange.svg` |
| Example distribution pins in `examples/organization-distribution/` (`setup.cfg`, `requirements.lock`, `organization.yaml`, README) | `appsec-analyzer==0.2.0` |
| Git tag | `v0.2.0` |
| `CHANGELOG.md` heading | `## 0.2.0 (2026-12-15)` |

`appsec-analyzer distribution update-engine` aligns the example distribution pins with the engine version. `scripts/check_release_meta.py` checks that the first four places agree, that the version is not a `.dev` marker, that `engine.json` lists its own analysis version as compatible, that the changelog is promoted, and that a given tag matches. `tests/test_check_release_meta.py` also checks on every commit that the four places agree.

`appsec-analyzer --version` prints the release version only for a build whose commit carries the tag; other builds print their commit and date.

### The gates

- **`make check`**: the standalone offline gate, including the offline controller runs. Its `BASE` defaults to `HEAD`, which reviews only uncommitted requirement changes.
- **`make release-check`**: `make check` plus `scripts/check_release_meta.py` and `verifier/scripts/check_release_meta.py`, which must find the same version. Run it before tagging; CI repeats it on the tag. On an ordinary development commit the release-metadata check fails by design.
- **`make release-all`**: `make release-check` followed by `make e2e-full`. It needs `BUDGET` and stops if the first gate fails.

The full inherited test suite is not part of these gates; the [coverage workflow](../.github/workflows/coverage.yml) runs it on every push to `main` and `dev`.

### What CI does

- **Coverage workflow**: every push to `main` and `dev` and every pull request to `main`: the full offline suite; pull requests to `dev`: the fast tests. With coverage and a Codecov upload for pushes to `main`.
- **Container workflow**: pull requests and pushes to `main` and `dev` that change the image inputs, and a weekly build.
- **Release workflow**: only on a `v*` tag. A gate job with a read-only token runs `make release-check`, the Verifier's tests run beside it, and a separate job with write access creates the GitHub release and never runs project code.

CI excludes the live check because it is not deterministic and spends model budget.

### Appendix: create the `dev` branch

`dev` was created once from `main` at `v0.1.0`, pushed, and made the GitHub default branch:

```sh
git branch dev v0.1.0
git push -u origin dev
gh api -X PATCH repos/appsec-foundry/appsec-analyzer -f default_branch=dev
```

Optionally protect `main` so that it only receives release and hotfix merges.
