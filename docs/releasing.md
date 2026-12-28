# Release runbook

Development happens on `dev`, the GitHub default branch; pull requests target it. `main` carries only releases and changes only through a release merge from `dev` or a hotfix. Each release on `main` ends in a `v*` tag.

## Release

1. On `dev`, review the notes under `## Unreleased` in [CHANGELOG.md](../CHANGELOG.md) as a whole: keep what users notice, merge bullets about the same outcome, most important first. Move them under a dated heading such as `## 0.2.0 (2027-01-15)` and leave `## Unreleased` empty.
2. Set the version in `ENGINE_VERSION` (`appsec_verifier/version_info.py`) and in the README version badge, and commit both with the changelog as `release: 0.2.0`.
3. Run the offline gate, which makes no model calls and contacts no target:

   ```sh
   make release-check
   ```

4. Merge into `main`, tag and push:

   ```sh
   git checkout main
   git merge --no-ff dev
   git tag -a v0.2.0 -m "0.2.0"
   git push origin main
   git push origin v0.2.0
   ```

5. The tag starts the [release workflow](../.github/workflows/release.yml). It repeats the tests and the metadata check on the tagged commit and then creates the GitHub release, marked as a prerelease for an `a`, `b` or `rc` version. Check that it is green and the release appears.
6. On `dev`, set the next development version, such as `0.2.1.dev0`, in the two places of step 2, commit and push.

Users get a release from `main` through `pipx install git+https://github.com/appsec-foundry/appsec-verifier.git@main` and `appsec-verifier update`. The Verifier is not published on PyPI.

## Hotfix

Branch from `main`, target `main`, and release as above from step 1 on that branch. Merge `main` back into `dev` right after the tag, so the next release keeps the fix.

## Versions

Versions use PEP 440 spelling: `0.2.0` for a release, `0.2.0rc1` for a release candidate, `0.2.1.dev0` between releases. The tag is the version with a leading `v`. `scripts/check_release_meta.py` checks that both places agree, that the version is not a development version, that the changelog is promoted and that a given tag matches.
