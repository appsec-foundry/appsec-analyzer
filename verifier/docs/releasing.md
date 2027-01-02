# Release runbook

The Verifier is released together with AppSec Analyzer: same version, same `v*` tag, same GitHub release. Follow the [release runbook](../../docs/releasing.md) of the repository, which names the Verifier's files and checks. The branches `dev` and `main` are those of the repository.

Each release keeps its notes for the Verifier in [CHANGELOG.md](../CHANGELOG.md). The versions up to `0.1.1` were released from the former repository of the Verifier.

Users get a release from `main` through the [installation](../README.md#install) and `appsec-verifier update`. The Verifier is not published on PyPI.

`scripts/check_release_meta.py` checks that the version in `appsec_verifier/version_info.py` and in the README badge agree, that it is not a development version, that the changelog is promoted and that a given tag matches.
