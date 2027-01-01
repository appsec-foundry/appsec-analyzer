# Contributing to AppSec Verifier

This guide covers the Verifier in `verifier/`. Run its commands in that directory. For the Analyzer, see its [contributor guide](../CONTRIBUTING.md).

Report failed runs as described in [Report a problem](README.md#report-a-problem) and vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Take over changes from the former repository

Until the former repository `appsec-verifier` is archived, its changes can be merged into this one with their history:

```sh
git fetch --no-tags https://github.com/appsec-foundry/appsec-verifier.git dev
git merge -X subtree=verifier/ FETCH_HEAD
```

Workflows, Dependabot, and issue forms lie in `../.github/` here. Git reports a conflict when one of them changed there; carry such a change over by hand and delete the file it leaves in `verifier/.github/`.

## Propose a change

- Fixes, tests and documentation: open a pull request against `dev`; `main` receives only releases and hotfixes ([release runbook](../docs/releasing.md)). Say what users notice and which checks you ran.
- New or changed features: open an issue first. A feature starts with an agreed entry in [requirements.md](requirements.md), before any code. [AGENTS.md](AGENTS.md#requirements-and-features) describes the steps.

## Set up and check

[AGENTS.md](AGENTS.md#setup-and-checks) has the setup and the checks a change needs. Tests run offline and need no API key or target. Read its [safety invariants](AGENTS.md#safety-invariants-do-not-weaken) before you change target contact, limits, credentials or proof rules.

Do not add credentials, output of runs against private applications, or an application's data to a pull request.
