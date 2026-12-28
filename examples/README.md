# Examples

This directory holds example inputs to copy into your own setup and a sample report from the requirements audit.

## Assessment reports

Complete reports live in the companion repository [appsec-analyzer-examples](https://github.com/appsec-foundry/appsec-analyzer-examples). Its README lists the assessed applications with findings, runtime, and cost, and links the HTML report of each assessment, with and without the test results of AppSec Verifier. The latest standard assessment of OWASP Juice Shop is always at [the same address](https://appsec-foundry.github.io/appsec-analyzer-examples/juice-shop/appsec-assessment-juice-shop-standard.html).

## Threat model inputs

Copy these files into the repository you assess and adapt them.

- [`known-threats.yaml`](known-threats.yaml) records prior pentest findings, accepted risks, and known issues for OWASP Juice Shop. Place your version at `docs/known-threats.yaml`; the [assessment guide](../docs/security-assessment.md#known-threats) explains how it is used.
- [`abuse-cases.yaml`](abuse-cases.yaml) is a commented abuse case that documents every field and the values it accepts. Place your version under `docs/security/abuse-cases/`, as described in [Business abuse cases](../docs/org-profiles.md#business-abuse-cases).

## Requirements catalog

The demonstration catalog draws on OWASP ASVS 5.0.0, the OWASP Top 10:2025, and the OWASP Cheat Sheets. It is not an official OWASP standard.

- [`appsec-requirements-example.yaml`](appsec-requirements-example.yaml) is the combined catalog with requirements and blueprints. The requirements audit loads it for `--demo`, and the bundled mock server serves it.
- [`appsec-requirements-example.requirements.yaml`](appsec-requirements-example.requirements.yaml) carries only the requirements.
- [`blueprints/`](blueprints/) holds two blueprints of the combined catalog, one file per blueprint, in the shape the harvester writes.
- [`appsec-requirements-example.openspec.md`](appsec-requirements-example.openspec.md) and [`appsec-requirements-example.sdd`](appsec-requirements-example.sdd) express the observable, mandatory behavior of the combined catalog as an OpenSpec and a SpecDD specification.

For `audit-requirements --requirements`, select the combined catalog or the requirements-only YAML. A blueprint-only file has no requirements to grade and cannot run an independent audit. The [Requirements Harvester](../docs/harvester.md) guide describes catalog preparation and optional specification exports.

[`brennholt-appsec-catalog.oscal.yaml`](brennholt-appsec-catalog.oscal.yaml) and [`brennholt-appsec-catalog.oscal.json`](brennholt-appsec-catalog.oscal.json) are a separate example: the application security standard of a fictional company as an OSCAL catalog, with the same content in both formats. Its controls match the deliberate weaknesses in `tests/fixtures/e2e/synthetic-repo`, and `tests/test_oscal_catalog_e2e.py` runs it through `audit-requirements` and `assess` without model calls.

## Requirements audit report

The `requirements-auditor/` directory retains an Advisor-era demo audit of OWASP Juice Shop as [Markdown](requirements-auditor/appsec-requirements-report.md) and [JSON](requirements-auditor/appsec-requirements-report.json). It illustrates verdicts, not qualification of the current CLI. No PDF is included. The [Requirements Audit](../docs/security-requirements-audit-skill.md) guide explains current statuses and flags.

## Scan and model profiles

Copy [developer.yaml](profiles/developer.yaml) or [release.yaml](profiles/release.yaml) to your Analyzer `profiles/` directory. The release profile also needs [team-sol.yaml](model-profiles/team-sol.yaml) in `model-profiles/`. [team-claude.yaml](model-profiles/team-claude.yaml) shows Claude overrides. See the [profile guide](../docs/profiles.md) for paths, precedence, and validation commands.

## Container

[assessment-job.yaml](openshift/assessment-job.yaml) runs one assessment as an OpenShift or Kubernetes Job with a volume for the results. Replace the image, repository URL, output directory, and budget before you apply it. See [Run Analyzer in a container](../docs/container.md).

## Interactive workflow runner

[The workflow runner](workflow-runner/README.md) shows how to chain an Analyzer assessment, an AppSec Verifier test in the running application, and an interactive Claude review with an editable Python workflow. It groups saved runs by test name and lets you choose and resume steps from the terminal.
