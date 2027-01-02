# Documentation guide

Start with the [repository README](../README.md) to choose a source scan, full assessment, focused analysis, or requirements audit. [Product requirements](../requirements.md) describe intended user outcomes; the guides below describe available commands and their limits.

## User guides

| Task | Guide |
| --- | --- |
| Analyze a complete system | [Security assessment](security-assessment.md) |
| Test the findings in the running application | [AppSec Verifier](../verifier/README.md), [command guide](../verifier/docs/cli.md) |
| Run unattended and inspect results | [Command-line operation](headless-mode.md) |
| Run in Docker or OpenShift | [Container](container.md) |
| Select settings and organization defaults | [Configuration](configuration.md), [scan and model profiles](profiles.md), [organization profiles](org-profiles.md) |
| Ship your organization's own command | [Organization distributions](organization-distributions.md) |
| Understand provider, model, and cost limits | [Models and cost](model-selection.md), [LiteLLM and Bedrock](providers.md), [security policy](../SECURITY.md) |
| Get a quick score without a model | [Security score](security-score.md) |
| Check GitHub or GitLab settings | [Platform security settings](platform-security-settings.md) |
| Review sign-in and access rights | [AuthNZ review](authnz-review.md) |
| Review a design, change, or hypothesis | [Focused Threat Analyst](threat-analyst.md) |
| Grade a requirements catalog | [Requirements audit](security-requirements-audit-skill.md) |
| Prepare a local catalog | [Requirements harvester](harvester.md), [examples](../examples/README.md) |
| Export a Threat Dragon model | [Threat Dragon export](threat-dragon-export.md) |

## Maintainer references

[AGENTS.md](../AGENTS.md) and [CONTRIBUTING.md](../CONTRIBUTING.md) explain requirement integration, change boundaries, and verification. The [release runbook](releasing.md) lists the release steps, and [local release preparation](local-release-preparation.md) describes archive inspection and offline qualification. The [repository review](internal/analysis/repository-review-2026-10-17.md) records outstanding extraction defects and legacy candidates.

The [architecture overview](../ARCHITECTURE.md) describes application workflows, shared services, dependency direction, and compatibility boundaries. The [script layout](../scripts/README.md) maps the retained engine domains.

The [requirement acceptance contract](internal/contracts/requirement-acceptance.md) contains the detailed rules behind the short user requirements. The [ID migration](../specs/changes/plain-requirement-ids/proposal.md) maps earlier category-coded IDs to stable `REQ-NNN` IDs.

The [Juice Shop standard and thorough comparison](internal/analysis/stride-model-cost-comparison-2026-10-17.md) records measured costs, business logic findings, and the limits of drawing model-quality conclusions from two runs. The [Juice Shop depth comparison](internal/analysis/depth-comparison-juice-shop-2026-10-27.md) records costs, time, findings, verification, and abuse-case results of one quick, standard, and thorough run of the standalone Analyzer.

Some [technical contracts](internal/contracts/) describe mechanisms retained from Advisor. Check their scope notes and current callers before using them as standalone interfaces. The [extraction record](internal/extraction/phase-a-record.md), `internal/analysis/`, and `proposals/` contain dated findings and plans. They do not describe released capabilities.

[Historical Advisor guides](history/advisor/INDEX.md) retain old plugin commands for migration context. Their installation, hook, version, and output conventions do not apply to the current Analyzer CLI.

## Scan and model profiles

[Scan and model profiles](profiles.md) explains reusable scan defaults, USD budgets, exports, report attributes, per-role models, and the included YAML examples.
