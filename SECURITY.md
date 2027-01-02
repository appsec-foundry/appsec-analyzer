# Security policy

AppSec Analyzer reads source code and creates reports that can reveal security weaknesses. This policy explains what data leaves your machine, how Analyzer limits access, and how to handle its results. The [earlier Advisor policy](docs/history/advisor/SECURITY.md) is kept for reference.

## Version and reporting

Analyzer is in alpha. Offline tests do not show that Analyzer is ready for production, that a real model host enforces access limits, or that its findings are reliable. This repository provides no support commitment for the earlier Advisor `0.10.x-beta` version.

Report vulnerabilities privately with **Report a vulnerability** on the repository's [Security tab](https://github.com/appsec-foundry/appsec-analyzer/security). If the button is missing, open an issue that asks for a private contact and says nothing about the vulnerability. Include the affected revision, impact, and steps to reproduce the problem. Leave out real credentials and confidential assessment data. There is no guaranteed response time or patch release date.

## Data use by operation

| Operation | Source and external access | Local result |
| --- | --- | --- |
| `scan-sources` | Runs fixed checks without a model or model credentials. Downloads source when you select a Git URL. | Summary or JSON, optionally `scan-result.json`. Observations are unverified. |
| `score REPO` | Four scanners read a checked source copy with recognized secrets masked. No model calls. Downloads source when you select a Git URL. | Text, JSON, or YAML on stdout. Writes nothing to the target checkout. Shows coverage and unverified observations. |
| `assess` | Sends selected source excerpts, architecture information, context, and model responses through the selected model host. | Validated `appsec-assessment.md`, YAML, figures, and requested exports. |
| `assess --sca` | Also downloads OSV-Scanner and its vulnerability database. Compares on your machine and sends no code, package names, or versions. | `sbom.cdx.json` and at most two findings. |
| `check-https`, `assess --base-url` | Sends one anonymous GET to the address you name. No model sees the result. | Text or JSON, or a section of the report. |
| `platform-settings`, `assess` with a Git URL | Sends read requests to the GitHub or GitLab API, and your token if you name one. In an assessment, the model host receives only fixed result fields. | Text, JSON, or YAML, or a section of the report. |
| `audit-requirements` | Sends selected requirements, filenames, and limited source excerpts through Claude CLI. | Separate requirements verdict and optional Markdown report. |
| `authnz-review` | Sends masked scanner evidence, route information, and a requirements catalog you select through Claude CLI. | Text, JSON, or YAML, and saved reports on request. |
| `analyze-threats`, `analyst` | Sends selected source, designs, context, and answers through Claude CLI. Optional exploration reads a source copy with recognized secrets masked. | Private job state and requested result files. |
| `review` | Opens Claude Code or Codex with a finished assessment. The assistant decides which files it reads and sends to its provider. | None. The saved assessment does not change. |
| `verify` | Starts the separately installed AppSec Verifier, which sends requests to the running application, and findings and responses to its model provider. See [its safety rules](verifier/README.md#safety). | Verification report and evidence. |
| `status`, `progress`, `stop`, `results`, `query`, `export` | Reads or updates local run state, or converts saved results. No model analysis. | Run information, converted files, or a cancellation request. |

Analyzer masks recognized secrets in source excerpts, but can miss sensitive values. Business context, designs, catalogs, and answers can also contain confidential information. Check which data your organization allows you to send to the selected provider before starting. Review results separately before sharing them.

The OpenAI adapter sends requests to the fixed Responses endpoint with `store: false`. That setting alone does not verify how the provider retains data. Claude CLI uses your configured login and service agreement. Check the provider's retention terms, account terms, and routing. The legacy generic gateway is unavailable through the public CLI. See [configuration](docs/configuration.md) and [provider support and limits](docs/model-selection.md).

## Source and execution boundaries

Analyzer treats repositories as untrusted. Before an assessment or source scan, it checks the selected files and captures a fixed copy. It rejects paths and links that escape the repository and checks that the source has not changed. Repository text and model replies cannot choose arbitrary tools, programs, credentials, or output paths. The controller checks model requests for source and returns only approved files.

The `score` command also checks source, masks recognized secrets, and gives scanners a private copy containing only regular files. It rechecks the source before printing. The score is not a risk rating or proof of safety. Compare results only for commits of the same repository with matching source rules and check coverage; see [security scoring](docs/security-score.md).

Models used for full assessments and audits receive no executable tools. The Claude connection requests sessions that ignore project settings, plugins, hooks, MCP configuration, and saved sessions. Optional exploration by the focused analyst uses a separate read-only mode. Offline tests cover these controls. Checking whether the real host enforces them still requires the live tests in `tests/test_host_isolation_live.py`, including attempts to bypass the limits.

Before an assessment, source scan, requirements audit, or AuthN/AuthZ review, Analyzer stops on links that point outside the repository and on URLs in `docs/related-repos.yaml` that its URL policy rejects. It does not stop on Claude Code or IDE configuration, such as `.claude/`, `.vscode/tasks.json`, or `.devcontainer/devcontainer.json`, because it never loads that configuration: models run outside the checkout and Analyzer opens no IDE or dev container. Opening the repository in such a tool yourself is outside this check.

`assess` and `scan-sources` accept `--trust-mode trusted` to skip this check for every selected repository. Use it only after reviewing the repository. Models retain the same action limits. Analyzer does not run the target application's tests or install its packages.

Analyzer downloads a Git repository only when you explicitly select its URL. It restricts connection protocols, fixes the selected connection address, disables redirects and repository hooks, and limits the download. It can use your selected Git credentials or credential helper. Keep credentials out of source, command-line URLs, and reports.

## Local storage and sharing

By default, assessment and analyst state are stored in your Analyzer data and state directories, outside the analyzed checkout. Analyzer creates private state files. Choose a private directory outside the checkout for your output. `--keep-runtime-files` keeps sensitive intermediate files; an explicit output directory must then have mode `0700` (access for its owner only).

Reports, source excerpts, filenames, context, and diagnostics can reveal architecture and vulnerabilities. Inspect them before sharing. The `results` command checks whether deliverables match their recorded hashes. It does not check whether they are safe to publish.

Full assessments mask recognized secrets and check output before publication. The separate audit checks the result format and source citations. It rejects JSON and Markdown output if recognized secrets remain unmasked. Its verdict records the catalog hash and the files analyzed. Review reports for other sensitive information before distributing them.

## Qualification limits

The [contributor guide](CONTRIBUTING.md) describes the offline checks. A passing assessment with a fake model host does not verify real provider behavior or every protection needed in production.

Use the retained mock server only for development with synthetic data. Keep real credentials, source excerpts, and confidential findings out of it.
