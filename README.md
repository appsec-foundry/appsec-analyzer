# appsec-analyzer

[![Version](https://img.shields.io/badge/version-0.2.3.dev0-orange.svg)](engine.json)
[![Status](https://img.shields.io/badge/status-alpha-orange.svg)](#appsec-analyzer)
[![Python](https://img.shields.io/badge/python-3.12%2B-blue.svg)](setup.py)
[![Codecov](https://codecov.io/gh/appsec-foundry/appsec-analyzer/branch/main/graph/badge.svg)](https://app.codecov.io/gh/appsec-foundry/appsec-analyzer)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![SARIF](https://img.shields.io/badge/SARIF-v2.1.0-blue.svg)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)

AppSec Analyzer combines static scans with AI-assisted threat analysis and code review. It can assess a single directory or several repositories as one application.

The result is a structured analysis model that links security findings and suggested fixes to the application's components, data flows, trust boundaries, and security controls.

[OWASP Juice Shop report](https://appsec-foundry.github.io/appsec-analyzer-examples/juice-shop/appsec-assessment-juice-shop-standard.html) · [Quick start](#quick-start) · [Cost limits](#cost-limits) · [Commands](#commands)

<a href="docs/images/figure1-example.svg">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/figure1-example-crop-dark.svg">
  <img src="docs/images/figure1-example-crop.svg" alt="Detail of the runtime architecture and attack paths in the Juice Shop assessment">
</picture>
</a>

*OWASP Juice Shop · [Full diagram of data flows and attack paths](docs/images/figure1-example.svg)*

## How it works

`assess` identifies the application's assets and entry points, then maps how data moves between components. Specialized AI agents can request more source code, for example to check whether a shared function enforces access rules for an API route.

| Method | What Analyzer does |
| --- | --- |
| Static analysis | Applies fixed rules to find insecure patterns in code and configuration. |
| STRIDE threat analysis | Reviews each component against the six STRIDE threat categories, from identity spoofing to elevation of privilege. |
| [Targeted verification](docs/security-assessment.md#verification) | Uses a catalog of checks to look for specific classes of vulnerabilities, including broken access control, injection, and session management flaws. |
| [Abuse case analysis](#abuse-cases) | Examines how users could bypass business rules, including rules you define. |

By default, `--quick` runs the scanners and the STRIDE review. `--standard` and `--thorough` add targeted verification and abuse case analysis.

### How findings are reviewed and combined

An independent evidence review checks whether the source supports a reported weakness or shows that an existing control prevents it. The report flags unresolved findings for manual review.

Analyzer [merges matching findings](docs/security-assessment.md#how-the-results-come-together) across methods. Each combined finding lists the methods that identified the weakness and preserves the code locations and supporting evidence. Reports, diagrams, and exports draw on the same analysis model.

### Example from OWASP Juice Shop

Targeted verification checks routes and code independently of the STRIDE review. In [one standard assessment](tests/fixtures/full-run/juice-shop-20261209/README.md), it reported 41 findings that neither the scanners nor the STRIDE review identified.

| Identified by | Findings |
| --- | ---: |
| Static scanners only | 13 |
| STRIDE analysis only | 38 |
| Targeted verification only | 41 |
| Multiple methods | 31 |
| **Total** | **123** |

These counts come from a single run of AppSec Analyzer `0.1.1.dev0` on December 9, 2026. Each finding counts once.

### Limitations

Source code alone can't establish which controls are active in production or prove that an attack works there. Use separate tools to check dependencies for known vulnerabilities and to run a full secret scan.

## Quick start

You need Python 3.12 or later, Git, and [pipx](https://pipx.pypa.io/stable/).

### Install

Install the latest release from GitHub.

```sh
pipx install git+https://github.com/appsec-foundry/appsec-analyzer.git@main
```

If pipx uses an older Python, add `--python python3.12`. To replace the installed version with your local changes, run `pipx install --force .` from the Analyzer checkout.

### Try it without a model

Run either command from your project root.

```sh
# List unverified scanner hits
appsec-analyzer scan-sources --repo .

# Get a security score and see what the rules covered
appsec-analyzer score .
```

The commands use different sets of fixed rules. Both can miss issues outside those rules. The [security score](docs/security-score.md) ranges from 0 to 100. If coverage is too low, `score` returns `undetermined`.

### Run a full assessment

This example uses [OWASP Juice Shop](https://github.com/juice-shop/juice-shop), an intentionally vulnerable application. Install the Claude CLI and sign in, or choose [another provider](#model-provider).

> [!IMPORTANT]
> `assess` sends source excerpts and project context to your model provider. Check [data use](#security-and-data-use) before analyzing private code. Our run took 41 minutes and cost about USD 15 with API billing.

```sh
appsec-analyzer assess --repo https://github.com/juice-shop/juice-shop.git \
  --profile claude --standard --output ~/assessments/juice-shop
```

Open `~/assessments/juice-shop/appsec-assessment.html` in your browser.

For your own application, replace the URL with a local path or Git URL. Repeat `--repo` for each repository. Choose a new output directory outside the source tree.

To [resume an interrupted run](docs/security-assessment.md#output-and-continuation), repeat the command with `--resume`.

### Review the findings with an assistant (optional)

Install and sign in to Claude Code or Codex to discuss the saved report and plan fixes. The assistant uses its own account and usage limits.

```sh
appsec-analyzer review ~/assessments/juice-shop
```

[Choose an assistant or preview what it receives](docs/security-assessment.md#review-an-assessment-with-ai).

## Reports and exports

For a list of Critical and High findings, open `README.md` in the output directory. The full HTML report works offline. By default, Analyzer also writes a Markdown report and a YAML file for tools.

Compare the [Juice Shop source assessment](https://appsec-foundry.github.io/appsec-analyzer-examples/juice-shop/appsec-assessment-juice-shop-standard.html) with the [report after runtime testing](https://appsec-foundry.github.io/appsec-analyzer-examples/juice-shop/appsec-assessment-juice-shop-standard.annotated.html). [AppSec Verifier](https://github.com/appsec-foundry/appsec-verifier) tested selected findings against the running application and added the results to the second report.

<a href="docs/images/figure1b-example.svg">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/figure1b-example-crop-dark.svg">
  <img src="docs/images/figure1b-example-crop.svg" alt="Detail of the build pipeline and supply-chain attack paths in the Juice Shop assessment">
</picture>
</a>

*OWASP Juice Shop · [Full diagram of the build pipeline and supply chain](docs/images/figure1b-example.svg)*

Add `--sarif` to `assess` to write a file for code scanning tools. For a saved assessment, [`export`](docs/security-assessment.md#exports-and-compatibility) writes HTML and YAML without model calls. Use `--pdf` for a PDF or `--svg` for [individual diagrams](docs/security-assessment.md#export-individual-svg-diagrams).

## Security and data use

Check your organization's rules and your provider's data handling terms before sending code. Analyzer masks known credentials and common secret patterns before model calls. It skips the call if the check fails. Unusual secret formats can still get through.

Keep credentials out of repository files and Git URLs. Treat reports, logs, and intermediate files as sensitive. See the [security policy](SECURITY.md).

If you can't send code to a model, use `scan-sources` or `score` on a local checkout. A Git URL requires network access.

## Assessment options

Start with `--standard`. Use `--quick` for a first look or `--thorough` for [wider coverage](docs/profiles.md#what-each-depth-does).

### Cost limits

We measured [one run per depth](docs/model-selection.md#choosing-a-depth) on OWASP Juice Shop (about 820 source files) in October 2026 using the Claude profile and API billing. Costs and run times vary by project and model.

| Depth | What it checks | Default budget | Approx. cost | Time |
| --- | --- | ---: | ---: | ---: |
| `--quick` | Static scans and a review of selected files | USD 12 | USD 8 | 22 min |
| `--standard` | Adds checks for access control, input validation, and [abuse cases](#abuse-cases) | USD 20 | USD 15 | 41 min |
| `--thorough` | Reviews more files and adds data protection checks | USD 40 | USD 40 | 96 min |

The 96 minutes for `--thorough` include earlier attempts before we resumed the run.

Use `--budget USD` to change the limit. In an interactive terminal, Analyzer may ask to raise it before skipping checks. With a Claude subscription, Analyzer counts usage at API prices.

### Model provider

`assess` uses your `default` scan profile if you have one. Otherwise it uses `claude`. Choose a profile with `--profile`.

| Profile | What you need |
| --- | --- |
| `claude` | Claude CLI with a working login or [API credentials](docs/configuration.md#provider-access) |
| `codex` | OpenAI API key |
| `codex-cli` | [Codex CLI with a ChatGPT plan](docs/profiles.md#use-your-chatgpt-plan-with-codex-cli) |
| `copilot-cli` | [GitHub Copilot CLI](docs/profiles.md#use-github-copilot-cli) |
| `lite` or `bedrock` | [LiteLLM gateway or Amazon Bedrock configuration](docs/providers.md) |

Profiles other than `claude` are experimental. The `codex-cli` and `copilot-cli` profiles use a call limit (`--max-calls`, 1,000 by default) in place of a dollar budget. See [scan and model profiles](docs/profiles.md) for setup and limits.

## Commands

Run `appsec-analyzer --help` for the full list or `appsec-analyzer assess --help` for assessment options.

| Task | Command | Model use |
| --- | --- | --- |
| Assess a [whole application](docs/security-assessment.md) | `assess` | Yes |
| Discuss a saved report | `review` | Your assistant |
| Get a score or inspect raw hits | `score`, `scan-sources` | None |
| Inspect project size, languages, and layout | `repo-profile` | None |
| Check [repository access and provider setup](docs/security-assessment.md#preflight-checks) | `preflight` | Only with `--test-model` |
| Check a [design, change, or security question](docs/threat-analyst.md) | `analyze-threats` | Claude CLI |
| Review [authentication and authorization](docs/authnz-review.md) | `authnz-review` | Claude CLI |
| Check code against a [requirements catalog](docs/security-requirements-audit-skill.md) | `audit-requirements` | Claude CLI |
| Inspect [GitHub or GitLab settings](docs/platform-security-settings.md) | `platform-settings` | None |
| Follow or stop a run | `status`, `progress`, `stop` | None |
| Inspect or export saved results | `results`, `query`, `export` | None |

<a id="check-https-https-settings-of-a-deployment"></a>

### Check a deployment with `check-https`

Replace the URL with your own to check the certificate, negotiated TLS version, security headers, and cookie attributes.

```sh
appsec-analyzer check-https --base-url https://app.example.com/login
```

`check-https` sends one anonymous GET without a model call. It follows no redirects and reads no response body. Check the HTTP status first. Exit code 0 means the server responded, even with a 404 or 5xx.

To include the [HTTPS check](docs/security-assessment.md#check-the-deployments-https-settings) in a report, add `--base-url URL` to `assess`. If the check fails, the assessment warns you and continues.

### Version

`appsec-analyzer --version` shows the installed release or development commit. Run `appsec-analyzer update` to update a pipx installation from its original source.

## Abuse cases

An abuse case describes something a user must never be able to do, such as redeeming a single-use coupon twice.

At standard and thorough depth, Analyzer checks the cases that apply to your code. The report marks a case as open if the code leaves the question unanswered.

Run `appsec-analyzer abuse-cases --repo .` to list available cases. Pass [your own cases](docs/security-assessment.md#custom-abuse-cases) to `assess` with `--abuse-case-file review/abuse-cases.yaml`. Use a path relative to the repository root.

## Documentation

- [Security assessment](docs/security-assessment.md)
- [Run assessments in CI](docs/headless-mode.md)
- [Docker and OpenShift](docs/container.md)
- [Configuration](docs/configuration.md) and [organization profiles](docs/org-profiles.md)
- [All guides and maintainer references](docs/README.md)

## Contributing

AppSec Analyzer is in alpha. [Report bugs](https://github.com/appsec-foundry/appsec-analyzer/issues) or [disclose vulnerabilities privately](SECURITY.md#version-and-reporting).

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup and tests. The [product requirements](requirements.md) describe intended behavior. Read [AGENTS.md](AGENTS.md) before changing runtime behavior or report contracts.

AppSec Analyzer grew out of [AppSec Advisor](https://github.com/appsec-foundry/appsec-advisor) for Claude Code and is distributed under the [Apache 2.0 license](LICENSE).
