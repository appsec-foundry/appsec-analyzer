# appsec-analyzer

[![Version](https://img.shields.io/badge/version-0.2.3.dev0-orange.svg)](engine.json)
[![Status](https://img.shields.io/badge/status-alpha-orange.svg)](#appsec-analyzer)
[![Python](https://img.shields.io/badge/python-3.12%2B-blue.svg)](setup.py)
[![Codecov](https://codecov.io/gh/appsec-foundry/appsec-analyzer/branch/main/graph/badge.svg)](https://app.codecov.io/gh/appsec-foundry/appsec-analyzer)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![SARIF](https://img.shields.io/badge/SARIF-v2.1.0-blue.svg)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)

AppSec Analyzer reviews application security from source code. It maps how data moves through your application, checks where the code enforces security rules, and reports weaknesses with code references and suggested fixes. You can analyze a single directory or several repositories that make up one system.

[Read the OWASP Juice Shop report](https://appsec-foundry.github.io/appsec-analyzer-examples/juice-shop/appsec-assessment-juice-shop-standard.html) · [Quick start](#quick-start) · [Cost limits](#cost-limits) · [Commands](#commands)

The Juice Shop report traces requests across the application. Open the diagram to see the full set of data flows and attack paths.

<a href="docs/images/figure1-example.svg">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/figure1-example-crop-dark.svg">
  <img src="docs/images/figure1-example-crop.svg" alt="Detail of the runtime architecture and attack paths in the Juice Shop assessment">
</picture>
</a>

Analyzer is in alpha. Feedback from real projects is welcome. For Claude Code, there's also the [AppSec Advisor plugin](https://github.com/appsec-foundry/appsec-advisor).

## How it works

Suppose a customer signs in and asks to see an order. The route checks that the customer is logged in. Where does the application check that the order belongs to them?

A scanner may flag the order lookup because it uses an ID from the URL. The ownership check could be elsewhere, for example in a shared database query. Analyzer uses a language model to look for evidence in the code before reporting a finding.

At standard depth, a [separate review](docs/security-assessment.md#survey-and-verification) checks access controls across routes. It can catch a missing check on the order history page even if the first review only flagged the order details page.

You can also ask about a business rule specific to your application, such as whether a customer can redeem a coupon twice. See [custom abuse cases](#abuse-cases).

The assessment works from source code. It can't establish which controls are active in production or prove that an attack works against a running application. Use separate tools for dependency CVEs and comprehensive secret scanning.

## Quick start

You need Python 3.12 or later, Git, and [pipx](https://pipx.pypa.io/stable/). You can try the local checks before setting up a model provider.

### Install

Install the latest release from GitHub.

```sh
pipx install git+https://github.com/appsec-foundry/appsec-analyzer.git@main
```

If pipx uses an older Python, add `--python python3.12`. To install your local changes instead, run `pipx install --force .` from the Analyzer checkout. This replaces your installed copy.

### Try it without a model

From the root of your project, choose the result you want.

```sh
# List unverified scanner hits
appsec-analyzer scan-sources --repo .

# Get a security score and see what the rules covered
appsec-analyzer score .
```

These commands run different sets of fixed rules. Both can miss problems outside those rules. The [security score](docs/security-score.md) ranges from 0 to 100 and reads `undetermined` when coverage is too low.

### Run a full assessment

This example uses [OWASP Juice Shop](https://github.com/juice-shop/juice-shop), an intentionally vulnerable application. Install the Claude CLI and sign in first, or choose [another provider](#model-provider).

> [!IMPORTANT]
> `assess` sends source excerpts and context to your model provider. Check [data use](#security-and-data-use) before analyzing private code. With API billing, the example below cost about USD 15 and took about 40 minutes in our test.

```sh
appsec-analyzer assess --repo https://github.com/juice-shop/juice-shop.git \
  --profile claude --standard --output ~/assessments/juice-shop
```

Open `~/assessments/juice-shop/appsec-assessment.html` in your browser. The report includes the system diagram, findings, and suggested fixes. The findings overview shows whether exploitation is confirmed and where manual checks are needed. [Injection findings](docs/security-assessment.md#how-injection-findings-are-rated) show the evidence and safeguards for each reviewed input. The report counts excluded locations separately. SARIF preserves the sequence of cited locations for each path. The assessment depth limits how far the reviewer follows unresolved inputs and how much additional code it can request.

For your own project, replace the URL with a local path or Git URL. Choose a fresh output directory outside the source tree. If your frontend and API live in separate repositories, pass `--repo` once for each.

If the run pauses after a provider outage, repeat the command with `--resume` once the provider recovers. See [recovery and saved results](docs/security-assessment.md#output-and-continuation).

### Review the findings with an assistant (optional)

If you have Claude Code or Codex installed and signed in, you can discuss the saved report and plan fixes in your terminal. The assistant uses its own account and usage limits.

```sh
appsec-analyzer review ~/assessments/juice-shop
```

See [Review an assessment with AI](docs/security-assessment.md#review-an-assessment-with-ai) to choose an assistant or preview what it receives.

## Reports and exports

The HTML report is a single file you can open offline. Analyzer also writes a Markdown copy and a YAML file for tools that process the results.

Compare the [Juice Shop source assessment](https://appsec-foundry.github.io/appsec-analyzer-examples/juice-shop/appsec-assessment-juice-shop-standard.html) with the [report after runtime testing](https://appsec-foundry.github.io/appsec-analyzer-examples/juice-shop/appsec-assessment-juice-shop-standard.annotated.html). For the second report, [AppSec Verifier](https://github.com/appsec-foundry/appsec-verifier) tested selected findings against the running application and added the results.

The report also covers the build pipeline. Open the diagram for a closer look.

<a href="docs/images/figure1b-example.svg">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/figure1b-example-crop-dark.svg">
  <img src="docs/images/figure1b-example-crop.svg" alt="Detail of the build pipeline and supply-chain attack paths in the Juice Shop assessment">
</picture>
</a>

Add `--sarif` to write a file you can import into a code scanning tool. After an assessment, `export` writes HTML and YAML by default. Add `--pdf` for a PDF or `--svg` to save each traced finding data flow and each recorded abuse case as a [separate diagram](docs/security-assessment.md#export-individual-svg-diagrams). The diagrams show where reviewed input paths branch or meet. See [export formats and prerequisites](docs/security-assessment.md#exports-and-compatibility) for PDF, OWASP Threat Dragon, and other formats.

## Security and data use

Before analyzing confidential code, check your organization's rules and your provider's data handling terms. Analyzer masks known credentials and common secret patterns before model calls. It skips the call if it can't check the input. Unusual secret formats can still get through.

Keep credentials out of repository files and Git URLs. Treat reports, logs, and intermediate files as sensitive. See the [security policy](SECURITY.md).

If you can't send code to a model, use `scan-sources` or `score` on a local checkout. Both commands need network access when you supply a Git URL.

## Assessment options

Start with `--standard` for a first assessment. Use `--quick` for an initial survey or `--thorough` to review more files and check data protection as well.

### Cost limits

We ran each depth once on OWASP Juice Shop (about 820 source files) with the Claude profile and API billing. The default budget limits spending. Actual cost and duration depend on your project and settings.

| Depth | What it checks | Default budget | Approx. cost | Time |
| --- | --- | ---: | ---: | ---: |
| `--quick` | Scanners and a survey of selected files | USD 12 | USD 8 | 20 min |
| `--standard` | Also verifies controls and checks abuse cases | USD 20 | USD 15 | 40 min |
| `--thorough` | Extends the survey and verification | USD 40 | USD 40 | 90 min |

The thorough run resumed after an interruption. Its time includes earlier attempts. See [choosing a depth](docs/model-selection.md#choosing-a-depth) for the coverage at each level.

Use `--budget USD` to change the limit. In an interactive terminal, Analyzer may ask to raise it before skipping work. With a Claude subscription, Analyzer counts usage toward the limit at API prices.

### Model provider

By default, `assess` uses the Claude CLI unless you created a default scan profile. Use `--profile` to choose a provider explicitly.

| Profile | What you need |
| --- | --- |
| `claude` | Claude CLI with a working login or [API credentials](docs/configuration.md#provider-access) |
| `codex` | OpenAI API key |
| `codex-cli` | [Codex CLI with a ChatGPT plan](docs/profiles.md#use-your-chatgpt-plan-with-codex-cli) |
| `copilot-cli` | [GitHub Copilot CLI](docs/profiles.md#use-github-copilot-cli) |
| `lite` or `bedrock` | [LiteLLM gateway or Amazon Bedrock configuration](docs/providers.md) |

Profiles other than `claude` are experimental. The Codex CLI and Copilot CLI profiles use `--max-calls` (1,000 by default) instead of a dollar budget. See [scan and model profiles](docs/profiles.md) for setup and limits.

## Commands

Run `appsec-analyzer --help` for the full list or `appsec-analyzer assess --help` for assessment options.

| Task | Command | Model use |
| --- | --- | --- |
| Assess a [whole application](docs/security-assessment.md) | `assess` | Yes |
| Discuss a saved report | `review` | Your assistant |
| Get a score or inspect raw hits | `score`, `scan-sources` | None |
| Inspect project size, languages, and layout | `repo-profile` | None |
| Check repository access and provider setup | `preflight` | None |
| Check a [design, change, or security question](docs/threat-analyst.md) | `analyze-threats` | Claude CLI |
| Review [authentication and authorization](docs/authnz-review.md) | `authnz-review` | Claude CLI |
| Check code against a [requirements catalog](docs/security-requirements-audit-skill.md) | `audit-requirements` | Claude CLI |
| Inspect [GitHub or GitLab settings](docs/platform-security-settings.md) | `platform-settings` | None |
| Follow or stop a run | `status`, `progress`, `stop` | None |
| Inspect or export saved results | `results`, `query`, `export` | None |

<a id="check-https-https-settings-of-a-deployment"></a>

### Check a deployment with `check-https`

To check a deployed application's certificate, TLS version, and security headers, replace the example URL with your own.

```sh
appsec-analyzer check-https --base-url https://app.example.com/login
```

The command sends one anonymous GET without a model call. It follows no redirects and reads no response body. It shows the HTTP response, when to renew a valid certificate and how to address weak, missing or unusable protections. As evidence, it shows the status and the evaluated headers it received, with CSP nonces and hashes and query values masked. It names each cookie the response sets with its `Secure`, `HttpOnly` and `SameSite` attributes, never its value. A 404 or 5xx response may describe an error page. Exit code 0 means the check received a response, even in those cases.

The [browser header checks](docs/security-assessment.md#interpret-browser-protections) explain how long HSTS lasts, which scripts the page permits and what the CORS response reveals. The result describes what this machine observed on that request. It can't establish which other networks can reach the site or which older TLS versions the server accepts.

The check distinguishes HTML from JSON, including API responses with a `+json` media type. For JSON it explains the declared type and cache settings. An error page or redirect tells you little about the intended endpoint.

Add `--base-url URL` to `assess` to include the [HTTPS check](docs/security-assessment.md#check-the-deployments-https-settings) in the report. If the check fails, the assessment warns you and continues, even with `--quiet`. Only representative responses add notes to related findings and the management summary.

### Version

`appsec-analyzer --version` shows the installed release or the commit for a development build. Run `appsec-analyzer update` to update a pipx installation from its original source.

## Abuse cases

An abuse case describes something a user must never be able to do. For example, a customer who has already used a discount code might try to apply it again in a second order.

At standard and thorough depth, Analyzer checks built-in business rules and attack scenarios that fit the code. If the code leaves a question unanswered, the report marks the case as open.

Use `appsec-analyzer abuse-cases --repo .` to see the available cases. You can also [write rules for your application](docs/security-assessment.md#custom-abuse-cases) and pass them with `--abuse-case-file`.

## Documentation

- [Security assessment](docs/security-assessment.md) covers scope, verification, reports, and recovery.
- [Command-line operation](docs/headless-mode.md) explains how to run assessments in CI.
- [Container guide](docs/container.md) covers Docker and OpenShift.
- [Configuration](docs/configuration.md) and [organization profiles](docs/org-profiles.md) cover personal and team settings.
- [Documentation index](docs/README.md) lists the guides and maintainer references.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup and tests. The [product requirements](requirements.md) describe intended outcomes. Read [AGENTS.md](AGENTS.md) before changing runtime behavior or report contracts.

AppSec Analyzer grew out of AppSec Advisor and is distributed under the [Apache 2.0 license](LICENSE).
