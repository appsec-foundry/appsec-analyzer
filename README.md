# appsec-analyzer

[![Version](https://img.shields.io/badge/version-0.3.0.dev0-orange.svg)](engine.json)
[![Status](https://img.shields.io/badge/status-alpha-orange.svg)](#appsec-analyzer)
[![Python](https://img.shields.io/badge/python-3.12%2B-blue.svg)](setup.py)
[![Codecov](https://codecov.io/gh/appsec-foundry/appsec-analyzer/branch/main/graph/badge.svg)](https://app.codecov.io/gh/appsec-foundry/appsec-analyzer)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)
[![SARIF](https://img.shields.io/badge/SARIF-v2.1.0-blue.svg)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)

AppSec Analyzer uses static scanners and language models to find security flaws in source code. The HTML report traces data flows, points to the affected code, and suggests fixes.

You can assess a single directory or several repositories as one application.

This repository holds two programs for two steps:

| Step | Command | What it does |
| --- | --- | --- |
| 1. Find | `appsec-analyzer assess` | Analyzer reads the source code and reports findings. |
| 2. Test | `appsec-analyzer verify` | AppSec Verifier [tests these findings](#test-the-findings-in-the-running-application) in the running application and shows which ones it can reproduce. Optional, installed separately. |

[OWASP Juice Shop report](https://appsec-foundry.github.io/appsec-analyzer-examples/juice-shop/appsec-assessment-juice-shop-standard.html) · [Quick start](#quick-start) · [Test the findings](#test-the-findings-in-the-running-application) · [Cost limits](#cost-limits) · [Commands](#commands)

<a href="docs/images/figure1-example.svg">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/figure1-example-crop-dark.svg">
  <img src="docs/images/figure1-example-crop.svg" alt="Detail of the runtime architecture and attack paths in the Juice Shop assessment">
</picture>
</a>

*OWASP Juice Shop · [Full diagram of data flows and attack paths](docs/images/figure1-example.svg)*

## How it works

`assess` reads your source code in four steps:

1. **Map the application.** Analyzer identifies the components, the entry points, and how data moves between them.
2. **Look for weaknesses.** Scanners search code and configuration for insecure patterns. A language model then [reviews each component](docs/security-assessment.md#the-survey).
3. **Check route by route.** The model answers [fixed questions](docs/security-assessment.md#verification) for each route, such as "Can users open records that belong to someone else?" The `quick` depth skips this step.
4. **Review the findings.** The model checks each finding against the code again. The report [merges duplicates](docs/security-assessment.md#how-the-results-come-together) and marks what you need to check yourself.

**Example:** In [OWASP Juice Shop](docs/security-assessment.md#an-example), step 2 found that customers can change items in someone else's basket. Step 3 found that they can also read and delete them.

Analyzer also looks for [signs of a compromised repository](docs/security-assessment.md#signs-of-a-compromised-repository) and [stored passwords, keys, and tokens](docs/security-assessment.md#secrets). With `--sca`, it [checks your dependencies](docs/security-assessment.md#check-dependencies-for-known-problems) for known vulnerabilities and malware and writes an SBOM.

**Limits:** `assess` doesn't attack the running application. It can't tell whether an attack works in production or which protections are active there; [`verify`](#test-the-findings-in-the-running-application) can test that for some findings. It also doesn't replace a full secret scan.

## Quick start

You need Python 3.12 or later, Git, and [pipx](https://pipx.pypa.io/stable/).

### Install

```sh
pipx install git+https://github.com/appsec-foundry/appsec-analyzer.git@main
```

> [!NOTE]
> This page describes the development version. Until 0.3.0 is released, `verify`, the short form without `assess`, and the Verifier's installation need `@dev` in place of `@main`.

If pipx picks an older Python, add `--python python3.12`. To install local changes over the release, run `pipx install --force .` from the Analyzer checkout.

### Try it without a model

Run either command from your project root.

```sh
# List unverified scanner hits
appsec-analyzer scan-sources --repo .

# Show the security score and which checks applied
appsec-analyzer score .
```

The commands use different sets of fixed rules. [`score`](docs/security-score.md) returns a number from 0 to 100, or `undetermined` if too few checks apply.

### Run a full assessment

This example uses [OWASP Juice Shop](https://github.com/juice-shop/juice-shop), an intentionally vulnerable application. Install the Claude CLI and sign in, or choose [another provider](#model-provider).

> [!IMPORTANT]
> `assess` sends source excerpts and project context to your model provider. Check [data use](#security-and-data-use) before analyzing private code. [Our run](#cost-limits) cost about USD 15 with API billing.

```sh
appsec-analyzer assess --repo https://github.com/juice-shop/juice-shop.git \
  --profile claude --standard --output ~/assessments/juice-shop
```

Open `~/assessments/juice-shop/appsec-assessment.html` in your browser.

For your own project, the path or Git URL is enough:

```sh
appsec-analyzer /path/to/project
```

This is short for `appsec-analyzer assess --repo /path/to/project`, takes the same options and asks for the depth. To assess several repositories as one application, use `assess` with `--repo` once per path or URL. Results go to a private directory in your user data unless you name one with `--output`; choose it outside the source tree.

To [resume an interrupted run](docs/security-assessment.md#output-and-continuation), repeat the command with `--resume`.

### Review the findings with an assistant (optional)

Install and sign in to Claude Code or Codex. The assistant uses its own account and usage limits.

```sh
appsec-analyzer review ~/assessments/juice-shop
```

[Choose an assistant or preview what it receives](docs/security-assessment.md#review-an-assessment-with-ai).

## Reports and exports

For Critical and High findings, open `README.md` in the output directory. The HTML report works offline. You'll also find a Markdown copy and the underlying YAML model linking findings to components, data flows, and controls.

<a href="docs/images/figure1b-example.svg">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/figure1b-example-crop-dark.svg">
  <img src="docs/images/figure1b-example-crop.svg" alt="Detail of the build pipeline and supply-chain attack paths in the Juice Shop assessment">
</picture>
</a>

*OWASP Juice Shop · [Full diagram of the build pipeline and supply chain](docs/images/figure1b-example.svg)*

Add `--sarif` to `assess` for code scanning tools. [`export`](docs/security-assessment.md#exports-and-compatibility) writes HTML, YAML, PDF, or [individual SVG diagrams](docs/security-assessment.md#export-individual-svg-diagrams) from saved results without model calls. `--pentest-guide` adds a [guide for penetration testers](docs/security-assessment.md#guide-for-penetration-testers) that shows what the code left open and how to test it.

## Test the findings in the running application

[AppSec Verifier](verifier/README.md) takes the findings from the code and tests them in the running application, as far as they can be tested there. Unlike a web scanner, it sends [only the requests a finding needs](verifier/README.md#how-it-works). A language model plans the requests for each finding. A finding counts as verified only when the Verifier's own code finds the proof in the responses.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="verifier/docs/images/code-based-testing-dark.svg">
  <img src="verifier/docs/images/code-based-testing.svg" alt="Three findings from the code through the runtime test to their rating. SQL injection in product search: a single quote causes a database error, two quotes do not, so it is verified. User list without a role check: a customer gets all users, but no admin account was given to compare, so it stays confirmed in code. Passwords hashed with MD5: no runtime test, so it is not tested" width="100%">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="verifier/docs/images/console-dark.png">
  <img src="verifier/docs/images/console.png" alt="Console output for three OWASP Juice Shop findings: a SQL injection and an unprotected key file are verified, a missing role check stays confirmed in code because the runtime test gave no result">
</picture>

*Three findings in OWASP Juice Shop · [Report with runtime results](https://appsec-foundry.github.io/appsec-analyzer-examples/juice-shop/appsec-assessment-juice-shop-standard.annotated.html)*

Install the Verifier and start the application. `assess` then offers to test its findings when it finishes. To start it yourself, name the assessment and the address of the running application:

```sh
pipx install "git+https://github.com/appsec-foundry/appsec-analyzer.git@main#subdirectory=verifier"

appsec-analyzer verify ~/assessments/juice-shop/appsec-assessment.yaml \
  --url http://localhost:3000
```

It can test cross-site scripting, access control, injection, path traversal, open redirects, SSRF, and session cookies. Each needs [its own proof](verifier/README.md#what-it-verifies), and some need preparation, such as two test accounts.

> [!IMPORTANT]
> The Verifier sends attack requests. Test only applications you are authorized to test. It starts after you confirm, contacts only the address you name, and asks before any request that could change data. Findings and responses of the application go to your model provider.

| To | Read |
| --- | --- |
| Run a complete example with Juice Shop | [Verifier quick start](verifier/README.md#quick-start) |
| Set up test accounts and a scope file | [Scope and test accounts](verifier/README.md#scope-and-test-accounts) |
| Know what the Verifier sends and what limits it | [Safety](verifier/README.md#safety) |
| Understand the results | [Verdicts](verifier/README.md#verdicts) |
| Look up commands and options | [Verifier command guide](verifier/docs/cli.md) |
| See how a finding is tested | [How verification works](verifier/docs/how-verification-works.md) |

## Security and data use

Before sharing code, check your organization's rules and your provider's terms. Analyzer masks known credentials and common secret patterns. It skips model calls if it can't check the input. Unusual secret formats can still get through.

Keep credentials out of repositories and Git URLs. Treat [reports, logs, and intermediate files](SECURITY.md#local-storage-and-sharing) as sensitive.

If you can't send code to a model, use `scan-sources` or `score` on a local checkout. Git URLs require network access.

## Assessment options

We recommend [`--standard`](docs/profiles.md#what-each-depth-does) for a first assessment.

### Cost limits

In October 2026, we ran [one assessment per depth](docs/model-selection.md#choosing-a-depth) on Juice Shop (about 820 source files) with Claude API billing. Cost and duration vary by project and model.

| Depth | What it checks | Default budget | Approx. cost | Time |
| --- | --- | ---: | ---: | ---: |
| `--quick` | Static scans and STRIDE review of selected files | USD 12 | USD 8 | 22 min |
| `--standard` | Adds targeted checks for access control, input validation, and [abuse cases](#abuse-cases) | USD 20 | USD 15 | 41 min |
| `--thorough` | Reviews more files and adds data protection checks | USD 40 | USD 40 | 96 min |

We resumed the `--thorough` run after an interruption. Its time includes earlier attempts.

Use `--budget USD` to change the limit. In an interactive terminal, Analyzer may ask to raise it before skipping checks. With a Claude subscription, Analyzer counts usage at API prices.

### Model provider

`assess` uses your `default` scan profile if you have one. Otherwise it uses `claude`. Choose another with `--profile`.

| Profile | What you need |
| --- | --- |
| `claude` | Claude CLI with a working login or [API credentials](docs/configuration.md#provider-access) |
| `codex` | OpenAI API key |
| `codex-cli` | [Codex CLI with a ChatGPT plan](docs/profiles.md#use-your-chatgpt-plan-with-codex-cli) |
| `copilot-cli` | [GitHub Copilot CLI](docs/profiles.md#use-github-copilot-cli) |
| `lite` or `bedrock` | [LiteLLM gateway or Amazon Bedrock configuration](docs/providers.md) |

All [profiles](docs/profiles.md) except `claude` are experimental. The `codex-cli` and `copilot-cli` profiles use a call limit (`--max-calls`, 1,000 by default) in place of a dollar budget.

### Abuse cases

An abuse case describes how someone might break a business rule, such as redeeming a single-use coupon twice.

List cases with `appsec-analyzer abuse-cases --repo .`. For a single repository, pass [your own cases](docs/security-assessment.md#custom-abuse-cases) to `assess` with `--abuse-case-file review/abuse-cases.yaml`. Paths are relative to the repository root.

## Commands

Run `appsec-analyzer --help` for the full list or `appsec-analyzer assess --help` for assessment options. A path or Git URL in place of a command starts `assess`.

| Task | Command | Model use |
| --- | --- | --- |
| Assess a [whole application](docs/security-assessment.md) | `assess` | Yes |
| Test the findings in the [running application](docs/security-assessment.md#test-the-findings-in-the-running-application) | `verify` | Yes, by the Verifier |
| Discuss a saved report | `review` | Your assistant |
| Get a score or inspect raw hits | `score`, `scan-sources` | None |
| Inspect project size, languages, and layout | `repo-profile` | None |
| Check [repository access and provider setup](docs/security-assessment.md#preflight-checks) | `preflight` | Only with `--test-model` |
| Ask a [security question about a design or change](docs/threat-analyst.md) | `analyze-threats` | Claude CLI |
| Review [authentication and authorization](docs/authnz-review.md) | `authnz-review` | Claude CLI |
| Check code against a [requirements catalog](docs/security-requirements-audit-skill.md) | `audit-requirements` | Claude CLI |
| Inspect [GitHub or GitLab settings](docs/platform-security-settings.md) | `platform-settings` | None |
| Follow or stop a run | `status`, `progress`, `stop` | None |
| Inspect or export saved results | `results`, `query`, `export` | None |

<a id="check-https-https-settings-of-a-deployment"></a>

### Check a deployment with `check-https`

Use your deployment URL to check TLS, the certificate, security headers, and cookie attributes.

```sh
appsec-analyzer check-https --base-url https://app.example.com/login
```

The check sends one anonymous GET without a model call. It follows no redirects and reads no response body. Even a 404 or 5xx response gives exit code 0. Add `--base-url URL` to `assess` to [include the result in your report](docs/security-assessment.md#check-the-deployments-https-settings).

### Version

`appsec-analyzer --version` shows the release or development commit. Run `appsec-analyzer update` to update a pipx installation from its original source. The Verifier has its own `appsec-verifier update`.

## Documentation

- [Security assessment](docs/security-assessment.md)
- [AppSec Verifier](verifier/README.md)
- [Run assessments in CI](docs/headless-mode.md)
- [Docker and OpenShift](docs/container.md)
- [Configuration](docs/configuration.md) and [organization profiles](docs/org-profiles.md)
- [All guides and maintainer references](docs/README.md)

## Report a problem

AppSec Analyzer is in alpha, and reports of failed runs help improve it. When a run stops because of a possible defect, the message links here. Fill in the [Run failed form](https://github.com/appsec-foundry/appsec-analyzer/issues/new?template=run-failure.yml) with:

- the Analyzer version, the command and the complete error message
- for a public repository, its URL and commit, which are usually enough to repeat the run

Issues are public. Replace private paths, host names and repository names, and leave out credentials, source code, findings, reports and `failed-jobs.json`. Findings can describe an unpatched vulnerability, even in a public repository. Keep the output directory in case a maintainer asks for details. Analyzer sends nothing by itself.

For a failed Verifier run, see [its instructions](verifier/README.md#report-a-problem). For ideas and questions, open a [blank issue](https://github.com/appsec-foundry/appsec-analyzer/issues/new). Report vulnerabilities in Analyzer itself [privately](SECURITY.md#version-and-reporting).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup and tests; the Verifier has [its own](verifier/CONTRIBUTING.md). The [product requirements](requirements.md) describe intended behavior. Read [AGENTS.md](AGENTS.md) before changing runtime behavior or report contracts.

AppSec Analyzer grew out of [AppSec Advisor](https://github.com/appsec-foundry/appsec-advisor) for Claude Code and is distributed under the [Apache 2.0 license](LICENSE).
