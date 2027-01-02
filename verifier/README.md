# AppSec Verifier

[![Version](https://img.shields.io/badge/version-0.1.3.dev0-orange.svg)](appsec_verifier/version_info.py)
[![Status](https://img.shields.io/badge/status-alpha-orange.svg)](#limitations)
[![Python](https://img.shields.io/badge/python-3.12%2B-blue.svg)](setup.py)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

AppSec Verifier tests whether the weaknesses [AppSec Analyzer](../README.md) found in your source code can be reproduced in the running application. For each finding, a language model plans the requests and the Verifier sends them. A finding counts as confirmed only when the Verifier's own code finds the proof in the responses.

> [!IMPORTANT]
> **You need an assessment from [AppSec Analyzer](../README.md) first.** The Verifier reads its `appsec-assessment.yaml` and does not look for further weaknesses. Test only applications you are authorised to test.

[Why start from the code?](#why-start-from-the-code) · [Quick start](#quick-start) · [What it verifies](#what-it-verifies) · [Safety](#safety) · [Commands](#commands) · [Example report](examples/juice-shop/result/verification.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/console-dark.png">
  <img src="docs/images/console.png" alt="Console output for three OWASP Juice Shop findings: a SQL injection and an unprotected key file are verified, a missing role check stays confirmed in code because the runtime test gave no result" width="100%">
</picture>

## Why start from the code?

A web scanner works outside-in: it explores the application and tries attacks on everything it discovers. That can trigger actions nobody intended, such as sent emails, test orders or changed data.

AppSec Verifier works inside-out. The Analyzer has read the code and says where a weakness is and why. The Verifier sends only the requests it needs to test that finding, and by default only reading ones.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/outside-vs-code-dark.svg">
  <img src="docs/images/outside-vs-code.svg" alt="Outside-in: a web scanner tries many requests on everything it discovers, which can send emails, create orders or change data, and it can miss a page. Inside-out: a finding at search.ts line 23 leads to targeted requests to the product search only; the Verifier only reads by default and writes only if you allow it" width="100%">
</picture>

In this [OWASP Juice Shop example](examples/juice-shop/result/verification.md#t-004), the Verifier sends `q=apple'` to the product search and gets a database error. With `q=apple''` it gets a normal answer. Only the broken syntax causes the error, so the input reaches the SQL query and the finding is *verified*.

| | Web scanner | Analyzer and Verifier |
| --- | --- | --- |
| Question | Is there a weakness here? | Does this weakness show in the running application? |
| Side effects | possible wherever it submits forms or calls an API | limited: writes need your permission, DELETE is never sent |
| Can miss | pages it does not discover | weaknesses the Analyzer did not find |

The Verifier still sends attack requests, so use a test system where you can and read the [safety rules](#safety). It does not replace a pentest: weaknesses missing from the assessment are not tested.

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/analyzer-verifier-dark.svg">
  <img src="docs/images/analyzer-verifier.svg" alt="Diagram of the two stages: AppSec Analyzer reads the source code and writes appsec-assessment.yaml; AppSec Verifier reads that file, sends requests within scope to the running application and writes the verification report; with --annotate it adds its results to the Analyzer's report" width="100%">
</picture>

1. **Plan.** The Verifier lists the findings it can test. It contacts the target only after you confirm.
2. **Test.** For each finding, the model proposes one step at a time, such as a request with a test value. The Verifier checks each step against your scope and limits before it runs it.
3. **Check the proof.** The Verifier decides from the recorded responses whether the weakness showed. The model's opinion alone is never enough.
4. **Report.** Each finding gets a verdict with its evidence and, if confirmed, the requests to repeat the test.

[How verification works](docs/how-verification-works.md) follows one finding through the whole process.

## Quick start

This example tests [OWASP Juice Shop](https://github.com/juice-shop/juice-shop), an intentionally vulnerable application, on your machine. You need Python 3.12 or later, [pipx](https://pipx.pypa.io/stable/), Docker, and the Claude CLI (`claude`), signed in.

1. **Create the assessment** with the [AppSec Analyzer quick start](../README.md#quick-start). It writes `~/assessments/juice-shop/appsec-assessment.yaml`.

2. **Install the Verifier.** Until 0.3.0 is released, use `@dev` in place of `@main`. XSS findings also need the [proof browser](#install).

   ```sh
   pipx install "git+https://github.com/appsec-foundry/appsec-analyzer.git@main#subdirectory=verifier"
   ```

3. **Start Juice Shop**, reachable only from your machine:

   ```sh
   docker run --rm -p 127.0.0.1:3000:3000 bkimminich/juice-shop
   ```

4. **Test the findings.** The two accounts are Juice Shop customers, needed for the access-control tests. The Verifier asks for their passwords, which Juice Shop lists in `data/static/users.yml`.

   ```sh
   appsec-verifier ~/assessments/juice-shop/appsec-assessment.yaml \
     --url http://localhost:3000 \
     --account jim@juice-sh.op \
     --account bender@juice-sh.op \
     --annotate
   ```

   `appsec-analyzer verify` with the same arguments does the same. Without an assessment, it proposes your latest one.

   The run shows its plan and starts after you confirm. It sends only reading requests and asks before any write.

5. **Open the report.** The run ends with the path of `verification.html`. With `--annotate` you also get a copy of the Analyzer's report that shows the result on every tested finding ([example](examples/juice-shop/result/security-assessment.annotated.md)).

If you have the application's source code, add `--source DIR`. The model can then look up requests the assessment does not name.

With API billing, the Verifier asks before a run costs more than USD 10. The [example run](examples/juice-shop/result/console.log.md) tested 8 findings in 12 minutes for USD 4.11.

## What it verifies

Each weakness needs its own proof. A slow response, or input that merely comes back in the answer, is not enough.

| Weakness | Confirmed when |
| --- | --- |
| Cross-site scripting (XSS) | a marker script runs in the proof browser |
| Access control: IDOR, missing authorisation or authentication, exposed data or files | another account, or a request without login, gets access it must not have |
| SQL, NoSQL and LDAP injection | the response follows true and false conditions the Verifier sends, an injected marker comes back (SQL), or only broken syntax causes a database error (SQL, NoSQL) |
| Command, code, template and XPath injection | the target returns the result of a calculation, only broken syntax causes an engine error (not for commands), or the target calls the Verifier's callback listener (code, template) |
| Path traversal | the target returns a marker file you placed there, or a file from an uploaded ZIP lands outside its directory |
| Open redirect | the target redirects to a random `.invalid` host |
| SSRF | the target calls the callback listener |
| Session cookie without Secure, HttpOnly or SameSite | the attribute is missing in repeated responses |

Some tests need preparation, such as a second account or a marker file in the scope file. `preflight` shows what is missing. The specification has the [exact proof rules](docs/specification.md#proof-per-class-ver-009-to-ver-013) and the [CWEs per class](data/verifiable-cwes.yaml).

The report shows the evidence as images. In this SQL injection in Juice Shop, one single quote in the search parameter `q` causes a database error and two quotes do not:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/evidence-sqli-dark.png">
  <img src="docs/images/evidence-sqli.png" alt="Evidence image of a SQL injection in OWASP Juice Shop: q=apple' gets status 500 with an SQLITE_ERROR, q=apple'' gets 200 with an empty result" width="100%">
</picture>

For this reflected XSS in DVWA, the report shows the dialog the injected script opened. The Verifier draws it in, because browser screenshots leave dialogs out.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/screenshot-xss-dark.png">
  <img src="docs/images/screenshot-xss.png" alt="Screenshot of a reflected XSS in DVWA: the dialog shows the marker the injected script assembled at runtime, and the element holding the payload is framed" width="100%">
</picture>

## Verdicts

| Shown as | Verdict in the data | Meaning |
| --- | --- | --- |
| verified | `confirmed` | The weakness was reproduced and the proof checked. |
| verified without exploit | `shown-without-exploit` | The target showed the weakness, but no exploit, for example evaluated code whose result never comes back. |
| not verified: not reproduced | `not-reproducible` | Tested, but the weakness did not show. |
| not verified: blocked by a control | `blocked-by-control` | A protection the code analysis could not see stopped the attack. |
| undecided | `inconclusive` | The test gave no clear result. |
| not tested | `not-attempted` | The finding cannot be tested at runtime, lacks something the test needs, is contradicted by the Analyzer's code review, or was not reached. |

*Not verified* applies only to the requests that were tested. The weakness can still exist.

When a test gives no clear result, the report shows what the Analyzer established in the code, if anything: *confirmed in code*, *weakness only* or *contradicted in code*. The command guide [explains these labels](docs/cli.md#what-the-results-mean).

## Safety

The Verifier sends attack requests to a running system. Its code enforces these rules, not the model:

- **Scope:** Requests go only to the hosts, ports and paths you allow, and only after you confirm. Cloud metadata addresses are always blocked.
- **Reading only:** The Verifier sends GET, HEAD and OPTIONS. Writes need `--allow-intrusive` or your yes during the run, and DELETE is never sent. Records it creates stay on the target, so allow writes only on an instance you can reset.
- **Limits:** Requests, request rate, model calls, cost and run time are capped for the whole run ([defaults](docs/cli.md#limits)).
- **Credentials:** Passwords and tokens are used only for signing in and for requests to the target. They are masked in model prompts, logs and reports.
- **Model access:** The model has no shell and writes no files.

> [!IMPORTANT]
> Findings, responses of the target and, with `--source`, source code excerpts go to your model provider. The Verifier masks secrets it recognises, but other target data can be included.

## Scope and test accounts

`--url` is enough for a first run: the Verifier then tests only that scheme, host and port, and only by reading. Use a [scope file](docs/cli.md#scope-file) for several hosts, private networks or a proxy, or to record the test period and who is responsible:

```yaml
# scope.yaml
schema_version: 1
base_url: http://localhost:3000
window: {from: "2026-11-01T00:00:00Z", until: "2026-11-30T23:59:59Z"}
owner: {name: Your Name}
```

The guided run finds a `scope.yaml` next to the assessment or in the working directory. Otherwise pass it with `--scope`.

Access-control findings usually need two test accounts. How you provide them depends on the login:

| Login | Use |
| --- | --- |
| HTML form, or JSON login that returns a token | [`--account USER`](docs/cli.md#test-accounts-on-the-command-line), once per account |
| Single sign-on, several steps or a second factor | [`--browser-login`](docs/cli.md#sign-in-in-a-browser): you sign in yourself in a Chrome window |
| Bearer token, basic authentication, OIDC, copied session or your own login program | [`--identities FILE`](docs/cli.md#identities-file): names the environment variables that hold the credentials |

Examples: [local target with form login](examples/juice-shop/), [company proxy with SSO](examples/sso-proxy/), [login program for a form with a CSRF token](examples/login-program/).

## Model profiles

Choose the model provider with `--profile`:

| Profile | What you need | Cost limit |
| --- | --- | --- |
| `claude` (default) | Claude CLI, signed in or with `ANTHROPIC_API_KEY` | yes |
| `anthropic-api` | `ANTHROPIC_API_KEY`, no CLI | yes |
| `codex` | `OPENAI_API_KEY` | yes |
| `kimi` | `MOONSHOT_API_KEY` | yes |
| `codex-cli` | Codex CLI 0.163.0 or later with a ChatGPT login | no, calls and time only |
| `copilot-cli` | GitHub Copilot CLI 1.0.101, signed in | no, calls and time only |

`--model` and `--effort` change the model and how much it reasons ([model and costs](docs/cli.md#model-and-costs)). If you use a subscription, check your provider's terms.

## Commands

| Command | Does |
| --- | --- |
| `appsec-verifier ASSESSMENT` | Guided run: asks for missing settings, then runs `verify`. Also as `appsec-analyzer verify ASSESSMENT`. |
| `verify` | Tests the selected findings. |
| `preflight` | Checks files, target, logins and model, and shows which findings can be tested. Tests none. |
| `scope` | Checks a scope file. |
| `analyze-run DIRECTORY` | Summarizes a saved run. |
| `runs` | Lists earlier runs and removes the ones you choose. |
| `export` | Converts the results into a file meant for AppSec Analyzer. The Analyzer does not read it. |
| `update` | Updates a pipx installation. |

Select findings with `--category` (such as `xss,idor,sqli`), `--min-severity`, `--severity` or `--only`. The [command guide](docs/cli.md) explains the options, and `appsec-verifier <command> --help` lists them all.

### Run without questions (CI)

`--non-interactive` turns off all questions, `--yes` gives the confirmation, and `--profile` is required. Run `preflight` with the same files first.

```sh
appsec-verifier verify --non-interactive --yes --profile claude \
  --assessment ./out/appsec-assessment.yaml \
  --scope ./scope.yaml --identities ./identities.yaml \
  --min-severity high --cost-limit 5 --output ./verification
```

## Output

Each run writes to its own private directory, on Linux under `~/.local/share/appsec-verifier/runs/`, or to the one you name with `--output`. The main files:

| File | Content |
| --- | --- |
| `verification.html`, `.md` | The report: verdict, evidence and proof of concept per finding |
| `verification.yaml` | The same results as data ([schema](schemas/verification.schema.yaml)) |
| `evidence/` | Recorded requests and responses (HAR), screenshots and evidence images |
| `appsec-assessment.annotated.html`, `.md`, `.yaml` | With `--annotate`: the Analyzer's report with the results added |

The `README.md` in the directory explains [all files](docs/cli.md#files-a-run-writes). They can show data of the tested application, so check them before you share them.

Ctrl-C stops a run and still writes the report. `--resume` continues it.

## Install

> [!NOTE]
> Until 0.3.0 is released, `main` does not contain the Verifier. Use `@dev` in place of `@main`.

```sh
pipx install "git+https://github.com/appsec-foundry/appsec-analyzer.git@main#subdirectory=verifier"
# proof browser, needed for XSS
pipx inject appsec-verifier playwright==1.64.1
# only for --profile anthropic-api
pipx inject appsec-verifier 'anthropic>=0.87,<1'
```

If pipx picks an older Python, add `--python python3.12`. Update later with `appsec-verifier update`.

The proof browser needs Google Chrome on Linux, with `unshare` (util-linux) and unprivileged user namespaces. On other systems XSS findings cannot be confirmed.

The Verifier is a program of its own in the AppSec Analyzer repository, and both are released together. `main` carries the releases ([changelog](CHANGELOG.md)), `dev` the development version. You can also [install with pinned dependencies](docs/cli.md#install-with-pinned-dependencies) or [run the Verifier in a container](docs/container.md), which has no proof browser.

## Limitations

- The Verifier is in alpha. Live runs have been made only against local instances of intentionally vulnerable applications, such as OWASP Juice Shop, DVWA, VAmPI, AspGoat and VulnerableSymfony, with the `claude` profile. `codex-cli` and `copilot-cli` have been tested only with simulated answers.
- A confirmed finding shows that the tested step works, not that a complete attack chain does.
- Findings that need browser interactions such as clicks cannot be tested.
- On very large pages, injection findings can stay undecided.
- Copied sessions are not renewed during a run.

## Report a problem

When a run stops because of a possible defect, the message links here. Fill in the [Run failed form](https://github.com/appsec-foundry/appsec-analyzer/issues/new?template=verifier-run-failure.yml) with:

- the Verifier version, the command and the complete error message
- for an open-source application, its version and how you started it

Issues are public. Replace private paths, host names and account names, and leave out credentials, findings, reports, recorded requests and `failed-findings.json`. Findings can describe an unpatched vulnerability, even in an open-source application. Keep the output directory in case a maintainer asks for details. The Verifier sends no report by itself.

For ideas and questions, open a [blank issue](https://github.com/appsec-foundry/appsec-analyzer/issues/new). Report vulnerabilities in the Verifier itself [privately](SECURITY.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Setup and checks are in [AGENTS.md](AGENTS.md), the role of each module in the [layout](docs/internal/layout.md), the product requirements in [requirements.md](requirements.md).

## License

AppSec Verifier is distributed under the [Apache 2.0 license](LICENSE).
