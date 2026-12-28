# AppSec Verifier

[![Version](https://img.shields.io/badge/version-0.1.1.dev0-orange.svg)](appsec_verifier/version_info.py)
[![Status](https://img.shields.io/badge/status-alpha-orange.svg)](#limitations)
[![Python](https://img.shields.io/badge/python-3.12%2B-blue.svg)](setup.py)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

> [!NOTE]
> **Alpha.** Early version under active development. Feedback from real projects is welcome.

AppSec Verifier checks which findings of an AppSec Analyzer assessment can be reproduced in a running application you are authorised to test. For each finding, a language model, the test agent, plans the requests, and the Verifier sends them within your scope and limits. It confirms a finding only when its own checks find the proof the weakness requires; the agent's verdict alone does not count. The Verifier does not look for new weaknesses and stops once it has the proof.

> [!IMPORTANT]
> **You need an assessment from [AppSec Analyzer](https://github.com/appsec-foundry/appsec-analyzer) first.** The Analyzer looks for weaknesses in the source code and writes them to `appsec-assessment.yaml`, the file the Verifier reads.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/console-sqli-dark.png">
  <img src="docs/images/console-sqli.png" alt="Console output of a run against OWASP Juice Shop: the test agent works through a SQL injection finding, the proof check passes and the finding is confirmed" width="100%">
</picture>

## Quick start

Verification has two stages: the Analyzer assesses the source code, then the Verifier tests the findings in the running application. This example does both for [OWASP Juice Shop](https://github.com/juice-shop/juice-shop) on your machine. You need Python 3.12+, [pipx](https://pipx.pypa.io/stable/), Docker, and a signed-in Claude CLI (`claude`).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/analyzer-verifier-dark.svg">
  <img src="docs/images/analyzer-verifier.svg" alt="Diagram of the two stages: AppSec Analyzer reads the source code and writes appsec-assessment.yaml; AppSec Verifier reads that file, sends requests within scope to the running application and writes the verification report; with --annotate it adds its results to the Analyzer's report" width="100%">
</picture>

1. **Create the assessment** with the [AppSec Analyzer quick start](https://github.com/appsec-foundry/appsec-analyzer#quick-start). It writes `~/assessments/juice-shop/appsec-assessment.yaml`.

2. **Install the Verifier** from GitHub. XSS findings also need the [proof browser](#install).

   ```sh
   pipx install git+https://github.com/appsec-foundry/appsec-verifier.git@main
   ```

3. **Start Juice Shop**, reachable only from your machine:

   ```sh
   docker run --rm -p 127.0.0.1:3000:3000 bkimminich/juice-shop
   ```

4. **Verify the findings** in the running application. The two accounts are Juice Shop customers for the access-control tests. The Verifier asks for their passwords, which Juice Shop lists in `data/static/users.yml`:

   ```sh
   appsec-verifier ~/assessments/juice-shop/appsec-assessment.yaml \
     --url http://localhost:3000 \
     --account jim@juice-sh.op \
     --account bender@juice-sh.op
   ```

   Two options are worth adding: `--source` with a checkout of the Juice Shop source code, which the agent reads to plan its tests, for example to find a request the assessment does not name, and `--annotate` for the annotated report of step 5.

   The run lists the findings it can test, asks a few questions and starts after you confirm. It sends only reading requests and asks before a write ([Safety](#safety)). For your own application, see [Scope and test accounts](#scope-and-test-accounts).

5. **Read the results.** The run ends with the path of `verification.html` (and `verification.md` next to it), with verdict, evidence and proof of concept per finding ([example](examples/juice-shop/result/verification.md)). With `--annotate` it also writes `appsec-assessment.annotated.html` and `.md`, copies of the Analyzer's report with runtime status on every finding, rating changes and expandable evidence ([example](examples/juice-shop/result/security-assessment.annotated.md)).

To update the Verifier later, run `appsec-verifier update`.

> [!NOTE]
> With API billing, the Verifier asks before a run exceeds USD 10. The [example run](examples/juice-shop/result/console.log.md) tested 8 findings in 12 minutes for USD 4.11.

## What it verifies

A finding is confirmed only with the proof the table lists for its weakness. Input that merely comes back in the answer, a page that only looks like the expected one, or a slow response does not count on its own. If the assessment does not name the exact request, the agent looks for it in the source code or in the target's forms and links ([test planning](docs/specification.md#test-planning-by-the-agent-ver-043)). [How verification works](docs/how-verification-works.md) shows the whole process for one finding.

| Weakness | Confirmed when |
| --- | --- |
| Cross-site scripting | a marker script runs in the proof browser |
| Access control: IDOR, missing authorisation or authentication, exposed data or files | another account, or a request without login, gets access that a declared or assumed rule forbids |
| SQL, NoSQL and LDAP injection | true and false conditions from the Verifier change the response, an injected marker comes back (SQL), or broken syntax causes a database error (SQL, NoSQL) |
| Command, code, template and XPath injection | the target returns the result of a calculation from the Verifier, broken syntax causes an engine error (not for commands), or the target calls the Verifier's callback listener (code, template); code that is evaluated but returns nothing counts as shown without exploit when unknown names fail and built-in names do not |
| Path traversal | the target returns the scope's marker file, or a file from an uploaded ZIP can be read outside its unpack directory |
| Open redirect | the target redirects to a random `.invalid` host |
| SSRF | the target calls the listener |
| Session cookie without Secure, HttpOnly or SameSite | the attribute is missing in repeated responses; SameSite counts only as Lax or Strict |

The target must be able to reach the listener, which starts by itself for a `localhost` target; the marker file is set in the scope file. `preflight` shows what a run still lacks. Exact rules: [Proof per class](docs/specification.md#proof-per-class-ver-009-to-ver-013); CWEs per class: [`data/verifiable-cwes.yaml`](data/verifiable-cwes.yaml).

Evidence images show the recorded requests and responses and mark what the proof rests on. In this SQL injection in Juice Shop, a single quote in the search parameter `q` causes a database error and two quotes do not:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/evidence-sqli-dark.png">
  <img src="docs/images/evidence-sqli.png" alt="Evidence image of a SQL injection in OWASP Juice Shop: q=apple' gets status 500 with an SQLITE_ERROR, q=apple'' gets 200 with an empty result" width="100%">
</picture>

For a reflected XSS in DVWA, the proof browser's screenshot shows the dialog the injected script opened, drawn in because screenshots do not show browser dialogs. The evidence image below it shows the request with the script in `name` and the response that contains it unescaped.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/screenshot-xss-dark.png">
  <img src="docs/images/screenshot-xss.png" alt="Screenshot of a reflected XSS in DVWA: the dialog shows the marker the injected script assembled at runtime, and the element holding the payload is framed" width="100%">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/evidence-xss-dark.png">
  <img src="docs/images/evidence-xss.png" alt="Evidence image of a reflected XSS in DVWA: the GET request carries a script in name, the response contains it unescaped, and the script ran in the proof browser" width="100%">
</picture>

Each finding gets one of these verdicts, shown by whether the weakness is verified. A negative verdict applies only to the requests that were tested: not verified does not mean the weakness is absent.

| Verdict | Shown as | Meaning |
| --- | --- | --- |
| `confirmed` | verified (red) | The weakness was reproduced and the proof checked. |
| `shown-without-exploit` | verified without exploit (red) | The target showed the weakness without an exploit, for example evaluated code whose result never returns. The proof was checked; it is not a confirmation and leaves the rating as it was. |
| `not-reproducible` | not verified: not reproduced (grey) | Tested, but the weakness did not show. |
| `blocked-by-control` | not verified: blocked by a control (grey) | A protection the static analysis could not see stopped the attack. |
| `inconclusive` | undecided (yellow), undecided · supporting evidence (orange), confirmed in code (blue), weakness only (grey) or contradicted in code (purple) | The test gave no result. Blue marks a finding whose exploitability the static analysis confirmed. Grey marks one whose weakness the static analysis showed without a self-standing exploit, its exploitability still open. Purple marks one the Analyzer's code review speaks against, which does not mean the weakness is absent. Orange highlights a cross-account read worth reviewing. Whether both accounts were entitled to read the record remains open. |
| `not-attempted` | not tested | Not testable against a running system (such as a hard-coded secret), contradicted by the Analyzer's code review, or not reached because of a limit or an interruption. |

## Safety

`verify` sends attack requests to a running system. These rules are enforced in the Verifier's code, not by the model:

- Requests go only to the scope, during its test period, never to cloud metadata addresses, and only after you confirm the test plan. Requests, rate, model calls, cost and run time are limited for the whole run ([defaults](data/limits.yaml)), also while it tests up to four findings at the same time ([`--parallel`](docs/cli.md#limits)).
- Only GET, HEAD and OPTIONS, unless you allow writes with `--allow-intrusive` or your yes; never DELETE. Created records stay on the target, so allow writes only on an instance you can reset.
- The Verifier uses test credentials for sign-in and target requests and masks them in model prompts, logs and reports. It also masks recognizable secrets in source files and target responses before sending excerpts to a model.
- One model call plans the run before the first test (off with `--no-plan`). It reads the findings to test and the roles of the test identities, no source files or credentials.
- The agent has no shell and writes no files. It sees the target's responses, the requests with which an earlier run confirmed a finding against the same target (off with `--no-earlier-hints`) and, with `--source`, its source code, so target data reaches the model.

## Scope and test accounts

Without a scope file the Verifier tests only the scheme, host and port of the target URL, read-only. A scope file allows more, such as several hosts, private networks or a proxy, and records the test period and who is responsible. The guided run uses a `scope.yaml` next to the assessment or in the working directory; `--scope` points to a different one.

```yaml
# scope.yaml
schema_version: 1
base_url: http://localhost:3000
window: {from: "2026-11-01T00:00:00Z", until: "2026-11-30T23:59:59Z"}
owner: {name: Your Name}
```

For an HTML login form or a JSON login that returns a token, `--account` is enough, as in the quick start; the Verifier finds the login in the assessment or on the target, unless `--login-url` names it. For single sign-on, a login in several steps or a second factor, `--browser-login` opens a Chrome window at the target where you sign in yourself. Other logins, such as bearer tokens, basic authentication, OIDC, headers copied from the browser or a login program, go into an `identities.yaml`, which names environment variables instead of holding the passwords.

Details: [scope file](docs/cli.md#scope-file), [identities file](docs/cli.md#identities-file), [accounts on the command line](docs/cli.md#test-accounts-on-the-command-line), [sign-in in a browser](docs/cli.md#sign-in-in-a-browser). Examples: [`juice-shop/`](examples/juice-shop/) (local target, form login), [`sso-proxy/`](examples/sso-proxy/) (target behind a company proxy, SSO sign-in in the browser), [`login-program/`](examples/login-program/) (form with a CSRF token).

## Model profiles

Choose the model with `--profile`, as in AppSec Analyzer.

| Profile | Uses | Limited by |
| --- | --- | --- |
| `claude` (default) | Claude CLI with its login, `ANTHROPIC_API_KEY`, or the variable `--claude-token-env` names; `claude-sonnet-5` at effort `low` unless `--model` and `--effort` choose others | cost, calls, time |
| `codex-cli` | Codex CLI 0.163.0 or later with a ChatGPT login | calls, time |
| `copilot-cli` | GitHub Copilot CLI 1.0.101 with its login; any model of your Copilot plan via `--model`, such as Moonshot's `kimi-k3` | calls, time |
| `codex` | OpenAI API with `OPENAI_API_KEY` | cost, calls, time |
| `anthropic-api` | Anthropic API with `ANTHROPIC_API_KEY`, no CLI needed | cost, calls, time |
| `kimi` | Moonshot AI's Kimi API with `MOONSHOT_API_KEY` (`MOONSHOT_REGION=cn` for the China endpoint), no CLI needed; every listed Kimi model via `--model`, others with their prices in a file named by `KIMI_MODEL_CATALOG` | cost, calls, time |

The CLIs run without tools, MCP servers, settings or session history; using a subscription is subject to the provider's terms. With API billing the console shows the model costs, with a Claude subscription `--show-costs` shows them at API prices ([costs](docs/cli.md#model-and-costs)).

## Commands

| Command | Does |
| --- | --- |
| `appsec-verifier ASSESSMENT` | Guided run: asks for the settings, then runs `verify`. |
| `verify` | Tests the selected findings against the target. |
| `preflight` | Checks assessment, scope, target, logins and model, and shows which findings a run can test; tests no finding. `--offline` contacts nothing. |
| `scope` | Validates a scope file and shows whether a URL is inside it. Offline. |
| `export` | Converts a `verification.yaml` into a file for AppSec Analyzer. The Analyzer does not read this file. |
| `analyze-run DIRECTORY` | Summarizes one saved run offline, including coverage, readiness, verdicts and time spent. |
| `runs` | Lists earlier runs written without `--output` and removes the ones you name or older ones after you confirm. |
| `update` | Updates a pipx installation after you confirm. |

Select findings with `--category` (for example `xss`, `idor`, `sqli`), `--severity`, `--min-severity` or `--only <id>`. Severity filters apply exactly, including to quick findings ([details](docs/cli.md#choosing-findings)). The plan shows readiness and the average time available per finding, and [console output](docs/cli.md#console-output) shows the estimated time to finish separately from the remaining time budget. Compact progress shows each finding once with severity, confidence and time including reviews. Results group findings by verdict and count untested findings by reason. Use `--verbose` for detailed progress and results or `--quiet` for the summary. The [command guide](docs/cli.md) explains the options, and `appsec-verifier <command> --help` lists all of them.

### Run without questions (CI)

The guided run prints the matching `verify` command before it asks for confirmation. With `--non-interactive`, or without a terminal, nothing is asked: `--yes` gives the confirmation and `--profile` is required. Run `preflight` with the same files first to check them.

```sh
appsec-verifier verify --non-interactive --yes --profile claude \
  --assessment ./out/appsec-assessment.yaml \
  --scope ./scope.yaml --identities ./identities.yaml \
  --min-severity high --cost-limit 5 --output ./verification
```

## Output

`verify` writes to `--output` or, without it, to a new private directory for each run, e.g. `~/.local/share/appsec-verifier/runs/<project>/<start time>/` on Linux ([details](docs/cli.md#files-a-run-writes)):

- `verification.html`: the report for reading, in the style of the Analyzer's HTML report; `verification.md` holds the same as Markdown. The summary shows coverage by category, verified findings by severity and links to findings with open technical or evidence reviews. For each finding the report gives the verdict, the confidence, the evidence and a proof of concept: the requests the verdict rests on as raw HTTP and, for UI findings, a screenshot of the exploit or its effect; a verified finding also shows its evidence images.
- `verification.yaml`: the same results as data ([schema](schemas/verification.schema.yaml)).
- `agent-log.jsonl`: every step of the agent, refused steps included.
- `failed-findings.json`, only when the test of a finding or the run failed: its model calls and the error.
- `evidence/`: the recorded requests and responses of each finding (`<finding>-poc.har`), the screenshots and the evidence images. They can show target data, so check them before sharing.
- `console.log`, with `--console-log`: what the run printed ([console output](docs/cli.md#console-output)).
- `README.md`: a guide to the files of the run, which one to read first and which to check before sharing. A `README.md` of the directory's own stays, and the run then writes no guide.

Ctrl-C stops the run and still writes the report. `--resume` continues a run that did not finish. `--annotate` also writes copies of the assessment and its HTML and Markdown reports showing the Analyzer's verification context, the available request sources and each tested finding's verdict, rating and proof of concept.

## Install

```sh
pipx install git+https://github.com/appsec-foundry/appsec-verifier.git@main
# proof browser, needed for XSS
pipx inject appsec-verifier playwright==1.64.1
# only for --profile anthropic-api
pipx inject appsec-verifier 'anthropic>=0.87,<1'
```

If pipx reports that the package requires a different Python, pipx is using an older interpreter; pass a newer one, for example `pipx install --python python3.12 git+https://github.com/appsec-foundry/appsec-verifier.git@main`.

The proof browser uses the installed Google Chrome and starts it without network access, which needs Linux with `unshare` (util-linux) and unprivileged user namespaces. Elsewhere XSS findings cannot be confirmed. For the CLI profiles, install the CLI and log in (`claude`, `codex login`, `copilot login`).

`main` carries the releases ([changelog](CHANGELOG.md)), `dev` the development version; `appsec-verifier update` follows the branch you installed. In a checkout, `make install` replaces your pipx installation with the latest `main` from GitHub, `make install-dev` with the latest `dev`, using Python 3.12. Neither installs the checkout itself.

`pipx install` and `appsec-verifier update` take the newest dependency versions allowed ([details](docs/cli.md#update)). To install from a checkout with every package pinned and hash-checked in [`requirements.lock`](requirements.lock), including the proof browser and the `anthropic` SDK:

```sh
python3 -m venv .venv
.venv/bin/pip install --require-hashes -r requirements.lock
.venv/bin/pip install --no-deps --no-build-isolation .
```

The [Dockerfile](Dockerfile) builds an image that runs a single Verifier command. It includes the API profiles and the Claude CLI, but not the proof browser; see [Run the Verifier in a container](docs/container.md).

## Limitations

- A confirmed finding shows that the tested step works, not that a complete attack chain does.
- Live runs, the proof browser included, have been made only against local instances of OWASP Juice Shop and DVWA with the `claude` profile. The `codex-cli` and `copilot-cli` profiles have been tested only with simulated answers.
- Boolean injection checks need a response field or page text that differs between the true and the false condition. On very large pages such findings can stay inconclusive.
- Custom request headers and browser interactions such as clicks are not supported; findings that need them are shown as untestable.
- An OIDC sign-in from an identities file works when the application's API accepts the identity provider's token; `--browser-login` also covers applications that keep their own session cookie after SSO, but needs a display and a terminal. Copied sessions are not renewed during a run.

## Report a problem

Reports of failed runs help improve the Verifier. When a run stops or a test fails because of a possible defect, the message links here. Fill in the [Run failed form](https://github.com/appsec-foundry/appsec-verifier/issues/new?template=run-failure.yml) with:

- the Verifier version, the command and the complete error message
- for an open-source application, its version and how you started it, which is usually enough to repeat the run

Issues are public. Replace private paths, host names and account names, and leave out credentials, findings, reports, recorded requests and `failed-findings.json`. Findings can describe an unpatched vulnerability, even in an open-source application. Keep the output directory in case a maintainer asks for details. The Verifier sends no report by itself.

For ideas and questions, open a [blank issue](https://github.com/appsec-foundry/appsec-verifier/issues/new). Report vulnerabilities in the Verifier itself [privately](SECURITY.md).

## Development

How to contribute: [`CONTRIBUTING.md`](CONTRIBUTING.md). Setup, checks and repository layout: [`AGENTS.md`](AGENTS.md). Requirements and their VER-IDs: [`requirements.md`](requirements.md).

## License

AppSec Verifier is distributed under the [Apache 2.0 license](LICENSE).
