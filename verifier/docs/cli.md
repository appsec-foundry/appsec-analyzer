# AppSec Verifier: command guide

This guide explains how to run the Verifier: the commands, the options you are likely to need, the scope and identities files, and what a run produces. Installation and a first run against OWASP Juice Shop are in the [README](../README.md), and [How verification works](how-verification-works.md) explains how a verdict comes about. Every rule in full, rarely used options and edge cases included, is in the [specification](specification.md).

## Commands

| Command | What it does | What it contacts |
| --- | --- | --- |
| `appsec-verifier ASSESSMENT` | Guided run: asks for the settings it cannot work out itself, then runs `verify`. | target, model |
| `verify` | Tests the selected findings against the running application and writes a report. | target, model |
| `preflight` | Checks the files, the target, the logins and the model, and shows which findings a run can test. Tests no finding. | target, model provider; nothing with `--offline` |
| `check` | Shows which tests your machine is ready for and how to add what is missing. | nothing |
| `scope` | Checks a scope file and shows what lies inside it. | nothing |
| `export` | Converts the results into a file for AppSec Analyzer. | nothing |
| `analyze-run` | Summarizes a saved run. | nothing |
| `runs` | Lists earlier runs and removes the ones you choose. | nothing |
| `update` | Updates a pipx installation of the Verifier. | the install source |

If you also have AppSec Analyzer, `appsec-analyzer verify` starts the Verifier with the arguments you add: `appsec-analyzer verify ASSESSMENT` is the guided run, `appsec-analyzer verify preflight …` runs `preflight`, and options with `--assessment` go to `verify`. Without an assessment, it proposes the latest one in the Analyzer's default results directory.

Started as `appsec-analyzer verify`, the console and the help name that command instead of `appsec-verifier`. `appsec-verifier --help` lists the commands, and `appsec-verifier <command> --help` lists the options of one command with examples. Write options in full: an abbreviation such as `--show-cost` is an error that suggests the right option.

## Guided run

```sh
appsec-verifier ./appsec-assessment.yaml
```

The guided run reads the assessment, shows how many of its findings can be tested against a running application, and asks only for what it cannot work out itself: the target URL, an identities file when it finds one, whether write requests are allowed when the scope file permits them, and whether to replace a report already in the `--output` directory. A `scope.yaml` next to the assessment or in the working directory is used without a question, and the run then does not ask for the URL.

By default the run tests findings of severity high and above with the `claude` profile. If there are none, it offers the next lower severity. Every `verify` option works here too and skips its question, so `appsec-verifier ./appsec-assessment.yaml --url http://localhost:3000` asks only for the confirmation.

When access-control findings need test accounts and there is no identities file, the run offers to open a Chrome window at the application for each account after you confirm. You sign in there yourself, also through single sign-on or with a second factor, and press Enter in the terminal; see [Sign-in in a browser](#sign-in-in-a-browser). The run then adds `--browser-login` to the `verify` command it shows. Where no Chrome window can open, the run says why and offers instead to take a session from your browser: sign in to the application, open the developer tools, copy any request to the application in the Network tab with "Copy as cURL (bash)" and paste it at the prompt. The Verifier keeps only its cookie and authorization headers. A pasted session is not renewed, so the account's tests end when it expires.

Before it starts, the run shows its settings and the matching `verify` command, which you can reuse for a run without questions. Enter starts the run. Ctrl-C at any question stops it before anything is contacted.

## Verify findings

```sh
appsec-verifier verify --assessment ./appsec-assessment.yaml --scope ./scope.yaml \
  --identities ./identities.yaml --min-severity high --cost-limit 5 --output ./verification
```

Before it sends anything, `verify` checks the assessment, the scope, the identities and the model profile, and shows the test plan: the findings it will test, in order, with the requests the assessment names for each. Under `Not testable` it lists the findings this run cannot test and what they need, such as a second test account, `--allow-intrusive` or a marker file. These findings are reported as `not-attempted`; `--test-all` tests them anyway. Under `Contradicted in code` it lists the findings that the Analyzer's code review speaks against. They are not tested either, although the weakness may still exist; `--test-all` tests all of them, `--only ID` the ones you name. `--dry-run` shows the plan and stops without contacting anything.

After you confirm, the Verifier checks that the target answers, that every test account can sign in and that the model responds. Then the model plans the run, and the Verifier tests the findings, up to four at the same time, and writes the report.

### Target and scope

`--url` names the target. Without a scope file the Verifier contacts only that URL's scheme, host and port, and sends only reading requests. A [scope file](#scope-file) given with `--scope` can allow more, such as several hosts, a private network or a proxy, and records the test period and who is responsible. With a scope file `--url` is optional and must lie inside the scope.

`--source DIR` lets the test agent read a checkout of the application's source code. The agent uses it to find the exact request of a finding when the assessment does not name it. For an assessment of several repositories, give the directory that holds each checkout under the repository name the Analyzer's report shows, for example `orders-api/` and `user-service/`. It never reads `.env` files, keys, credential stores or `.git/`.

### Test accounts

Many findings need signed-in accounts, and an access-control finding usually needs two. Use accounts made for the test, because the Verifier acts with their rights.

- `--account USER` names an account by its user name. Repeat it for a second account. Two accounts let the Verifier show without `--allow-intrusive` that one reads the other's record where the record names its account's user name, such as a user profile, or where the list of its collection, such as `GET /api/orders` for `/api/orders/:id`, shows each account only its own records; the second way also works with accounts from an identities file. See [Test accounts on the command line](#test-accounts-on-the-command-line).
- `--admin-account USER` names a privileged account. It only reads, also with `--allow-intrusive`.
- `--browser-login` opens a Chrome window at the target for each account after you confirm, where you sign in yourself, for single sign-on, logins in several steps or a second factor. See [Sign-in in a browser](#sign-in-in-a-browser).
- `--identities FILE` takes the accounts from an [identities file](#identities-file), which covers every other kind of login.

The model never sees a password. It knows the accounts only by role names such as `account-1`.

### Choosing findings

Without a selection, `verify` tests every finding that can be tested against a running application.

| Option | Selects |
| --- | --- |
| `--category LIST` | classes or techniques, e.g. `xss,idor,sqli`; `quick` selects XSS and SQL or NoSQL injection findings with a reading request, which are cheap to confirm |
| `--severity LIST` | exact severities, e.g. `critical,high` |
| `--min-severity LEVEL` | a severity and everything above it: `low`, `medium`, `high` or `critical` |
| `--only IDS` | specific findings, e.g. `T-003,T-009`; ignores the other options |

Options combine, so `--category xss --min-severity high` tests the XSS findings of severity high and critical. `--cwe` and `--class` select by CWE or weakness class.

The run tests the `quick` findings first, then the others, most severe first. Each finding is tested once before the further variants or code locations of any finding follow. A finding the assessment describes with several variants, that is several requests for the same weakness, stops once one variant confirms it. A finding that groups several code locations is tested at each of them: it counts as confirmed with the first confirmed location, and its other locations follow as far as the limits allow. Set a higher `--max-duration` when you want a result for each location.

### Model and costs

`--profile` chooses the model that plans the tests: `claude` (the default), `codex-cli`, `copilot-cli`, `codex`, `anthropic-api` or `kimi`. The [README](../README.md#model-profiles) lists what each one needs. `--model` chooses another model of the same profile, and `--effort` how much the model of an agent CLI profile reasons per step (`low`, `medium`, `high`; with `claude` also `xhigh` and `max`): a lower effort answers faster and costs less. Without these options `claude` uses `claude-sonnet-5` at `low`, `codex-cli` and `copilot-cli` use `medium`. A finding that stays `inconclusive` may get further with `--effort high`: re-run it with `--only`. It costs about twice as much and takes about two and a half times as long. If your Claude token is stored under another name, for example in CI, pass that name with `--claude-token-env NAME` on `verify`, `preflight` or the guided run; pass the variable's name, never the token. It is optional: without it the Verifier uses `ANTHROPIC_API_KEY`, `CLAUDE_CODE_OAUTH_TOKEN` or your Claude login as before. With it, the named token replaces all of them for that run; one starting with `sk-ant-oat` is used as an OAuth token from `claude setup-token`, any other value as an API key. It works only with the `claude` profile, and an unset or empty variable stops the run before anything is contacted. For example: `appsec-verifier verify --assessment appsec-assessment.yaml --url http://localhost:3000 --profile claude --claude-token-env TEAM_CLAUDE_TOKEN`. If a profile cannot be used, for example because its CLI is not logged in, the run stops before it contacts anything. If the model refuses to answer, the console and the report say so and the finding ends `inconclusive`; another model or a new run may get further.

With API billing the console shows what the run has cost so far. With a Claude subscription `--show-costs` shows what the calls would cost at API prices. `codex-cli` and `copilot-cli` report no costs.

`--cost-limit USD` caps the model costs of the run; the default is USD 10. When a run in a terminal reaches the limit, it asks for a higher one: type the new total, such as `20`, or press Enter to stop. Without a terminal the run stops at the limit. One finding may use a quarter of the limit, but never less than USD 0.50, so a single difficult finding cannot use up the whole run.

### Limits

Every run has limits on model costs, model calls, requests to the target, steps per finding, run time and request rate. The defaults are in [`data/limits.yaml`](../data/limits.yaml), and these options change them for one run:

| Option | Limits | Default |
| --- | --- | --- |
| `--cost-limit USD` | model costs; not with `codex-cli` and `copilot-cli` | 10 |
| `--max-calls N` | model calls | 500 |
| `--max-requests N` | requests to the target | 2000 |
| `--max-attempts N` | agent steps per finding; a finding whose test plan needs more for its proof gets them | 12 |
| `--max-duration SECONDS` | run time | 1800 |
| `--rate N` | requests per second; `0` turns the limit off | 5 |
| `--parallel N` | findings tested at the same time, 1 to 8 | 4, or 2 with `codex-cli` and `copilot-cli` |

The limits apply to the whole run, also when it tests several findings at the same time, so `--parallel` raises neither the load on the target nor the costs. Lower it if your model provider limits how many requests you may send.

A finding that runs out of steps ends `inconclusive`, and the run goes on. When a limit of the whole run is reached, the findings under test end `inconclusive`, the remaining ones `not-attempted`, and the run writes its report and exits with code 3.

### Write requests

By default the Verifier sends only GET, HEAD and OPTIONS, and no GraphQL mutation by GET. A GraphQL query sent as POST counts as a write. Some findings, such as stored XSS or a change to another account's record, can only be shown with a write. `--allow-intrusive` allows POST, PUT and PATCH. DELETE is never sent. Each write carries a marker of its finding, and the Verifier refuses a write that would change an existing record.

What a write creates stays on the target. Use intrusive mode only on a test instance you can reset, and check the target before you confirm: a `localhost` reached through `ssh -L` or `kubectl port-forward` is a remote system.

Without `--allow-intrusive`, the test agent can ask you during the run for a write it did not foresee. `y` allows writes for that finding and `a` for the rest of the run. Enter, any other answer or two minutes without an answer decline. `--read-only` forbids writes and turns the question off, and so does `allow_state_change: false` in the scope file.

### Runs without questions

For CI and scripts, `--non-interactive` (or `--ci`) turns all questions off, as does running without a terminal. `--profile` is then required, `--yes` gives the confirmation, and every environment variable the identities file names must be set. Sign-ins that need a person, `--browser-login` and the browser or device-code sign-ins of an identities file, are not possible; use a login program or client credentials instead. Run `preflight` with the same options first to check the files.

### Output directory and resuming

Without `--output`, every run writes to a new directory that only you can read, on Linux `~/.local/share/appsec-verifier/runs/<project>/<start time>/`, on macOS under `~/Library/Application Support` and on Windows under `%LOCALAPPDATA%`. [`runs`](#runs) lists and removes these directories. `--output DIR` writes into a directory you choose. If it already holds a report, the run stops unless you add `--overwrite` or `--resume`.

`--resume` continues an interrupted or limited run. Findings that were confirmed, shown without exploit, not reproducible or blocked by a control keep their verdict, and the others are tested again. Without `--output` it continues the newest run for the same assessment and target.

A finding that an earlier run of the same project confirmed against the same target starts from the requests of that confirmation, which the test agent gets as a hint. The proof is checked again as in any run, and the report names the earlier run. `--no-earlier-hints` turns this off, for example to compare Verifier versions. See the [specification](specification.md#earlier-confirmations-ver-068) for which runs count.

Ctrl-C stops a run. The finding under test ends `inconclusive`, and the report is still written. The results are also kept when an error in the Verifier ends the run; `--resume` continues it.

## What the results mean

Each tested finding gets one verdict. The console and the report show it by whether the weakness is verified, in red, undecided, in yellow or orange, or not verified, in grey, and the run explains these colours before the first finding. A finding whose exploitability the static analysis confirmed stays *confirmed in code* when the runtime test gives no result, and one whose weakness it showed without a self-standing exploit stays *weakness only*, its exploitability left open. One the code review of the Analyzer contradicts is shown as *contradicted in code* with the reason. A negative verdict applies only to the requests that were tested: not verified does not mean the weakness is absent. For such a result the console and the report say where the assessment flagged the weakness, what the test showed, which requests it rests on and what it did not test.

| Verdict | Shown as | Meaning |
| --- | --- | --- |
| `confirmed` | verified (red) | The weakness was reproduced, and the Verifier's code checked the proof. |
| `shown-without-exploit` | verified without exploit (red) | The target showed the weakness without an exploit, and the Verifier's code checked that proof. It is not a confirmation and does not change the rating. |
| `not-reproducible` | not verified: not reproduced (grey) | Tested, but the weakness did not show. |
| `blocked-by-control` | not verified: blocked by a control (grey) | A protection the static analysis could not see stopped the attack. |
| `inconclusive` | undecided (yellow), undecided · supporting evidence (orange), confirmed in code (blue in the reports), weakness only (grey) or contradicted in code (purple in the reports, grey in the console) | The test could not settle the finding. *Confirmed in code* means that the assessment says "confirmed by static analysis" for it: treat it as the assessment rates it, and read why the runtime test gave no result. *Weakness only* means the static analysis showed the weakness but no self-standing exploit; its exploitability stays open, so read the runtime verdict and reason in the details. *Contradicted in code* means that the code review speaks against the finding; that review can be wrong, so check its reason before you dismiss the finding. For orange results, check whether both accounts were entitled to read the same record. The report lists the observed steps, the missing evidence and a possible explanation. |
| `not-attempted` | not tested | Not tested: the finding cannot be tested against a running application, the run lacked something it needs, or a limit or Ctrl-C ended the run first. |

What counts as proof depends on the weakness. An XSS counts only when a marker script actually runs in the proof browser. An access-control finding needs a comparison in which another account, or a request without login, gets what it must not. An injection needs answers that follow true and false conditions the Verifier generates, or a database error that only the broken input causes. Code that is evaluated but returns no result can be shown without exploit: names no code can know make it fail, names the language always knows do not. The README's table [What it verifies](../README.md#what-it-verifies) lists every class, and the [specification](specification.md#proof-per-class-ver-009-to-ver-013) has the exact rules.

For access control the Verifier assumes the usual restrictions unless you declare others: a request without login must not get an account's data, one account must not read or change a record another account created, one that names that account or one that only that account's list shows, the last also not without login, and a normal account must not get an admin's answer. The report says when a restriction was assumed. If some data is public on purpose, say so in the scope file's [`access_rules`](#scope-file), or run with `--declared-access-only` to rely on declared rules alone.

The report shows a rating after verification next to the Analyzer's. A confirmed finding whose likelihood was below High gets likelihood High and a severity one level higher, and a finding blocked by a control is one level lower in both. Otherwise the rating stays as it was.

### Console output

Before testing, check `Readiness` and `Time share`. A conditional finding needs preparation. An uncertain finding lacks a clear request or has an input the tools cannot send. For blocked findings, the plan says what is missing. The time share is the average available per scheduled finding. The limit applies to the whole run.

After the pre-flight checks, `Run plan` shows how the model wants to test the findings: the order, the approach for each, what must be in place first and which findings share a preparation or build on each other. Each test agent starts from its part and may deviate. When there is no usable plan, the run says why and uses the order of the test plan. `--no-plan` saves this model call. See the [specification](specification.md#plan-of-the-run-ver-084).

By default, `verify` announces each test with a heading: the finding's ID, title and code location, and below it the severity, category, the request the assessment names and the planned approach. A finding with several code locations or variants can appear again later, marked `second round`. `verify` shows one result per attempted finding after its variants and reviews. The row starts with the verdict, in colour on a red background when the weakness is verified and on a turquoise one when it is confirmed in code. The assessment severity, confidence and time spent on that finding including reviews follow. A review flag points to an open question about the technical test or the evidence presentation. In colour, the time since the start, the estimated time left and the time budget left stand under each heading, for example `1m49s · ~4m left · budget 28m`, and the finding's duration and the run's spend so far at the right of its result. When findings are tested at the same time, only the status line shows the run's times. Without colour they stand in the columns ELAPSED, ETA and BUDGET of each row. The elapsed time includes pre-flight checks. The time left is estimated once the first attempt has finished. When it exceeds the time budget, a warning appears once and compact progress shows the time shortfall. After three completed attempts, the projected coverage estimates how many findings the time budget allows at that pace. Later tests can take more or less time. Use `--quiet` to omit routine progress and the results list. You still see the settings, test plan, confirmations, warnings and summary. Use `--verbose` for the event grid below. The two options are mutually exclusive.

| Event | Shows |
| --- | --- |
| `start` | a finding begins: title, severity and requests |
| `agent` | the test agent starts or finishes, with its model and step limit |
| `·` | one step: what the agent does and, below it, the request or source file and the result |
| `↻` | a step the Verifier refused, with the action the agent attempted |
| `⚠` | a limit or repeated failed actions stopped the finding |
| `check` | whether an experiment's controls confirm the weakness, or why the Verifier sent a verdict back to the agent |
| `result` | what the test established: verified, not verified, undecided or, for a finding confirmed, weakness only or contradicted in code, no result, in the colour of the result |
| `img` | a screenshot the run saved |
| `rating` | the rating after verification differs from the Analyzer's |
| `done` | the verdict, the time the finding took and, for a confirmed finding, a short explanation |

`Results` groups tested findings by verdict, most severe first. Findings confirmed, weakness only or contradicted in code whose runtime test gave no result, and undecided findings with supporting evidence, form separate groups. They retain their original confidence and risk rating. Untested findings are counted by reason, with missing prerequisites listed separately. Use `--verbose` for detailed results or `--print` for every variant with its full reason, even with `--quiet`. The closing summary, headed `Verification of … finished in …` in colour and `Done` without, counts verdicts once per finding and names the files. In colour, `Next steps` gives the command that continues the run when findings are undecided or a limit stopped their test. `Coverage` shows how many scheduled findings started in this run. A partial run gives the reason. The [console and report](specification.md#console-output) show model time and available costs by phase. Parallel calls can overlap. When the model refused to answer, the `Model` line under it says how many calls a fallback model answered instead and which tests stopped because no model answered. The console also announces the first fallback during the run.

The output is in colour on a terminal. `NO_COLOR` turns colour off, and `FORCE_COLOR=1` turns it on without a terminal. `--console-log` also saves the output as `console.log`.

With `--log-reasoning` the test agent states with each step what it concludes from the results so far and why it takes the step. The text is saved in `agent-log.jsonl`. The default output then also shows each step the Verifier refused as a block: what the agent attempted, its reasoning as `Idea` and the full reason as `Refused`. With `--verbose` the reasoning stands under every step as `why:`. Use it to see why the agent chose a test and how it reacted to a refusal. It makes each step cost more model output, changes no verdict and does not enter the report. The reasoning is what the agent writes, redacted like every log; it can quote what the agent saw of the target.

In colour, long lines wrap at spaces under their own column, at most 140 columns wide. Paths stay whole, with two exceptions: a preflight check that did not fail shortens a path too long for one line at the front (`…/sources/app`), and where the output is no terminal, such as a CI log, the run settings and the closing summary break such a path after a `/`. On a narrow terminal an event's details start on the next row, under the time. Without a terminal to read the width from, for example `docker run` without `-t` or a CI log, the Verifier assumes 120 columns. `COLUMNS` sets another width.

| Exit code | Meaning |
| --- | --- |
| `0` | All selected findings were tested, whatever the verdicts. |
| `1` | An unexpected error ended the command. When it can be a defect in the Verifier, the message has a `Report bug` line with a link to [Report a problem](../README.md#report-a-problem). |
| `2` | The run did not start, for example because of an invalid file, an unreachable target, a failed login or a missing confirmation. The error message says what to do. |
| `3` | A limit was reached, such as the cost limit or the end of the test period. |
| `130` | Stopped with Ctrl-C. |

### Files a run writes

| File | Content |
| --- | --- |
| `verification.html` | The report for reading, with embedded screenshots. The summary shows verified findings by severity, category coverage, reasons for gaps and links to findings requiring review. |
| `verification.md` | The same report as Markdown. Each finding opens with the overall result and the limits of the proof. The variants, requests and proof of concept follow. |
| `verification.yaml` | The same results as data, read by `--resume` and `export`. |
| `agent-log.jsonl` | Every step of the test agent, refused steps included, without response bodies. With `--log-reasoning`, each step also holds the agent's reasoning. |
| `evidence/` | Per finding the recorded requests and responses as an HTTP archive (`<finding>-poc.har`) that Burp, ZAP or a browser's developer tools can import, and the screenshots and evidence images. |
| `failed-findings.json` | Only when a finding's test failed because of an error, or an error in the Verifier ended the run: the model calls and the error, to find the cause. |
| `console.log` | With `--console-log`: what the run printed. |
| `README.md` | A guide to these files: which one to read first and which to check before sharing. A `README.md` of the directory's own stays, and the run then writes no guide. |
| `appsec-assessment.annotated.yaml`, `.html` and `.md` | With `--annotate`, see which findings came with request variants, which had context without a variant and which lacked details. Each tested finding shows its runtime status and available request sources. In HTML, combine the Analyzer context filter with runtime status, changed rating or recorded application screenshot. Choose All under Runtime status to include untested findings. Each confirmed finding shows its application screenshot or, without one, an image of its HTTP exchange. Choose which severity to show and expand the evidence for details. Keep the run folder for the HAR files. The originals stay unchanged. |

Only you can read these files. Passwords and tokens are masked, but recorded responses and screenshots can show data of the tested application, and `failed-findings.json` contains what the model received. Check them before you share them. `--screenshots` limits screenshots to the classes you name, or turns them off with `none`; the proof does not depend on them.

## Scope file

The scope file says what the Verifier may contact, during which period, and who is responsible. A minimal one:

```yaml
schema_version: 1
base_url: https://staging.example.com
window: {from: "2026-11-01T00:00:00Z", until: "2026-11-30T23:59:59Z"}
owner: {name: Your Name}
```

The Verifier refuses every request outside the scope, and once the window has closed it sends nothing more. Cloud metadata addresses are never contacted. Private and loopback addresses are contacted only when `networks` lists them, or when the host is written as such an address or as `localhost`.

| Key | Purpose |
| --- | --- |
| `hosts`, `ports`, `schemes`, `path_prefixes` | What may be contacted. By default the host, port and scheme of `base_url`. |
| `deny_paths` | Paths that are never contacted. |
| `networks` | Private address ranges a host name may resolve to, e.g. `10.0.0.0/8`. |
| `allow_state_change` | `false` forbids write requests, also with `--allow-intrusive`. |
| `auth_hosts` | Login and token endpoints of an identity provider. They are used only to sign in. |
| `proxy` | A proxy for all requests. Its credentials are named as environment variables. |
| `access_rules` | Who may use a request: `owner`, `signed-in`, `admin` or `anyone`. |
| `test_resources` | A prepared record for an access-control test, with the roles that may and may not read it. |
| `injection_inputs` | The input of an injection finding that must treat its value as plain data. |
| `marker_file` | A file on the target whose content proves a path traversal. |
| `callback` | The listener for SSRF tests, needed when the target is not on `localhost`. |
| `session_checks` | The request that sets a session cookie, for findings about cookie attributes. |
| `web_storage` | For a single-page application that keeps its session in the browser: the storage items the proof browser sets so pages behind the application's login check render during an XSS test. |

An access rule names a request and who may use it. `:id` stands for any record, so one rule covers them all:

```yaml
access_rules:
  - {request: "GET /api/Users", may: admin}
  - {request: "GET /api/Recycles/:id", may: owner}
```

A finding is then confirmed only when the access the test shows breaks the rule, and a request that `anyone` may use is not tested. The specification describes every key with examples, including the rarely needed `access_policies`, `auth_checks` and `archive_checks` ([scope file](specification.md#scope-file--scopeyaml-authorisation-ver-001)).

If the target or a login host uses a certificate from your own CA, set `SSL_CERT_FILE` to a bundle that contains that CA. It replaces the default bundle, so it must also contain the public CAs of every public host the run contacts.

## Identities file

The identities file lists the test accounts by role name and says how each one signs in. It holds no passwords or tokens, only the names of the environment variables that contain them. Examples are in [`examples/juice-shop/`](../examples/juice-shop/) (form login), [`examples/sso-proxy/`](../examples/sso-proxy/) (sign-in in the browser, behind a proxy) and [`examples/login-program/`](../examples/login-program/) (a login program).

| `method` | How the account signs in |
| --- | --- |
| `form` | an HTML login form, or a JSON login that returns a token, at `login_url`; a token goes as header and as cookie |
| `bearer` | a token from the variable `token_env` |
| `basic` | HTTP Basic with `username_env` and `password_env` |
| `session` | headers copied from a signed-in browser, such as a cookie or an API key |
| `oidc-authorization-code` | you sign in in your browser, MFA included; needs a terminal |
| `oidc-device-code` | you sign in on any device with a code the Verifier shows; also works over SSH |
| `oidc-password` | the OIDC password grant, for test realms |
| `oidc-client-credentials` | client credentials, for service accounts |
| `command` | your own login program prints the session |
| `none` | no credentials, for requests without login |

```yaml
identities:
  - role: customer-a                    # login form or JSON login
    method: form
    auth:
      login_url: http://localhost:3000/rest/user/login
      username_field: email
      username_env: VERIFIER_CUST_A_USER
      password_env: VERIFIER_CUST_A_PASS
  - role: user-b                        # sign-in in your browser
    method: oidc-authorization-code
    auth:
      issuer: https://sso.example.com/realms/app
      client_id: verifier-cli
      scope: openid
      check_url: https://app.example.com/api/me
  - role: user-c                        # your own login program
    method: command
    auth:
      command: [./login.py, user-c]
  - role: anonymous
    method: none
```

Before the run the Verifier checks that every variable the file names is set. In a terminal it asks for a missing value without showing it and keeps it only for that run. To keep a password out of your shell history, set it with `read -rs VERIFIER_CUST_A_PASS && export VERIFIER_CUST_A_PASS`. A secret manager can set the variables for a single command, for example `op run --env-file=verifier.env -- appsec-verifier verify …`.

The Verifier recognises the token of a `form` login by the usual field names, such as `access_token` or `data.token`, or by its content when it is a JSON Web Token. When it finds none, or several it cannot tell apart, the login fails and the message names the fields of the answer. `token_field: data.ticket` then names the field that holds the token, and only that one is taken. For a login the Verifier cannot read at all, use a login program or a copied session (`method: session`). A token a `form` login returns is sent the way the application's own browser client keeps it: as `Authorization: Bearer` and as a cookie named after the JSON field that held it, such as `token`, together with the cookies the login set. Some routes read only that cookie. `token_cookie: NAME` names another cookie, `token_cookie: false` sends the header only.

After the confirmation each account signs in once, and a failed login stops the run. A `bearer`, `basic` or `session` account is checked against the target only when it names a `check_url`. Sessions with a known expiry are renewed shortly before they expire. Copied sessions cannot be renewed.

For the OIDC methods the `issuer` is usually enough, because the Verifier reads the other endpoints from the provider's discovery document. Every endpoint must be the target or an `auth_hosts` entry of the scope. A browser sign-in needs a client at your identity provider that allows a redirect to `http://127.0.0.1` and issues tokens the application's API accepts. An application that keeps its own session cookie after the SSO sign-in needs [`--browser-login`](#sign-in-in-a-browser), `session` or a login program instead.

A login program covers every other case, such as a login in several steps. The Verifier runs it without a shell from the directory of the identities file. It prints either one line with a bearer token or a JSON object such as `{"headers": {"Authorization": "Bearer …"}, "cookies": {"SESSION": "…"}, "expires_at": "2026-11-08T14:30:00Z"}`. The program runs with your rights and outside the scope and limits of the run, like a command you start yourself, so the run shows it before you confirm.

Passwords and tokens are sent only to the login endpoint an account names and never appear in logs, reports or model prompts. User names are not secret and appear in the report.

## Test accounts on the command line

For a login that `form` can handle, you can name the accounts on the command line instead of writing an identities file:

```sh
appsec-verifier ./appsec-assessment.yaml --target http://localhost:3000 \
  --account jim@juice-sh.op --account bender@juice-sh.op=VERIFIER_BENDER_PASS --admin-account admin@juice-sh.op
```

`=VARIABLE` names the environment variable that holds the password. Without it the password is asked for and not shown. The accounts sign in at `--login-url`, or else at the login the assessment names, or else at the login form the target URL leads to; the run settings show which before you confirm. A token the login returns is sent as header and as cookie, as with `form` in an identities file. The model knows the accounts as `account-1`, `account-2` and `admin-1`.

`--account` cannot be combined with `--identities` or `--browser-login`. The same user name given twice stops the run, because an access-control proof needs independent accounts. User names stay visible in the report and in your shell history.

## Sign-in in a browser

For a login the Verifier cannot perform itself, such as single sign-on through SAML or OIDC, a login in several steps or one with a second factor, let the run open a browser window and sign in there yourself:

```sh
appsec-verifier ./appsec-assessment.yaml --target https://app.example.com --browser-login
```

After you confirm, the run opens Google Chrome at the target URL for each account the selected findings need, one after the other, each in a fresh window that knows no earlier sign-in. Sign in as the account the run names, wait until the application shows you signed in, and press Enter in the terminal. The Verifier then takes only the cookies of the application's site and the authorization header the page last sent there. It does not record the window and does not read what you type. The model never sees the window and knows the accounts only as `account-1` and `account-2`, or by the roles of the scope's test resources.

The window's own requests, to the application and to your identity provider, are your sign-in: like a [login program](#identities-file), they are outside the run's scope, limits and safe mode, and the run settings say so before you confirm. The session it yields goes only to the application.

While the run lasts, the Verifier keeps the window's browser state in memory, never on disk, and uses it to renew a session that expires or that the application rejects, without a window and without asking you. If the application asks for a new sign-in then, that account's tests end. Two sessions that name no account, such as cookies, cannot be checked for being different users; sign in as two different users.

The browser sign-in needs Playwright (`pipx inject appsec-verifier playwright==1.64.1`), Google Chrome, a display and a terminal; the container image has no browser. Where the window cannot open, use an identities file, for example with a session copied from your browser. `--browser-login` cannot be combined with `--identities` or `--account`, and it does not work in CI.

## Other commands

### `preflight`

```sh
appsec-verifier preflight --assessment ./appsec-assessment.yaml --scope ./scope.yaml --identities ./identities.yaml
```

Runs the checks `verify` runs before its first finding and tests no finding. Each check prints one line: `✓` passed, `⚠` works with a caveat, `✗` failed, `·` not checked. Then follows the test plan, with what each untestable finding needs and the lines to copy into a scope file; it is the plan of a safe-mode run, or with `--allow-intrusive` that of `verify --allow-intrusive`, and with `--source` it counts the routes of the checkout as `verify` does. `--allow-intrusive` sends no write request here. The target and the logins are contacted only after you confirm or with `--yes`. `--offline` contacts nothing. `--test-model` also sends one fixed prompt to the model and needs its own limit, `--cost-limit` or, for `codex-cli` and `copilot-cli`, `--max-calls 1`. `--json` prints the result for scripts. The exit code is 0 when no check failed and 2 otherwise.

### `check`

```sh
appsec-verifier check
```

Shows whether the model profile, the proof browser for XSS and the sign-in in a browser can be used on your machine. For a missing part it says what a run cannot do without it and, where there is one, the command that adds it. It needs no assessment, contacts nothing and installs nothing, so it cannot tell whether your provider accepts the login or key. `--profile` checks another model profile than `claude`, and `--json` prints the result for scripts. The exit code is 2 when the model profile is not ready, because then no finding can be tested, and 0 otherwise.

If you start an assessment with AppSec Analyzer in a terminal, it runs this check at the start.

### `scope`

```sh
appsec-verifier scope --scope ./scope.yaml --target https://staging.example.com/app
```

Checks the scope file and shows what lies inside it: hosts, ports, paths, test period and owner. With `--target` it also says whether that URL is inside. Contacts nothing.

### `export`

```sh
appsec-verifier export --verification ./verification/verification.yaml --output ./analyzer-verification.json
```

Converts the verdicts of a finished run into a file meant for AppSec Analyzer, keyed by finding. The Analyzer does not read this file. `export` changes nothing in the assessment and contacts nothing.

### `analyze-run`

```sh
appsec-verifier analyze-run ./verification
```

Pass a directory containing `verification.yaml`. The command reads the report and, when available, `agent-log.jsonl`. It contacts nothing and leaves the directory unchanged. After a resume it analyzes the latest invocation and counts retained results separately.

The summary compares readiness with verdicts and identifies inconclusive findings with recorded supporting evidence. The percentage is the share of started findings with a definite verdict in each group. Unstarted findings appear separately. Attempt times can overlap. The variant identifiers refer to result IDs in the report. Older runs can lack scheduling, readiness or phase measurements. Use `--show-costs` to include available costs when the run hid them. After the event counts, the steps the Verifier refused are listed per finding by action and kind (invalid arguments, refused by a rule, refused proposal) with their counts. `--reasons` adds the most frequent recorded reasons under each; they are text of the agent log and can name requests of the target, so leave the option out when you share the output. See the [counting rules](specification.md#analyze-run).

### `runs`

```sh
appsec-verifier runs
appsec-verifier runs --remove dvwa/2026-11-13T14-30-05
appsec-verifier runs --remove-older-than 30
```

Without options, `runs` lists the runs written without `--output`, newest first, with their state, target and verdicts. `--remove` removes the runs you name as the list shows them, and `--remove-older-than DAYS` the runs that wrote nothing for that many days. Both ask before they remove anything, and removed runs cannot be restored. A run in progress is never removed.

### `update`

```sh
appsec-verifier update
```

Reinstalls the Verifier with pipx from the source you installed it from, after you confirm. Like a fresh `pipx install`, it takes the newest dependency versions allowed, not the pinned ones of `requirements.lock`. An installation without pipx is not changed; update it the way you installed it. `appsec-verifier --version` shows the installed version with its commit and date.

## Install with pinned dependencies

`pipx install` and `appsec-verifier update` take the newest dependency versions allowed. To install from the directory `verifier/` of a checkout with every package pinned and hash-checked in [`requirements.lock`](../requirements.lock), including the proof browser and the `anthropic` SDK:

```sh
python3 -m venv .venv
.venv/bin/pip install --require-hashes -r requirements.lock
.venv/bin/pip install --no-deps --no-build-isolation .
```

In the same directory, `make install` replaces your pipx installation with the latest `main` from GitHub and `make install-dev` with the latest `dev`. Neither installs the checkout itself.
