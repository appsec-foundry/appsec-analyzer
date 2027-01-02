# Complete security assessment

`assess` reviews the architecture, source code, and configuration of an application and writes a report. It uses a language model, so it costs money and sends source code to the model provider.

| I want to | Read |
| --- | --- |
| Start an assessment | [Run an assessment](#run-an-assessment) |
| Understand how findings are made | [Survey and verification](#survey-and-verification) |
| Know how far to trust a finding | [How reliable a finding is](#how-reliable-a-finding-is) |
| Continue an interrupted run | [Output and continuation](#output-and-continuation) |
| Find out why a run stopped | [Find out why a run stopped](#find-out-why-a-run-stopped) |

## Run an assessment

Pass one or more repositories. Analyzer treats them as one application:

```sh
appsec-analyzer assess --repo /path/to/project \
  --budget 20 --assessment-depth standard
appsec-analyzer assess --repo /path/to/service --repo /path/to/client \
  --profile claude --budget 30 --output /private/system-assessment
```

`--repo` accepts a local Git checkout, a [directory without Git](#directories-without-git), or a [Git URL](#git-urls). The default model connection is Claude CLI. Analyzer works on a copy of the source taken at the start.

One assessment covers up to 16 repositories with at most 64 MiB of source in total and 20,000 files each.

### Choose a depth

| Depth | Default spending limit | Use it for |
| --- | --- | --- |
| `quick` | USD 12 | A first look, without [verification](#verification) and abuse cases |
| `standard` | USD 20 | Most assessments, including business logic |
| `thorough` | USD 40 | A deeper search that also covers the remaining program files |

Without a depth, `assess` asks in an interactive terminal. In CI and with `--non-interactive` or `--quiet`, it uses `standard`. A resumed run keeps its depth.

The limits apply to the `claude` and `codex` profiles. Change them with `--budget USD`. `thorough` spends more early on, which can leave too little for later checks, so look for skipped work in the run summary. See [the measured comparison](model-selection.md#choosing-a-depth) for costs.

### Choose the models

The depth also selects the models. To change them with the `claude` profile:

- `--model` sets one model for everything.
- `--stride-model` (survey), `--triage-model`, and `--merger-model` each set one role.
- `--reasoning-model` sets these three roles together. For example, `opus-cheap` uses Opus only for merging.

For the OpenAI API, use `--profile codex`. The Claude options don't apply there. [Model selection](model-selection.md) has the details.

### Run jobs in parallel

Most profiles run up to four model jobs at the same time, depending on the number of components. Copilot runs one. Change it with `--max-parallel N` (1 to 16) or `max_parallel` in a [scan profile](profiles.md).

### Check the settings at the start

Before the analysis, `assess` shows the budget, depth, models, and scope. `--verbose` adds details and `--quiet` hides the header. The scope looks like this:

```text
Focus: Security design, code, and configuration
Abuse cases: Built-in + 3 user-supplied (review/abuse-cases.yaml)
Coverage: Depends on models, context, depth, and budget
Excludes: SCA/CVE scanning, comprehensive secret scanning, and runtime testing
```

`Abuse cases` counts the cases that were loaded, not the ones that were checked. The results list those. `--base-url` and `--sca` each add a row for the [HTTPS check](#check-the-deployments-https-settings) or [dependency check](#check-dependencies-for-known-problems).

### What the report contains

The report opens with the verdict and a Threat Overview, which shows the most important dangers: what an attacker can do, where, why, and which fix to start with. It describes the application's components, data flows, trust boundaries, and protections, and lists the findings, abuse cases, and fixes by priority. It covers the source code only, so have someone who knows the production system and the business rules review it.

Each finding shows the affected lines and how to fix them. Where possible, the model also proposes a code change. Analyzer checks that the proposal matches the source, but doesn't test it. Review it before you apply it. These proposals add model cost that hasn't been measured yet.

### Data for further tests

`appsec-assessment.yaml` holds details that the report leaves out or only summarizes:

- `verification_context` helps a tester check a finding in the running application. It describes the input, existing protections, and expected results. A request whose body is a raw document, such as XML, SOAP, or XML-RPC, is recorded as that body with its content type and a template, not as form fields. When a finding a test could check names a route the source resolves to a handler but records no request, the route's method and path are added as a request marked as derived from the route inventory. These are plans, not test results, and they don't permit you to test a system. A finding without them can still be testable.
- `route_ids` names the routes a finding affects. The routes are listed under `attack_surface`. They come from the analysis or from the source, when the finding's code or data flow lies in the code that handles a route.
- `analysis_contributions` shows what each step found, changed, and cost. Several locations can belong to the same problem, so don't count them as separate weaknesses.

Assessments from earlier versions can lack these fields.

### Directories without Git

`assess`, `scan-sources`, `score`, and `audit-requirements` accept a local directory that lies in no Git repository. `authnz-review` and `analyze-threats` need a Git checkout. A subdirectory of a checkout is rejected, and so is a directory with a damaged `.git`. An empty `.git` directory is fine.

- **Set `--output`** to a directory outside the selected one. Analyzer writes nothing into your source directory.
- **Add a `.gitignore` first.** Without one, build output and dependencies count as source too. That raises the cost and sends more to the model. Files with secret names, such as `.env` or `*.pem`, never reach the model. Analyzer only searches them on your machine for [stored secrets](#secrets).
- **Leave the content unchanged** if you want to continue with `--resume`.

Analyzer works on a private temporary copy and deletes it after the run. After a hard stop the copy stays, and the next run tells you. The report shows no commit.

### Git URLs

Analyzer clones HTTPS and SSH URLs into a private temporary directory. For private repositories, see [Git repository access](configuration.md#git-repository-access).

- **Only the latest commit of the default branch is assessed.** For another branch, tag, or commit, clone the repository yourself and pass the local checkout.
- **`--resume` clones again.** If the default branch has changed, the run starts over and repeats every model step. For a busy repository, use your own clone.
- **Results** go to the same directory as for a local clone of that repository, so both continue the same assessment. Use `--output` to keep them apart.

The console and the report name the assessed commit. The clone is deleted after the run. After a hard stop it stays, and the next run stops and names the directory to remove.

### Rate limits and connection failures

If the provider limits requests or can't be reached, Analyzer pauses new model calls and tries again up to three times, after 15, 60, and 180 seconds or when the provider says so. It retries less often if the failed call cost money.

If that doesn't help, the run pauses with exit code 3 and keeps its finished steps. Wait or check your connection, then repeat the command with `--resume`. The pause doesn't count toward the time limit.

If rate limits keep returning, repeat the command **without** `--resume` and with the smaller `--max-parallel` value from the message. The new run reuses the finished steps.

Problems with login, quota, certificates, or configuration are not retried. With Claude CLI, the first warning can take several minutes, because the CLI retries by itself first.

### Progress and diagnostics

While `assess` runs, it shows the current phase, each model call, and the time used. The percentage estimates completed work, not time. `No progress update` means that a call is still running and has sent nothing recently. It doesn't point to an error.

In a terminal, a line across the window opens each phase and step and shows progress, elapsed time and estimated time left. Results follow below it. Without colors, for example in a redirected log or with `NO_COLOR`, every row names its phase and progress instead.

| Option | Effect |
| --- | --- |
| `--quiet` | Hides live progress |
| `--verbose` | Adds call details, reasons for corrections, and sample files that belong to no component |
| `--console-log` | Also saves the output as `console.log` in the result directory. `--console-log color` keeps the colors, and `--console-log html` writes `console.html`. |

The abuse-case phase groups its cases into `Technical`, `Business`, and `Custom`.

#### Read the closing summary

The summary names up to five key security concerns with their finding IDs. Their order doesn't express severity.

A finished report doesn't mean that every check ran. Look under `Coverage` for checks that were skipped, failed, or stayed open. A `Coverage gap` warning during the run means that the budget didn't cover an optional check. To repeat the assessment, use a new output directory so that you keep this report. `--resume` may not run only the missing checks.

Console output and logs name concrete weaknesses. Protect CI logs, `console.log`, and `console.html` like the report.

#### Raise the budget during a run

In an interactive terminal, `assess` asks before a missing budget skips or stops work. Enter a higher total, such as `40` for USD 40, or press Enter to keep the limit. Analyzer never raises it by itself. If you decline, it doesn't ask again during that run. You can raise it up to 16 times, and waiting for your answer doesn't use up the time limit.

There is no question in CI, without a terminal, or with `--quiet` or `--non-interactive`.

#### Find out why a run stopped

The stop message names the cause, the affected component, and the check that failed. The private directory `.assessment-work/diagnostics/attempt-*/` in the result directory holds more:

| File | Content |
| --- | --- |
| `failed-jobs.json` | The error, and for failed model jobs the requests, answers, and rejection reasons. Contains source code. |
| `events.jsonl` | Times, results, and error codes of all jobs. Contains no source code or model answers. |
| `step-warnings.log` | Warnings from scanners and other steps. Can name source files. |

You can give `failed-jobs.json` to a coding assistant to find the cause. Its provider then receives the source code in the file. Recognized secrets are masked. Very large jobs have their own `failed-jobs.<job>.json`. The file is missing if the run was cancelled, ran out of budget, or failed during the start checks.

If Analyzer itself may be at fault, the message has a `Report bug` row with a link to [Report a problem](../README.md#report-a-problem). Don't attach the debug file to an issue. The `Provider` row can contain account names or costs, so check it before you share it.

Then continue:

1. If nothing in the source or settings changed, repeat the command with `--resume`. Finished steps are kept.
2. If the same error returns, find the cause first. A higher budget doesn't help when model answers are rejected, because each job has a fixed number of attempts.

Don't update Analyzer during a run. If you did, a warning says that the results may combine versions. `--rebuild` creates them again with one version, at the full cost.

### Output and continuation

Without `--output`, results go to `appsec-analyzer/assessments` in your private user-data directory. A directory you choose must be private (mode 0700) and outside the assessed source. Analyzer creates it if it doesn't exist.

| File | Content |
| --- | --- |
| `appsec-assessment.html` | The report. Open this one first. |
| `appsec-assessment.md` | The report in Markdown |
| `appsec-assessment.yaml` | All results for tools |
| `README.md` | A short guide to the files and the most important results |

`--no-html` and `--no-markdown` each leave out one report, but you can't combine them. `--pdf` adds a PDF and needs WeasyPrint. You can also [create other formats later](#exports-and-compatibility) without model calls.

Analyzer doesn't overwrite unrelated files or reports you edited. It stops and names them. Common tool files such as `.git`, `.vscode`, or `AGENTS.md` may stay in the directory.

#### Continue or repeat a run

| Command | What happens |
| --- | --- |
| `--resume` | Continues an unfinished run with its limits and remaining time. If the source or settings changed, it starts a new run and reuses the steps that still match. |
| No option | Starts a new run and reuses matching steps of an unfinished one. In a terminal, `assess` asks first. |
| `--rebuild` | Discards earlier model work and starts over |

Reused steps cause no new calls, but their earlier cost counts toward the limit. A step runs again, at additional cost, if its question to the model changed or its result no longer passes the checks. Earlier reports stay until the new run finishes. To repeat a completed assessment, leave out `--resume`.

To manage a run, pass its output directory to `status` or `progress` (inspect), `stop` (cancel), or `results` (check the published files).

#### Cost display

The console and the report show costs only if you pay per API call. With a subscription, they show calls and tokens. `--show-costs` always shows the available costs. Unknown costs are marked as unavailable, and calls still running aren't included.

#### Add requirements or pentest tasks

`--requirements` also checks the application against your own requirements. It takes a file or HTTPS URL in one of the [supported formats](security-requirements-audit-skill.md#catalog-formats). Repeat it for [up to eight catalogs](security-requirements-audit-skill.md#several-catalogs). A catalog that is too large is refused before the first model call. This doesn't replace the separate requirements audit.

`--pentest-tasks` exports tasks for a penetration test. `--pentest-format strix`, `--pentest-target URL`, and `--slug NAME` adjust that export. `--keep-runtime-files` keeps intermediate files for debugging.

`--pentest-guide` writes a [test guide](#guide-for-penetration-testers) for people who test the application next.

#### Use a ChatGPT plan

Install Codex CLI 0.163.0 or newer on Linux or macOS and sign in with `codex login`. Then run:

```sh
appsec-analyzer assess --repo /path/to/project --profile codex-cli --max-calls 1000 --max-duration 14400
```

This profile is experimental. It accepts no USD budget and shows no costs. If your plan limit is reached, the run stops and keeps its finished steps. Resume it later with the same output directory. See [Codex CLI setup and recovery](profiles.md#use-your-chatgpt-plan-with-codex-cli).

### Stop after a phase

`--pause-after` stops the run after a phase you name. Use it to check at low cost whether a repository gets through the first phases:

```sh
appsec-analyzer assess --repo /path/to/project --output ~/assessments/project --pause-after controls
```

The phases are `reconnaissance`, `architecture`, `trust-boundaries`, `controls`, `threat-analysis`, `consolidation`, and `abuse-cases`. In Juice Shop standard runs, everything up to `controls` cost about a tenth of the full run. From `threat-analysis` on, the cost grows with the number of components.

The run exits with code 4 and writes no report. To continue, repeat the command with `--resume` and without `--pause-after`, or with a later phase. You don't pay for finished phases again. A successful pause doesn't show that the later phases will finish.

### Source-read failures

A model may read only the files selected for its job. If it asks for another file, Analyzer refuses and the model has to work without it.

`Model requested a source outside this task's selection` means that the model asked for an unsafe path or an unknown repository, and the run stopped. Repeat the command with the same output directory and `--resume`. If the message returns, resuming alone won't fix it. See [Find out why a run stopped](#find-out-why-a-run-stopped).

## Preflight checks

Before `assess` clones a repository or calls a model, it checks that it can read your repositories and reach the model provider. If a check fails, the run stops with exit code 2. The checks also run with `--resume`.

You can run them on their own:

```sh
appsec-analyzer preflight --repo /path/to/project --profile claude
appsec-analyzer preflight --repo https://github.com/your-org/your-project.git --profile codex --json
```

`assess --skip-preflight` skips them. Errors then appear later, at the clone or the first model call. Security checks of the source and the model connection still run.

### Repository checks

- A local path must be the top level of a Git checkout or a [directory without Git](#directories-without-git).
- For a URL, Analyzer runs `git ls-remote` with the credentials it would use for the clone. This downloads no source and needs Git 2.34 or later.
- The repository needs at least one commit on its default branch.

The message names the cause if Git reports one. Git often gives the same answer for a missing repository and missing access, so check both. If an HTTPS URL fails, Analyzer tries it once with `.git` at the end.

### Checks between several repositories

If you select several repositories, `assess` looks for links between them after cloning: a shared host name, a route that one serves and another calls, a package dependency, or a shared queue. This helps you notice a wrong repository. It uses no model.

If a repository has no link, `assess` names it. In a terminal, only `yes` continues. In CI or with `--quiet` or `--non-interactive`, it shows a warning and continues. A missing link doesn't prove that the repositories are unrelated, and a link doesn't prove that they belong together. The check is skipped with `--skip-preflight`, `--resume`, and `--rebuild`.

### Provider checks

| Connection | What is checked |
| --- | --- |
| OpenAI | Access to the [details](https://developers.openai.com/api/reference/resources/models/methods/retrieve) of each configured model |
| LiteLLM | The gateway's list of models |
| Bedrock | Format of the credentials and a secure connection to the regional endpoint |
| Claude CLI | Login, or API or OAuth credentials |
| Codex CLI | Version, required features, and ChatGPT login |
| GitHub Copilot CLI | Version only |

These checks send no source code. They don't show whether you have quota left or may use a model.

### Test the model

`preflight --test-model` sends one short message without source code to the main model. It needs its own limit:

```sh
appsec-analyzer preflight --repo /path/to/project --profile claude --test-model --budget 0.10
appsec-analyzer preflight --repo /path/to/project --profile codex-cli --test-model --max-calls 1
```

The budget must be at least USD 0.01. A very small one can be too low for the test to finish. Codex CLI and Copilot CLI use one call of your plan instead. The test stops after 30 seconds, isn't retried, and doesn't check the other models. It creates no assessment.

## Survey and verification

Analyzer looks for weaknesses in two ways, in addition to scanners and [abuse cases](#custom-abuse-cases):

| | Survey | Verification |
| --- | --- | --- |
| **Question** | What is wrong with this component? | Does this specific rule hold at every place where it applies? |
| **Good at** | Finding weaknesses that no checklist has | Finding every affected route |
| **Can miss** | Some of the routes that share a weakness | Weaknesses that no question covers |
| **Runs** | Always | At `standard` and `thorough` depth |

### An example

In a test run on OWASP Juice Shop, the survey found that users can change items in someone else's basket through `PUT /api/BasketItems/:id`.

Verification then checked every basket route. Users could also read and delete those items through `GET` and `DELETE`. In addition, any logged-in user could read all user records and create products. The survey hadn't reported those last two problems.

Juice Shop has nine authorization challenges. Verification found eight and the survey seven. This part of verification cost USD 4.45.

### The survey

A model reviews one component at a time, such as the API server or the web frontend. It uses the six STRIDE categories as a checklist: spoofing, tampering, repudiation, information disclosure, denial of service, and elevation of privilege.

How much code it reads depends on the depth:

- **`quick` and `standard`:** files with entry points, scanner hits, or security-related keywords.
- **`thorough`:** the remaining program files too, as long as the budget allows. This costs more and sends more code to the model provider.

Tests, documentation, examples, and vendored code are left out. The report shows how many files the survey didn't examine individually.

### Verification

Verification works through a [list of questions](../data/test-cases.yaml). For example, `TC-AUTHZ-01` asks whether the application checks who owns a record before it returns or changes it.

1. Analyzer collects the places where each question applies, such as routes, database queries, or shell commands. This needs no model.
2. A model answers the question at each place, using the code of the handlers and access checks involved.

If the code doesn't give a clear answer, the place is marked undecidable. It never counts as protected.

### How the results come together

First, a model reviews the findings against the source code. It checks whether the weakness exists, how an attacker reaches it, and whether something prevents the attack. At `thorough` depth, it must cite code for each of these points. Findings that verification has already confirmed with an automatic check skip this review, except for injections.

Then Analyzer merges findings that name the same line and the same kind of weakness:

| Result | What you see in the report |
| --- | --- |
| Survey and verification found it | One finding with all locations and the highest severity, "found by survey and verification" in its last line |
| Survey and verification report it at different places, such as a tool and the function it calls | One finding if the review of possible duplicates confirms it, otherwise two |
| Only verification found it | A separate finding, "found by verification" in its last line |
| Only the survey found it | The survey finding, unchanged |
| The survey found it, but verification found a protection there | The finding, marked "Contradicted by verification" |
| The review speaks against a finding | No finding card. The finding stands under **Dismissed by the code check** at the end of the findings register, with its location and the reason, and counts nowhere. |
| The review couldn't decide or didn't run | The finding without a score, marked as unproven |

Read the code before you close a contradicted or dismissed finding. The model can be wrong. The YAML and SARIF results keep dismissed findings with all details.

The same weakness can appear twice if the methods cite different lines.

### Follow-up on open findings

Sometimes the review lacks the code it needs to decide. At `standard` and `thorough` depth, Analyzer then finds that code and checks again, starting with the most severe findings. This uses more of your budget.

| Result | What you see in the report |
| --- | --- |
| Settled | The new result in the finding's **Code check** line |
| Contradicted | The finding with the reason under **Dismissed by the code check** at the end of the register. It counts nowhere. |
| Still open | The first result and what evidence is missing |

The end of the findings register counts these results before duplicates are merged, so the numbers can be higher than the number of findings. The follow-up uses the same model as the review and reads code only. It is not a second opinion or a runtime test.

### What each depth verifies

| Area | `quick` | `standard` | `thorough` |
| --- | :---: | :---: | :---: |
| Sign-in, including [OAuth and OpenID Connect](#sign-in-through-an-identity-provider) (`AuthN`) | – | ✓ | ✓ |
| Sessions, including cross-site request forgery (`SessionMgmt`) | – | ✓ | ✓ |
| Access rights (`AuthZ`) | – | ✓ | ✓ |
| Input handling (`InputVal`) | – | ✓ | ✓ |
| Language models, agents, and MCP servers (`AI`) | – | ✓ | ✓ |
| [Secret management](#secrets) (`SecretMgmt`) | – | – | ✓ |
| Data protection (`DataProt`) | – | – | ✓ |

`AI` applies only to components that use a language model, an agent framework, MCP, or a vector store. No depth selects `AuthNRoutes`, which checks every route for a login. In Juice Shop, it added almost nothing to `AuthZ`. You can [change the selection](#configure-verification).

Before verification starts, `assess` estimates its cost and says whether the budget covers it. Checks that don't fit are skipped, and the report marks the area as incomplete.

### Configure verification

Choose the areas per depth in a [scan profile](profiles.md#verification-settings). There is no command-line option for it. This example adds `AuthNRoutes`, `DataProt`, and `SecretMgmt` at `standard` depth and checks access rights at `quick` depth:

```yaml
schema_version: 1
depths:
  standard:
    verify: [AuthN, AuthNRoutes, SessionMgmt, AuthZ, InputVal, DataProt, SecretMgmt, AI]
  quick:
    verify: [AuthZ]
```

| Setting | Effect |
| --- | --- |
| `verify: []` | Runs only the survey at that depth |
| `test_cases: false` | Runs only the survey at every depth without its own `verify` |
| `test_cases: true` | Answers only the nine questions that scanner rules can answer, without model jobs |
| `test_cases.disable` | Leaves out single questions. Give a reason, which the report shows. |
| `test_cases.required_aspects` | In an organization profile, makes areas mandatory |

An organization profile sets defaults, and a scan profile overrides them except for mandatory areas. Profiles inside an assessed repository are rejected. See [what each depth does](profiles.md#what-each-depth-does) for the other settings.

### Which routes are read

Verification can check only the routes that Analyzer finds in the source:

| Language | Routes |
| --- | --- |
| JavaScript, TypeScript | Express, Koa, hapi, Fastify with its plugins, NestJS, Next.js with its server actions, and the routes that `finale-rest` and `epilogue` create |
| Java, Kotlin, Scala | JAX-RS and Spring, with mappings on interfaces, functional routes, and Spring Data REST, but not interfaces generated at build time |
| C# | ASP.NET Core with controllers, minimal APIs, Razor Pages, and SignalR hubs |
| Python | Flask, FastAPI with its prefixes, Django, Django REST Framework, and Connexion if `add_api()` loads the OpenAPI file |
| PHP | Laravel, Symfony, Slim, and pages that a web server runs directly |
| Ruby | Rails and Sinatra, but not routes that a package adds, such as `devise_for` |
| GraphQL | Queries, mutations, and subscriptions from schema files and from JavaScript, TypeScript, and Python code, but not from Nexus, Pothos, `graphql-compose`, or `graphql-core` objects |
| Go | Not read |

Analyzer also reads the access checks that the source declares on a method, on a class, or centrally, for example `@UseGuards`, `[Authorize]`, `permission_classes`, or a Spring filter chain. They are a hint for the checks, not proof that access is protected.

Some parts can stay unknown, such as a prefix from an environment variable or an access check with an unusual name.

**Check "Not analysed" in the report.** It names files whose routes couldn't be read. Route checks don't cover them. If no routes were found at all, it names the web frameworks that Analyzer recognized. `scan-sources` and `score` don't show this.

Analyzer skips route checks for source files that the application only returns as text, and for TypeScript files that the production build leaves out. If it isn't sure, it checks the file. Scanners still read these files, and the survey can too.

### How reliable a finding is

The **Code check** line on each finding also names its reliability. It says how likely the weakness is real. Severity says how bad it would be. A Critical finding with low reliability is serious if it turns out to be real.

| Level | Meaning |
| --- | --- |
| High | A model review confirmed the finding, and the survey and verification both found it. |
| Medium | A model review confirmed the finding, but only one method found it, or an automatic check confirmed part of it. |
| Low | Nothing confirmed the finding, or verification contradicts it. |

High is not proof, because the model can confirm a false claim. Check low findings before you act on them, and high ones before you base a release decision on them.

### How injection findings are rated

Injection means that a value ends up in a query, command, template, page, URL, or file path and changes what it does. Examples are SQL injection, cross-site scripting, and path traversal. The rating depends on where the value comes from:

| Source of the value | Result |
| --- | --- |
| Outside, such as a request, the database, an uploaded file, another service, or settings that users can change | The finding keeps its rating. It counts as confirmed only if the code shows an unprotected path from the input to the affected code. |
| Unknown | Rated Medium at most and marked **Check first**. Check whether a value from outside can get there. |
| Fixed in the code or in configuration that users can't change | No finding. The place is listed under **Insecure practices without a finding**. |

A fixed value can change in a later commit, so parameterized queries remain the better fix.

#### Follow the data flow

If the review could trace the input, the finding shows it under **Data flow**:

- **Entry:** the route, and whether it needs a login. Whether the internet can reach it depends on your deployment.
- **Parameter:** the request field that carries the input.
- **Safeguard:** whether protection is missing, ineffective, or bypassed, and why.

One query can contain several values, and each is checked separately. A bound customer ID, for example, doesn't protect a sort field in the same query. Analyzer reads the code only. If the attack isn't verified, the card marks its steps as assumed.

On the console, `Dataflow` shows this review and its results.

#### What the review covers

Scanner rules look for unsafe SQL, commands, outbound requests, and file paths in Python, JavaScript, TypeScript, Java, Go, C#, PHP, and Ruby. For Kotlin and Dart, they cover selected mobile SQL calls. C, C++, Rust, Scala, and Swift have no rules of this kind, but the survey and verification can still find such weaknesses. In Python, JavaScript, and TypeScript, the rules also look for tools offered to a language model or an MCP client that pass an argument unchecked to such a call. They don't follow the argument into another file.

The review then follows the value through the code. The depth limits how far:

| Depth | What the review follows | Extra read rounds per job | Extra code excerpts per job |
| --- | --- | ---: | ---: |
| `quick` | Nearby code and direct callers | 1 | 12 |
| `standard` | Calls across files and writes to stored values | 3 | 24 |
| `thorough` | Other callers, transformations, and safeguards | 6 | 48 |

It can miss dynamic calls, generated queries, and writes through a framework. If a source stays open, the finding is marked **Check first** and has no CVSS score.

### Does a confirmed finding still need a runtime test?

Yes, if you need to be sure. The **Code check** line shows what reading the code found:

| Result | Meaning |
| --- | --- |
| ✅ Verified in code | The code shows how an attacker gets in, what they gain, and that protection is missing or doesn't work. |
| 🔶 Verified in code, depends on … | The same, but the attack also depends on something the finding names, such as a setting or the deployment. |
| ⚪ Weakness only | The weakness exists, but the review found no attack that works with it alone. The finding names what an attacker needs first. |
| ❔ Not decided | The code that was read isn't enough. The finding names what is missing. |
| ❌ Contradicted | The code speaks against the finding. The report lists it under **Dismissed by the code check** and doesn't count it. |

Start runtime tests with 🔶 findings and check the named condition. All results are a model's judgment. They don't change the severity, but only verified findings can have a CVSS score.

"Not at every location" means that the attack wasn't shown for all places of a combined finding. "Conditions not recorded" means that the review didn't say whether anything stays open, for example in results from earlier versions.

In the YAML result, see `code_check`, `code_proof`, and `exploit_prerequisite`.

### How a finding could be exploited

The list **How it could be exploited** answers three questions with links to the code:

- **Access:** Who can reach the weakness, and how?
- **Effect:** What does an attacker gain?
- **Controls:** What should stop the attack, and why doesn't it?

*Not shown in the reviewed source* means that the review couldn't find the answer. The entry then names what is missing. The list doesn't prove that the attack works in the running system. In the YAML result, it is stored as `exploit_path`.

### Where to find the results

- **In the report:** Each finding says which method found it. The appendix Verification Items lists the answers to all questions: problems first, then open questions and confirmed protections. It also names questions that were not examined.
- **On the console:** The `Code checks` row of the closing summary counts the results.
- **In SARIF:** `ruleId` is the ID of the verification question, if there is one. The finding ID is in the property `findingId`.
- **In `appsec-assessment.yaml`:**

| Field | Content |
| --- | --- |
| `found_by` | `survey`, `scanners`, or `verification` |
| `rule_ids`, `test_case_ids` | Scanner rules and verification questions behind a finding |
| `verification` | Verification results merged into a finding, with their `TCF-` IDs |
| `verification_contradicted`, `evidence_review_contradicted` | Set if verification or the evidence review contradicts a finding |
| `test_case_results` | All answers. `incomplete_aspects` names areas that the budget cut short. |
| `meta.evidence_follow_up` | Counts of the [follow-up](#follow-up-on-open-findings) |

A risky setting counts as an insecure practice, not as a confirmed weakness, because a setting alone doesn't show an attack. A setting in a file used only for local development is marked "Development only" and doesn't raise the verdict.

The [orchestration contract](internal/contracts/orchestration-actions.md#verification-jobs) describes how places are chosen and answers are checked.

## Spring Boot control coverage

For Spring MVC and WebFlux, Analyzer reads routes and access rules from the source:

| What | Coverage |
| --- | --- |
| Class and method mappings | Read, including lists of literal paths |
| Security filter chains | The first chain and rule that match a route, for literal paths |
| `@PreAuthorize`, `@Secured`, and JSR-250 roles | Read if enabled and written as simple expressions |
| Form login, HTTP Basic, and bearer tokens | Shown as separate ways to sign in, including the login route that Spring adds |
| Actuator endpoints | Read from `application` properties or YAML files, with the profile that exposes them |
| Custom matchers, conditional beans, global customizers, and legacy security adapters | Unresolved if their effect isn't clear from the source |

Functional routes and composed annotations are covered only in part. Actuator settings from environment variables, the command line, or a configuration server aren't read.

A configured rule doesn't prove that access is safe in production. The survey and verification check topics such as record ownership and input handling separately.

If Analyzer can't tell whether a route needs a login, `auth_required` in the YAML result is `null`. Tools that read this field must accept that value.

## Outbound service calls

Analyzer finds external services from HTTP, WebSocket, and RPC calls in the code. It recognizes common clients such as Axios, Requests, HTTPX, Spring RestTemplate and WebClient, .NET HttpClient, Go, Ruby Net::HTTP, and PHP cURL. It never contacts the services.

Custom wrappers and dynamically built clients can be missed. A dependency or an unused client configuration alone doesn't count. Local addresses and example domains are left out.

If only a call shows the connection, its authentication is unknown and it isn't clear whether it is used in production. The data label `Internal` is then only a placeholder.

## Sign-in through an identity provider

If users sign in through OAuth 2.0 or OpenID Connect, Figure 1 in the chapter Architecture Diagrams of the report shows the steps that the code contains: the sign-in, the token request, and the requests with the access token. Numbered hexagons name the method, such as authorization code with PKCE. A grey `0` marks public data, such as the provider's signing keys.

This works for any provider, such as Keycloak, Microsoft Entra ID, Okta, or Auth0. Analyzer looks at paths, settings, and library calls. Recognized libraries include:

- **Clients:** Spring Security, ASP.NET Core, passport, openid-client, Authlib, Go `oauth2.Config`, oidc-client-ts, MSAL, angular-oauth2-oidc, and keycloak-js
- **Token and session checks:** express-jwt, express-oauth2-jwt-bearer, express-openid-connect, keycloak-connect, `passport.authenticate`, and `jwtVerify`
- **Other sign-in methods in JavaScript and TypeScript:** HTTP Basic with express-basic-auth, API keys in `x-api-key`, passwords checked with bcrypt, bcryptjs, or Argon2 or in a SQL lookup, session lookups, and one-time codes with otplib

A provider address that comes only from an environment variable isn't recognized this way, and token checks in Java and C# routes stay unknown. The figure shows which method is used, not whether it is implemented correctly.

At `standard` and `thorough` depth, [verification](#verification) checks for insecure use. Depending on the part your application plays, it asks:

- **Sign-in at a provider:** Does each response belong to its request, are redirect addresses fixed, and does a sign-in join an existing account only if both belong to the same person?
- **APIs that accept a provider's tokens:** Are signature, issuer, audience, and expiry checked?
- **An authorization server of your own, or provider settings in the repository:** Are only exact redirect addresses and safe flows allowed? Analyzer reads Keycloak realm exports, if `realm` or `keycloak` is part of the file or directory name, and Terraform.
- **Tokens after the sign-in:** Are they limited to what the code needs, stored safely, renewed, and revoked?

What you set only at the provider stays an open question. The report names it in one line under the verification items.

## Known threats

List earlier findings and accepted risks in `docs/known-threats.yaml` of the assessed repository. Start with the [example](../examples/known-threats.yaml) or see the [schema](../schemas/known-threats.schema.yaml).

Analyzer uses them as a hint and still checks the code. `--skip-context` skips the business context but not this file.

## Custom abuse cases

Describe how someone could misuse your application, and `assess` checks whether the code allows it. Save the cases as YAML in the assessed repository, for example as `review/abuse-cases.yaml`:

```yaml
schema_version: 2
abuse_cases:
  - id: REPO-AC-001
    kind: descriptive
    title: Requester approves their own expense report
    check: Check whether an employee can approve an expense report they submitted, including through direct API calls.
    exclusions:
      - Reports below the amount that policy lets employees self-approve.
    open_questions:
      - Which amount, if any, may be self-approved?
    scope_qualifier:
      path_patterns: ["*expense*", "*approv*"]
```

Don't put secrets in the file. Analyzer stops before it sends a secret it recognizes, but it can miss unusual formats.

Then pass the file with its path relative to the repository root:

```sh
appsec-analyzer assess --repo /path/to/project --budget 20 \
  --abuse-case-file review/abuse-cases.yaml
```

- Commit the file so that it is also there when you assess a Git URL.
- Repeat the option for up to 32 files of at most 128 KiB each. It works with one repository per assessment.
- For regular runs, set `abuse_case_files: [review/abuse-cases.yaml]` in your [scan profile](profiles.md). The option replaces that list.
- Your cases run in addition to the built-in ones and those of your organization, also at `quick` depth. Organization settings can disable cases.
- `--abuse-cases` turns on the built-in cases at `quick` depth.
- A run checks up to 16 business cases you select and up to 16 others. A [scan profile](profiles.md#what-each-depth-does) can lower the second limit. Each case adds model calls.

Files in `docs/security/abuse-cases/` and `.appsec/abuse-cases/` are found without the option, but the depth and the application then decide which cases run.

The report shows confirmed and partly blocked attacks in detail. It lists undecided cases with the missing evidence, and cases that didn't run under "Not verified".

See the [case schema](../schemas/abuse-cases.schema.yaml) for all fields and [organization profiles](org-profiles.md#business-abuse-cases) for shared cases.

## Check dependencies for known problems

`--sca` compares the package versions in your lockfiles with the [OSV database](https://osv.dev/) of known vulnerabilities and malware:

```sh
appsec-analyzer assess --repo /path/to/project --sca
```

The report groups all affected packages into at most two findings:

| Finding | What it covers | Rating |
| --- | --- | --- |
| Dependencies with known vulnerabilities | Production packages with a High or Critical vulnerability and an available update. The finding names the three most important ones and the version to update to. | High. Doesn't change the overall verdict, because your application may not use the vulnerable code. |
| Malicious code in dependencies | Package versions reported as malware, including development packages | Critical. Makes the overall verdict critical. |

Confirm a malware report before you act on it. It can be wrong, or a private package can share the name of a malicious one. If it is correct, treat every machine that installed the package as compromised.

**What you get.** The section `Dependencies (SCA)` in the Management Summary shows the result, even if nothing was found. It also names direct npm dependencies marked as deprecated and common frameworks, such as Django or Spring Boot, whose support has ended. `sbom.cdx.json` lists every package found, in CycloneDX format. `meta.dependency_check` in the YAML result lists all affected packages.

**What it can't check.** Analyzer needs exact versions, so commit your lockfiles. The report names files without them and marks the SBOM as incomplete. Dependencies of tests, examples, and vendored code are left out.

**What it downloads.** The first run downloads [OSV-Scanner](https://github.com/google/osv-scanner) and its database, about 300 MB for npm. Later runs only update the database. Without a connection, Analyzer uses the saved database and shows its date.

**Privacy and cost.** The comparison runs on your machine and sends no code, package names, or versions. It uses no model.

If the check fails, the assessment continues with a warning. `--fail-on` ignores dependency findings.

## Secrets

Analyzer looks at secrets in two ways: which ones are stored in the source, and how the application handles them.

**Stored secrets.** Every assessment searches code and configuration files, including `.env` files, for passwords, keys, and tokens. This needs no model, and nothing is sent or tried out. All hits form one finding with file, line, and kind, never the value. It is rated High if a private key, a provider's token, or a password in a connection address is among them, otherwise Medium. It doesn't change the overall verdict. A secret that another finding already reports is only linked.

Likely test and placeholder values are left out, and the report says how many. The search can still be wrong in both directions, so read the places first. It doesn't cover the Git history and doesn't replace a full secret scan.

**What to do:** Replace a secret that is or was in use. Deleting it from the file is not enough, because it stays in the Git history.

**Secret management.** At `thorough` depth, [verification](#verification) asks for each component that handles secrets:

- Do secrets arrive in a protected way, and does the application stop when one is missing?
- Do purposes and environments use separate secrets, and who can read them?
- Can secrets be replaced without a code change, and do they expire?
- Do secrets end up in logs, build output, command lines, or images?

Reading a secret from an environment variable is not a finding, and neither is a repository without a secret store. What only the running system shows, such as whether keys are actually replaced, stays an open question. The report names it in one line under the verification items.

## Signs of a compromised repository

Every `assess` and `scan-sources` run looks for traces that known attacks leave in repositories. It uses fixed rules without a model, runs no code from the repository, and sends nothing.

| Sign | Why it is suspicious |
| --- | --- |
| Long runs of invisible characters | They can carry code that no reviewer sees |
| Encoded text that is decoded and executed directly | It hides what the code does |
| A GitHub workflow that hands over all secrets with `toJSON(secrets)` | A step can output every secret at once |
| A VS Code task or a coding assistant hook that starts when the project is opened | It runs a command before you have read the code |
| A lockfile entry that loads another package than its name says | It installs code nobody chose |
| Lockfiles with different checksums for the same package version | One of them points to altered content |
| A dependency loaded over `http://` or `git://` | Others on the network can replace it |

`assess` lists the places in one finding rated High. It doesn't change the overall verdict. An automatic start command alone is only a note under Scope, because many projects use one.

**What to do:** Each sign can have a harmless reason. Read the places first, and don't open the project in an editor that trusts it. If nobody can explain a place, treat every machine and pipeline that ran the code as compromised and replace its credentials.

**Limits:** No sign doesn't mean that the repository is clean, because new or well-hidden attacks can be missed. The lockfile comparison covers npm, Yarn, and pnpm, and doesn't ask the public registry. Unencrypted sources are also found in requirements files, `poetry.lock`, and `uv.lock`. Lockfiles of tests, examples, and vendored code are left out.

Scope also names files that couldn't be read, dependencies from Git or a web address, and lockfile entries without a checksum. `scan-sources` shows the signs on the console and in `compromise_signs` and `compromise_notes` of its JSON result.

## Application address

Attack steps and checks in the report show full URLs, so you can try them directly. If you pass `--base-url`, they use its host. Otherwise Analyzer looks in the source for the application's own address, such as an allowed host, a public URL, a sign-in redirect, or an ingress. It never contacts an address it finds there, and no finding or score depends on it.

If the source names none or several, the URLs start with the placeholder `https://<application-host>`, because Analyzer can't tell a test system from production. Names that could mean another service, such as a plain `base_url`, are left out, so an address can be missing. All URLs use the same address, which can be wrong for an application whose services run under different ones.

`meta.declared_addresses` of the YAML result lists all addresses, published ports, and load balancers with their locations. It can contain internal host names, and so can the URLs in the report.

## Check the deployment's HTTPS settings

With `--base-url URL`, `assess` also checks the TLS settings, certificate, and security headers of your deployed application. It sends one anonymous GET request, follows no redirect, and doesn't read the page body. No model sees the result. The [`check-https` command](../README.md#check-https-https-settings-of-a-deployment) does the same check on its own.

Add `--expected-exposure` to say who should reach the application. `--pentest-target` is a separate setting and doesn't start this check.

**In the report,** the Management Summary has the table Platform & Deployment Checks, and an appendix explains the values. Missing protections become one finding rated Medium at most. Findings on related topics link to it. No other score changes. Tools find the result in `meta.deployment` of the YAML result.

**If the check fails,** the assessment continues with a warning. An invalid URL, such as one with credentials, stops the run. `--resume` reuses a completed check for the same URL.

The check doesn't test which other TLS versions or cipher suites the server accepts.

### Check that you tested the right page

The result applies only to the response the server sent. Look at the status and type first:

| Response | What it tells you |
| --- | --- |
| HTML page (2xx) | All browser protections can be checked. |
| JSON (2xx) | The type and caching can be checked. For sensitive data, look for `Cache-Control: no-store`. |
| Redirect, empty, or another type | Says nothing about how a normal page is protected. |
| 401 or 403 | Anonymous access was denied. The headers may belong to the sign-in page. |
| 404, 405, or another error | Check the URL. With 502 or 504, or a 5xx through a proxy, it isn't clear whether the application was reached. |

Only successful HTML and JSON responses can lead to a finding about missing headers. The report shows the request, the status, and the headers that were checked. It leaves out cookie values and hides query values.

### Certificate expiry

| Days left | Result |
| --- | --- |
| More than 30 | OK |
| 8–30 | Notice: confirm that the renewal is planned |
| 7 or fewer | Warning: act now |

An invalid certificate stops the request.

### Interpret browser protections

`observed` means that the server sent a setting. `restricted` means that the setting limits a specific behavior. `not set` and `not checkable` aren't defects by themselves.

- **Content Security Policy (CSP):** On HTML pages, checks inline scripts, event handlers, and code from strings separately, so one can be blocked while another is open. It also covers embedding, forms, and base URLs. A report-only policy blocks nothing. Trusted hosts, nonce quality, and policies in the page body aren't checked.
- **HSTS:** Below 180 days is weak, and below 365 days gives a notice. A short time can be intended during rollout. Preloading is optional.
- **CORS:** `*` allows anyone to read public responses. Together with credentials, it doesn't work. The check can't tell whether the server accepts any origin.
- **Cookies:** Checks `Secure`, `HttpOnly`, and `SameSite` of the cookies in this response. Over HTTPS, a missing `Secure` is weak. A missing `HttpOnly` is a notice, but session cookies should have it. Cookies set after sign-in aren't covered.
- **Optional policies:** Permissions-Policy, COOP, COEP, and CORP are described if present.

The report and `check-https` suggest a fix for each weak or missing protection.

## Test the findings in the running application

`verify` starts [AppSec Verifier](https://github.com/appsec-foundry/appsec-analyzer/blob/main/verifier/README.md) for a finished assessment. The Verifier sends requests to the application and reports which findings it could reproduce. Test only applications you are authorized to test.

```sh
appsec-analyzer verify ~/assessments/project/appsec-assessment.yaml --url http://localhost:3000
```

- The Verifier is installed separately. If it is missing, `verify` shows the installation command and ends.
- Everything after `verify` goes to the Verifier unchanged. `appsec-analyzer verify --help` shows its commands and options, and its [command guide](https://github.com/appsec-foundry/appsec-analyzer/blob/main/verifier/docs/cli.md) explains them.
- Without an assessment, `verify` proposes the latest one in the default results directory and asks before it uses it. Name an assessment that you wrote with `--output`.
- Without a terminal, for example in CI, name the assessment and give the [settings the Verifier would ask for](https://github.com/appsec-foundry/appsec-analyzer/blob/main/verifier/README.md#run-without-questions-ci).
- The Verifier uses its own model calls and limits, outside the assessment's budget. It shows its plan and sends requests only after confirmation.

### Start the tests after an assessment

When `assess` ends with findings in an interactive terminal, it asks whether to set up the test now. Enter `y` to start the Verifier for this assessment. It asks for the URL and the sign-in of test accounts, shows its plan, and sends nothing before you confirm. With Enter, nothing starts and you get the command for later. Your answer doesn't change the exit code of `assess`.

The checks at the start say whether the Verifier is installed and what it isn't ready for, such as XSS tests without Playwright. You can add what is missing with the command shown while the assessment runs. `appsec-analyzer verify check` shows all parts.

`--skip-verify` leaves out this check and the question. There is also no question in CI, without a terminal, or with `--quiet` or `--non-interactive`. The closing summary then shows the command.

## Guide for penetration testers

`--pentest-guide` writes a guide for penetration testers, without model calls. Use it with `assess` or create the guide later from a finished assessment:

```sh
appsec-analyzer export --assessment ~/assessments/project \
  --output ~/assessments/project-guide --pentest-guide
```

`pentest-guide.html` is a short worksheet, and `pentest-guide.yaml` holds the same content with every detail. The guide concentrates on what the code could not settle:

1. **Prepare:** the test accounts you need.
2. **Settle the open findings:** the most severe first, each with the goal of the test, what is open, and the recorded request, comparison and expected result. Critical and High findings have full instructions, the others a table row. Where no request was recorded, the guide gives the check that a fixed application must pass.
3. **Answer what the code left open:** code and security checks without a decision, questions for the team, and entry points for which the code does not show whether they need a login.
4. **Try the open abuse cases:** attack steps the code could not decide, and cases that depend on open findings.
5. **Explore what was not examined.**
6. **What you can skip:** findings that the code already verifies, and those that no test of the running application can settle, such as dependency versions or unpinned images.

Where the assessment recorded no request or entry point, the guide says so. It doesn't include results of `verify`. It gives no permission to test and describes attacks, so treat it like the report.

`--pentest-tasks` is a different export: it writes tasks for automated testing tools.

## Review an assessment with AI

`review` opens Claude Code or Codex with a finished assessment, so you can ask questions and plan fixes:

```sh
appsec-analyzer review /path/to/assessment
appsec-analyzer review /path/to/assessment --with claude
appsec-analyzer review /path/to/assessment --with codex --preview
```

For example, ask "Explain F-003 and its evidence," "Which mitigations should we do first?" or "Prepare a fix and tests for F-003."

**Before you start:**

- Install the assistant and sign in. `APPSEC_CLAUDE_EXECUTABLE` sets another command for Claude Code; shell aliases don't work. See [provider access](configuration.md#provider-access) for gateways.
- Use `--with` to choose the assistant. Without it, `review` picks the one that ran the assessment or asks.
- Use `--preview` to see the instructions and context without starting the assistant.

**Cost and data:** The assistant uses its own account and model, outside the assessment's budget. It decides which files it reads and sends to its provider. `review` refuses a report that contains a recognized secret. It also refuses unfinished or modified results.

**Permissions:** Codex starts read-only and asks before changes. Claude Code starts in plan mode. Project settings, `CLAUDE.md`, and hooks from the repository aren't loaded, but your own settings are. How well the assistants enforce this hasn't been tested live. For a fix, ask for the change explicitly and make sure that the source still matches the examined version. The saved assessment doesn't change.

The session needs an interactive terminal and ends after four hours. Exit the assistant to return.

If a newer Analyzer created the result, `review` asks you to update. With pipx, it can run the update after you confirm. Then start `review` again.

## Exports and compatibility

`export` creates other formats from a finished assessment without model calls:

```sh
appsec-analyzer export --assessment /path/to/assessment \
  --output /path/to/new-export
```

This writes HTML and YAML. Change the selection with:

- `--svg` or `--pdf` to add diagrams or a PDF
- `--pentest-guide` to add a [guide for penetration testers](#guide-for-penetration-testers)
- `--formats` to choose the formats yourself, such as `--formats markdown yaml`

**Requirements:**

- The assessment must be complete and unchanged, and its directory must be private (mode 0700) and belong to you.
- The output directory must not exist yet. Its parent must exist, and it must lie outside Git checkouts and the assessment.
- Markdown, HTML, and PDF need the saved Markdown report. After a run with `--no-markdown`, use `--formats yaml svg`.
- PDF needs WeasyPrint and shows Mermaid diagrams as code.
- A file can have up to 64 MiB, and all files together up to 128 MiB.

If the export fails, the exit code is 2. Try again with a new output directory. The saved assessment doesn't change. Results from old versions without `.assessment-state.json` need a migration or a new assessment.

Use YAML if you need all data. SARIF and pentest tasks contain only a selection of the findings, and Threat Dragon contains only a simplified diagram. `results` checks whether published files are unchanged.

### Export individual SVG diagrams

For diagrams alone, run:

```sh
appsec-analyzer export --assessment /path/to/assessment \
  --output /path/to/new-export --formats svg
```

They go into the `diagrams` folder:

| File | Shows |
| --- | --- |
| `data-flow-F-007.svg` | How the input of a finding reaches the affected code, why the safeguard fails, and the fix |
| `abuse-case-AC-T-002_F-005_F-013.svg` | The steps of an attack, the result of each step, and the fix that stops it. The name lists the findings involved. |

Diagrams can contain file paths, routes, and code lines, so share them as carefully as the report. Lines that may contain a secret are left out.

- An amber dashed box marks a part of the flow that the review couldn't establish.
- P1, P2, and so on mark separate paths to the same code, each with its own safeguard.
- Results from earlier versions and combined assessments of several repositories show the file and line instead of the code.
- Findings without a recorded flow and abuse cases without recorded steps have no diagram. Injection findings always have one.

#### Read diagrams with a tool

The JSON output of `export` lists the files. `abuse_case_findings` lists the findings of each abuse case. Use it instead of the file name, because the name changes with the findings and shortens long lists, such as `_and-4-more`. If you combine several assessments, use the `run_id` as well.

| SVG attribute | Content |
| --- | --- |
| `data-kind` | `data-flow` or `abuse-case`, on the root element |
| `data-step` | One step, with an `id` such as `F-007-input` or `AC-T-002-step-1` |
| `data-from`, `data-to` | The steps that a connection joins |
| `data-file`, `data-line`, `data-repository-id`, `data-sha256` | Source location. The last two can be missing. |
| `data-status="not-established"`, `data-gap="true"` | A safeguard or step without evidence |
| `data-path` | One path, with `data-name` (input), `data-source`, `data-safeguard`, and `data-steps` |
| `data-paths` | The paths a step or connection belongs to, separated by spaces |
| `data-verdict`, `data-unverified`, `data-finding-id` | Result and finding of an abuse-case step |
| `data-participant`, `data-mitigation-id` | A party in an abuse case and the fix that stops it |

### Other workflows

- [Security score](security-score.md): a quick, limited rating without model calls
- [AuthNZ review](authnz-review.md): checks sign-in and access rights through Claude CLI, without an assessment
- [Threat Analyst](threat-analyst.md): checks a single abuse case
