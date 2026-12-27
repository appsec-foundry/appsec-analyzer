# Complete security assessment

Use `assess` to review a system’s architecture, source code, and configuration. It makes model calls and writes a report. Start with [Run an assessment](#run-an-assessment) for examples. [Preflight checks](#preflight-checks) describes what `assess` verifies before it starts.

## Preflight checks

Before `assess` clones a repository or calls a model, it checks that it can read your repositories and that the provider is set up. A failed check stops the run with exit code 2. The checks run again on `--resume`, because earlier access can be revoked. `--quiet` hides progress, but failures and notices about data use and spending stay visible.

`assess --skip-preflight` skips the repository, link, and provider checks for one run. Errors then appear at the clone or at the first model call. Source admission, the clone's credential and destination controls, and the host CLI version and isolation checks still run.

To run the same checks without an assessment, use `preflight`. It needs no output directory. With `--json`, the result goes to stdout and progress to stderr.

```sh
appsec-analyzer preflight --repo /path/to/project --profile claude
appsec-analyzer preflight --repo https://github.com/your-org/your-project.git --profile codex --json
```

Repository checks:

- A local selection must be a top-level Git checkout or a [directory without Git](#directories-without-git). A `.git` that has content but cannot be read fails the check.
- Remote repositories are checked with `git ls-remote` for `HEAD`. This needs Git 2.34 or later, times out after 30 seconds, and downloads no source. It uses the same credentials, destination restrictions, TLS checks, and trusted SSH host keys as cloning.
- An empty repository, or one without a commit on the default branch, fails.
- A failed check names the cause when Git reports one: a host name that cannot be resolved, an unreachable host, a refusing proxy, a rejected TLS certificate or SSH host key, a refused SSH login, a rejected token, a missing login, a missing repository, refused access, a redirect, a request limit, or a server error.
- If an HTTPS URL without `.git` fails, the check tries it once with `.git` and shows the URL that worked. See [Configuration](configuration.md) for when it skips this attempt.
- Git often reports a missing private repository and missing permission in the same way, so Analyzer cannot always tell them apart. A later clone can still fail.

Links between several repositories:

When you select several repositories, `assess` checks after cloning, and before the run starts, whether each repository connects to the others, directly or through another selected repository. It reads only the selected source, makes no model call, and sends nothing. These signals count as a link:

- a host that one repository names and another declares as its repository, package, service, workload, or image name,
- a route that one repository serves and another requests,
- a dependency on another repository's package,
- a queue or topic name that both use.

If a repository has no link, Analyzer names it. A missing link does not prove that the repositories are unrelated, and the run still writes one combined report. In an interactive terminal, only `yes` continues. Any other answer stops before the run starts and leaves nothing to resume. In CI, without a terminal, and with `--non-interactive` or `--quiet`, Analyzer shows a warning with the start checks and continues.

The check does not run for one repository or with `--skip-preflight`, `--resume`, or `--rebuild`. Repository text can create or hide a link, so the check guards against selecting the wrong repositories by mistake. It does not prove that they belong together.

Provider checks:

- **OpenAI** requests the [metadata](https://developers.openai.com/api/reference/resources/models/methods/retrieve) of each configured role model.
- **LiteLLM** reads the gateway's `/v1/models` list, including a configured endpoint prefix.
- **Bedrock** checks the credential format and a verified TLS connection to the regional endpoint.
- **Claude CLI** checks the login status, or that API or OAuth credentials are present.
- **Codex CLI** checks its minimum version base, required isolation options and features, and the local ChatGPT login.

The OpenAI and LiteLLM requests send model names and credentials to the provider, but no source and no generation request. Missing models, rejected credentials, unreadable metadata, malformed replies, and connection failures stop the start. None of these checks proves that you may run a model, that quota is left, or that the assessment will be good. The output says what was not verified.

`assess` does not run a separate generation test before the analysis.

To test real generation, `preflight --test-model` sends one short synthetic message to the survey model (the primary model). You authorize it with a separate limit:

```sh
appsec-analyzer preflight --repo /path/to/project --profile claude --test-model --budget 0.10
appsec-analyzer preflight --repo /path/to/project --profile codex-cli --test-model --max-calls 1
```

- `--test-model` exists only on `preflight`.
- Profiles with a USD budget need an explicit `--budget` of at least USD 0.01. The default budget does not count. Codex CLI needs `--max-calls 1` and uses one exchange of your ChatGPT plan allowance.
- The message contains no source and no project context, and grants no tools. It uses the primary model and its reasoning effort.
- The exchange has a 30-second limit and is not retried. API tests cap the output at 1,024 tokens. A very small budget or token limit can keep the test from finishing.
- The test budget does not raise the budget of an assessment. Other role models, assessment quality, and future quota stay unverified. `--json` prints `assessment_status: not_run`, and no assessment state or report is created.

Keys that cannot read model metadata can still use this test to diagnose the primary model. Other roles then get only TLS checks. Starting an assessment automatically still needs metadata access.

## Run an assessment

`appsec-analyzer assess` analyzes one or more local Git checkouts, directories without Git, or explicitly selected Git URLs as one system. It uses Claude CLI by default. Analyzer captures a fixed source copy, runs analysis roles, checks their output and evidence, and publishes a report after validation.

The report covers components, data flows, trust boundaries, controls, weaknesses, abuse cases, prioritized findings, and fixes. It describes the captured source. Production behavior and business intent still need human review.

Each finding card shows the affected code lines and the fix with its priority, effort, steps, and a check. A fix that several findings share stands in full on the first of their cards, and the Mitigation Register lists the fixes by priority with links to their cards. Review tasks keep their own instructions and open questions. A weakness category alone does not add an example or a check.

After the findings are final, a further model step proposes a change to the vulnerable lines of each finding with a source location. The change builds on what the project already uses and, with a requirements catalog, on its requirements. The step uses the evidence-review model with one or more calls per component, reads only source of the assessed repositories with secrets masked, and adds model cost that has not been measured yet. A card shows the proposal only when its lines match the examined source and the helpers it names exist there; otherwise the card keeps the steps. Next to a proposed change, the steps without code fold away, and the card shows the check for the change. When an existing control may already prevent the finding, the card names the control and how to confirm it instead. Proposed changes are untested, so review them before you apply them.

For findings that a request or other input reaches, the analysis records `verification_context` in `appsec-assessment.yaml` where the source supports it, with source-cited query construction, input processing and filter order, existing controls, prerequisites, and expected observations with control experiments. Missing facts stay explicit. If a survey, investigation or open-review response omits the context, its finding receives an empty variant list and an unresolved reason; this does not mean the finding is untestable. The findings overview counts the findings with variants, without a variant, and without details. These counts describe test plans, not test results. The details themselves, including open questions for the test, are only in the YAML. Each route or input variant keeps its own context, including in pentest-task exports. This helps a separate authorized runtime test; Analyzer does not contact the target, and these hypotheses do not establish exploitation or grant permission. Older assessments remain readable without it.

Findings and their instances retain known `route_ids`, resolved through `attack_surface[].route_ids`. The published inventory includes evidenced resource-generator routes used during verification. IDs are unique across the selected repositories, and source locations retain their repository names. Unknown authentication remains unknown. Separate runtime variants do not define an executable write/read workflow; a runtime verifier must establish that proof separately.

The run-statistics appendix and YAML `analysis_contributions` block compare original survey evidence with verification, including locations inside combined findings. They also show evidence-review decisions and changes made by abuse checks, alongside attributable costs. Repeated locations count once per step. Different anchors can describe the same problem, so an additional location is not a count of independent new weaknesses. Missing comparison data, subscription costs, and unavailable accounting are shown as unknown. Older saved assessments may have no contribution block; opening or exporting them does not repeat analysis.

Abuse checks receive current source excerpts and valid evidence already recorded for their bound findings. They examine remaining attack prerequisites separately. Existing evidence never proves a whole chain. A previously unresolved finding changes only when an explicit finding review addresses that uncertainty with admitted evidence; a blocked step about another operation does not refute the original finding. Confirmed and unresolved model-derived cases remain in the report and YAML.

```sh
appsec-analyzer assess --repo /path/to/project \
  --budget 20 --assessment-depth standard
appsec-analyzer assess --repo /path/to/service --repo /path/to/client \
  --profile claude --budget 30 --output /private/system-assessment
```

One assessment covers up to 16 repositories. Together they may hold at most 64 MiB of source, and each at most 20,000 files.

The supported depths are `quick`, `standard`, and `thorough`. If you give no depth and no profile sets one, `assess` asks in an interactive terminal. The question shows each depth's spending limit, relative cost and runtime, and what it verifies. Enter selects `standard`. A resume keeps the saved depth unless you specify another depth. For a new run with `--non-interactive`, `--quiet`, in CI, or without a terminal, the default is `standard`.

The depths change work limits and select the matching model configuration within `--profile claude|codex`. With the default `claude` profile, `--model` pins all roles. `--stride-model` (the survey's model), `--triage-model`, and `--merger-model` override single roles. `--reasoning-model` sets these three roles together, for example `opus-cheap` for Opus only when merging. Check [model selection](model-selection.md) before spending.

Before analysis, the startup header shows the effective settings in three groups: Run, Scope, and Workflow & results. It covers billing, budget or call limit, depth, time, parallelism, models, and output formats. `--verbose` adds the role models and budget details. Skipped trust checks are always shown. `--quiet` hides the header, but the structured progress feed keeps the scope information.

The Scope group has four rows, followed by the trust-check result. With `--base-url`, a further row after Focus names the [HTTPS check](#check-the-deployments-https-settings), and with `--sca` a row names the [dependency check](#check-dependencies-for-known-problems). For a run with three enabled cases from one selected file, it shows:

```text
Focus: Security design, code, and configuration
Abuse cases: Built-in + 3 user-supplied (review/abuse-cases.yaml)
Coverage: Depends on models, context, depth, and budget
Excludes: SCA/CVE scanning, comprehensive secret scanning, and runtime testing
```

The abuse-case row counts the enabled definitions loaded at startup, before Analyzer checks whether they apply. It separates built-in, organization, and user-supplied cases and counts each file once. It says `skipped` with the reason when the run checks no abuse cases and `None loaded` when no definitions are active. Cases that a model derives later at thorough depth are not counted. Loaded definitions do not prove that business logic was checked. The result lists completed checks, unresolved cases, and omitted work separately.

Weaknesses in supply chain and secret handling can still be found in source and configuration, and secret masking and result checks stay active. Except for the versions compared with `--sca`, these checks do not replace a dependency vulnerability scan or a full secret scan of the repository and its Git history. Apart from the one request of the HTTPS check with `--base-url`, no tests run against the application itself.

Use `standard` as a starting point, also for business logic analysis. `thorough` can find additional problems, but more expensive early analysis can leave less budget for verification and for combining related findings. More findings or abuse cases do not by themselves mean better coverage. See [the measured depth comparison](model-selection.md#choosing-a-depth) for costs and limits, and check the run summary for skipped model work.

For `claude` and `codex`, the spending limit for `assess` is USD 12, 20, or 40 by default for `quick`, `standard`, or `thorough`. Change it with `--budget USD`; `--hard-budget` is an alias. The CLI prints the selected limit before it starts. The controller reserves the cost of completion work before optional model calls, and it records an unavailable cost as a conservative charge.

Control analysis, trust-boundary review, the survey, verification, and abuse-case checks each run up to four jobs in parallel by default. Codex CLI keeps four even when the number of components divides by three. Other non-subscription profiles use three in that case. The built-in Copilot profile sets one. Set `max_parallel` in a scan profile or pass `--max-parallel N` (1 to 16). The CLI value wins and applies as given. The run header shows the value, and the time reserve uses it. Near the spending limit, calls reserve what their kind of job has cost in this run instead of the full per-call amount, so jobs keep running side by side. The limit itself stays fixed.

For the OpenAI API, use `--profile codex` with `--assessment-depth`. The profile supplies the connection, model, reasoning, and output cap for that depth, so `--host` is not needed. Claude role overrides do not apply. Older `--host` and depth-profile calls still work; see [model selection](model-selection.md).

### Directories without Git

`assess`, `scan-sources`, `score`, and `audit-requirements` accept a local directory without Git. `authnz-review` and `analyze-threats` still need a Git checkout.

A directory counts as without Git when it lies in no Git repository and has no `.git`, or only an empty `.git` directory. A subdirectory of a Git checkout is rejected, and so is a `.git` that has content but cannot be read. Repair or remove such a `.git`.

- **Result directory:** `--output` is required and must be outside the selected directory. Analyzer writes nothing into the selected directory.
- **Which files count:** A `.gitignore` applies as in a Git checkout. Without one, Analyzer prints a notice and nearly every readable file counts as source, including build output and dependencies. This raises cost and sends more to the model. Add a `.gitignore` before you start. Files with secret names, such as `.env` or `*.pem`, stay out in every case.
- **Temporary copy:** Analyzer copies the files into a private temporary directory and removes the copy after the run. After a hard stop the copy stays, and the next run says so.
- **State of the source:** The assessment covers the directory as it was at the start. Later edits do not reach the run. `--resume` continues only if the content is unchanged.
- **Report:** The report names the source as a directory without Git and shows no commit.
- **Limits:** The limits for checkouts apply: 20,000 files and 64 MiB of captured source.

### Git URLs

`assess` also accepts HTTPS and SSH Git URLs. Analyzer clones the repository and analyzes only that copy. For private repositories, see [Git repository access](configuration.md#git-repository-access).

- **Result directory:** Without `--output`, results go to the same private directory as a local clone of that repository would use. An HTTPS URL and an SSH URL of one repository share it. A run on the URL and a run in your own clone therefore continue the same assessment. Pass `--output` to keep them apart.
- **What is cloned:** Only the latest commit of the default branch, without Git history. You cannot choose another branch, tag, or commit. To assess one, clone it yourself and pass the local checkout to `--repo`.
- **Temporary copy:** The clone goes into a private temporary directory and is removed after the run. After a hard stop the clone stays. The next run with the same URL and result directory then stops and names the directory to remove.
- **Which commit:** In the console, the `Checkout` row under `Pre-run checks` shows the cloned commit. The report names the commit and the URL.
- **Continuing a run:** `--resume` clones the repository again. If the default branch has changed by then, the run starts over and repeats every model step. For a repository that changes often, clone it yourself and assess the local checkout, so that a paused run can continue.

### Rate limits and connection failures

Provider rate limits, connection failures and server errors pause all new model calls together. Calls already running may finish. After the wait and those calls have settled, one pending model call checks recovery before the other workers restart. This uses an existing job, without an extra test call. Failures without a charge allow up to three shared retries, after 15, 60, and 180 seconds or the provider's valid `Retry-After` delay. Concurrent failures share that allowance and can exhaust it sooner. Calls that incurred a charge have stricter limits. CLI providers that give no reset information use the default delays.

The run pauses with exit code 3 if a wait would exceed three minutes, time runs short, or the retries are used up. This also applies to optional jobs: a persistent outage pauses the run instead of creating coverage gaps. Accepted work is saved; unfinished jobs get no accepted result and can be retried. Check your connection or wait for provider capacity, then repeat the command with `--resume`. The original time limit and compatibility checks still apply; the wait does not count against the time limit.

If rate limits keep returning, run fewer jobs in parallel. Repeat the command without `--resume` and with the smaller `--max-parallel` value that the pause message names. A changed `max_parallel` cannot resume the paused run, but the new run reuses its accepted jobs.

Claude host diagnostics distinguish explicit DNS failures such as `EAI_AGAIN` from connection errors, connection timeouts and server errors. A server error alone does not establish a network outage. Analyzer cannot interrupt the CLI's internal connection retries before it reports a failure, so the first warning can still take several minutes. Login, quota, certificate, configuration, request and unknown errors are not retried. Invalid model answers retain their separate correction and fallback rules.

### Progress and diagnostics

Below the verdict, the closing summary names up to five key security concerns from the report’s Management Summary with their finding IDs. The order does not express severity. These lines name concrete weaknesses, so restrict access to CI logs and a saved `console.log` as you would for the report.

The closing summary uses the same finding counts as the report’s Management Summary. When the findings register has different counts, it lists those separately: the summary counts insecure-practice sites under their weakness and includes each design risk once. Verification counts check results, rather than findings, and distinguishes component checks from repository rule checks. Its outcome counts include checks without findings, inapplicable checks, and disabled checks.

If the budget cannot cover an optional model job, progress shows a `Coverage gap` warning with the role and the reservation. Failures that use a fallback are also shown without `--verbose`. Progress percentages estimate completed work, rather than elapsed time; the remaining-time estimate changes as jobs finish. Phase totals separate work that was checked, left unresolved, or skipped. A checked abuse case can still be inconclusive. The closing summary repeats review coverage, including unchecked abuse cases; partial verification and a partially blocked attack are separate results. The final summary lists concrete omissions and unresolved checks once under `Coverage`. Notes about importing an earlier assessment appear separately under `Run notes`. A published report does not mean that every optional check ran, even at thorough depth. `--quiet` hides live progress.

The abuse-case phase lists its cases, and later their results, in up to three groups. `Technical` holds the built-in technical cases. `Business` holds the built-in business cases and the ones the model derived. `Custom` holds cases from your organization, your repository, or the files you selected, whatever they check. A group without cases is left out. All cases run side by side, so the groups do not show an order of checks.

Progress shows the role, elapsed time, and activity of each model call. `No progress update` means that the call is still running but has sent no recent update. It does not show that the model is idle or that the API has a problem. Hosts without activity events say so. On an interactive terminal, such messages stay in the one refreshed status row. Plain logs print the notice once until the call changes state. Connection interruptions and timeouts are shown as separate warnings. Codex transport failures are described in [Codex CLI setup and recovery](profiles.md#use-your-chatgpt-plan-with-codex-cli).

`--verbose` adds job, repository, and call IDs and the reasons for corrections. For program files outside all components, which the final summary counts in every run, it also shows sample files from the ten largest directories. The report keeps directory counts.

`--console-log` also saves what the run prints as `console.log` in the output directory, readable only by you. The file starts once the run has accepted the output directory, so a refused start writes none, and the closing summary names it in a `Console` row. It leaves out the live status line and what you type at a question. By default it has no colour codes. With `--console-log color` it keeps the colour the console shows, which `less -R console.log` displays. `--console-log html` writes `console.html` instead, a page that shows the same colours in a browser; it runs no script and loads nothing from elsewhere. Colour needs a terminal or `FORCE_COLOR=1`. `--resume` continues the file, and every other run with the option replaces it. If a link or anything other than a regular file has that name, Analyzer writes no log and says so, and the run continues. Check the log before you share it, as you would the console output.

If optional jobs finish without accepted results, the closing status says that some checks are incomplete. Warnings group those jobs by role and failure cause and give the number of affected jobs and components. `--verbose` also lists each job. The private `.run-issues.json` file keeps every affected job, without repeating its entry in the default closing output. Distinct errors remain visible. Coverage counts follow the existing source-assignment exclusions: vendored libraries, test mocks and type declarations excluded by those rules are not unassigned application code.

For a completed assessment with missing checks, inspect the diagnostics before repeating work. A new assessment makes additional model calls; use a new output directory to preserve this report. A generic `--resume` hint does not guarantee that only the missing checks will run, especially after the Analyzer version or settings change.

Every assessment writes private diagnostics to `.assessment-work/diagnostics/attempt-*/events.jsonl` in the output directory. They record job outcomes, call timing, failure codes, and validation reasons. They contain no prompts, source excerpts, model answers, or raw stderr. Warnings that scanners and other steps printed although they finished, such as entries they skipped, are in `step-warnings.log` in the same directory. That file can name source files; recognizable secrets are masked. Each file stops at 8 MiB. `--resume` keeps earlier diagnostics in separate attempt directories, and `--rebuild` removes the working directory. Diagnostics explain failures of execution. They do not show that a finding is correct. Check them before you share them.

When an analysis job fails, the assessment also writes a private debug file, `failed-jobs.json`, in the same attempt directory. The stop message or the closing summary names it. It covers every failed job, whether the run stopped or finished with missing checks. For each job it holds the exact requests, every model answer, each rejection with the Analyzer check behind it and that check's code, and, for calls that stopped, the failure code, timing and host message. It also names the Analyzer version, profile, models and analyzed commit. You can give it to a coding assistant to find out whether Analyzer, the model, or the host caused the failure. When the cause can be a defect in Analyzer, the stop message also has a `Report bug` row with the installed version and a link to [Report a problem](../README.md#report-a-problem), which says what to include and what to leave out. Do not attach the debug file to an issue.

The same file is written when a scanner, another step or Analyzer itself fails and stops the run. Its `run_error` entry then holds the error with its message, the full traceback and the end of the scanner's output. An error before the run holds its output directory, for example during the start checks, leaves no file.

When the model provider or a gateway rejects a call and the run stops, the stop message names the failure code, the HTTP status and the host's exit code. With Claude CLI it also shows the provider's own error message in a `Provider` row, for example `API Error: 422 Budget has been exceeded!`. Analyzer removes control characters, masks recognizable secrets and shows at most 300 characters. The message can still contain account names, cost figures or parts of the request, so check it before you share console output or CI logs. It appears only in the stop message and the debug file, not in the diagnostics, reports or saved results. Other hosts show the code only. If the run replaced optional checks, repeated model calls or used answers of a fallback model before it stopped, `Earlier` rows in the stop message say so.

Unlike the diagnostics, the debug file contains requests with source excerpts and model answers. Secrets are masked, and Analyzer sends the file nowhere. If you give it to a different model provider than the one that ran the assessment, that provider receives your source code. A job too large for the 16 MiB file moves complete into its own `failed-jobs.<job>.json` file next to it; requests and answers are never shortened. A cancelled job and a spent budget are not failures and write no debug file. Without private diagnostics there is no debug file either.

An analysis job usually allows up to six exchanges with the model, including source requests, the result and corrections. At thorough depth, an evidence review that includes injection findings and every [follow-up on open findings](#follow-up-on-open-findings) allow up to nine. A valid result ends the job at once. If no result passes validation, the job stops. The error message names the analysis role, the component, and the batch, and gives the number of exchanges, source-read rounds, and rejected results. A source-coverage failure says whether a source line was not read or a decision cited the wrong source. Each `Attempts` row names the Analyzer check that rejected the result, as file, line and function, and the correction that followed. A correction is either a full new result or a fix of only the cited lines. The diagnostics record the same under `attempt_trail`. Other stops name the Analyzer check in a `Check` row. A schema violation names the field, the rule and the schema rule path. A larger overall call budget does not raise the limit per job.

Accepted steps stay saved. With unchanged source and settings and enough time left, repeat the command with `--resume`, not `--rebuild`. If the same rejection repeats, find the cause before you try again.

Discovery accepts claims about interfaces only if the cited source supports them. Repeated invalid answers can stop the run even when the provider responds normally. See the [orchestration contract](internal/contracts/orchestration-actions.md) for the execution rules.

If Analyzer code or analysis resources change during a run, a warning says that results may combine versions and that the run continues. If the version check cannot finish, the warning says that a consistent version cannot be confirmed. Do not change the installation during an assessment. Afterwards, `--rebuild` with a stable installation regenerates the results from one version. It discards earlier model work and makes new model calls against your budget or subscription allowance.

In an interactive terminal outside CI, Analyzer asks before a budget shortfall skips or stops work:

- Enter a higher **total budget in USD**, for example `40` to raise a limit of USD 30 to USD 40, or press Enter to keep the limit. Analyzer never raises it on its own.
- Keys pressed before the question appears are discarded. They neither raise nor keep the limit.
- Three invalid answers or the end of input keep the limit. After you decline, no further budget question appears in that process.
- A run permits at most 16 approved increases. More budget does not guarantee completion, and the time spent waiting for your answer does not count toward the time limit.
- An evidence review or its [follow-up](#follow-up-on-open-findings) that does not fit while component analysis is still running is postponed without a question and retried afterwards. Analyzer first waits for running calls to finish and pauses new calls.

There is no budget question without a terminal, in CI, with `--non-interactive`, or with `--quiet`. The approved limit is saved before more is spent. `--resume` with the original command restores it, also when it runs non-interactively. A new run uses its configured budget. Time and call limits are never raised by this question.

Report writing completes the required Security Architecture section first. It then uses the remaining allowance for the Management Summary, before the requirements commentary. If cost, time, call limits, or invalid model output prevent the summary, the report keeps its deterministic verdict, and the run summary names the replacement.

### Output and continuation

Directories without Git require `--output`. For local Git checkouts and Git URLs without `--output`, results go to the private user-data directory under `appsec-analyzer/assessments`. An explicit output directory must be outside the selected checkouts and private (mode 0700). A missing directory is created that way, unless its path leads through a link or into a source checkout. The main files are `appsec-assessment.html`, `appsec-assessment.md`, and `appsec-assessment.yaml`; the completion message names the HTML report first. Each result also gets `README.md`, a short guide for people and coding assistants. Analyzer builds it from the model without a model call. It lists the files, counts findings and mitigations, explains how the IDs in the model link, and ends with tables of Critical and High findings, P1 and P2 mitigations, and abuse cases. If the output directory already holds a `README.md` that Analyzer did not write, the run keeps that file and says so. The HTML report needs no additional program. `--pdf` needs WeasyPrint; if it is missing or does not start, `assess` stops before any model call, also on `--resume`, and names the install command. `--no-html` skips the HTML report for one run; a report left out can be created later with [`export`](#exports-and-compatibility) without model calls. `--no-markdown` leaves out `appsec-assessment.md` and its figure files for one run; the HTML report embeds the figures. If the HTML report cannot be written, the run keeps the Markdown report and says so. `--no-markdown` cannot be combined with `--no-html`. Optional exports run after model and report validation.

Recognized tool metadata may already exist in the output directory: directories named `.git`, `.claude`, `.codex`, `.cursor`, `.vscode`, or `.idea`, and regular files named `.git`, `.gitignore`, `.gitattributes`, `.editorconfig`, `AGENTS.md`, or `CLAUDE.md`. Analyzer leaves these entries untouched and does not use their contents as analysis input. The `.git` file form supports Git worktrees. Links and entries of the wrong type do not qualify. This applies to a first run, a new scan, and `--rebuild`. Other unrelated files and edited reports still block a new scan; move the named conflicts or choose another `--output`.

`--requirements` adds requirements checking to this assessment. It takes a file or an HTTPS URL with an Analyzer YAML catalog or an OSCAL catalog (see [catalog formats](security-requirements-audit-skill.md#catalog-formats)). A catalog that needs more than 32 context rows per component is refused before the first model call. Repeat `--requirements` to map up to eight catalogs as one set, such as guidelines and blueprints in separate files (see [several catalogs](security-requirements-audit-skill.md#several-catalogs)). It does not run the separate requirements audit. `assess` also accepts the export options `--pentest-tasks`, `--pentest-format strix`, `--pentest-target URL`, and `--slug NAME`. `--keep-runtime-files` keeps intermediate files for debugging.

An interrupted run keeps its accepted steps:

- `--resume` continues the unfinished run in the output directory. If only the Analyzer runtime changed, the run continues with its original limits, recorded costs, and elapsed time. The time limit counts only the time the run worked, so the run continues with the time it had left when it stopped. Accepted steps are checked again, and a step is redone only if its question to the model changed or it no longer passes the current checks. The closing Cost rows name the redone calls and their cost. If the source, settings, limits, or time limit changed too, it starts a new run with the limits of your command and reuses the accepted steps that still match. The header row `Resumed` names the cause. A completed run needs a run without `--resume`.
- `--rebuild` discards earlier model work.
- Without either flag, a new run can reuse compatible accepted steps from an unfinished run in the same output directory. In an interactive terminal, Analyzer shows how the earlier run ended and how many accepted steps it left, then asks whether to continue, start a new run with reuse, or rebuild. If the run left no accepted steps and no history, Analyzer says so in one line and starts a new run without asking. Enter or the end of input chooses the new run. Continuing is offered only while the earlier limits allow it and time is left. Keys pressed before the question do not answer it. Non-interactive, quiet, JSON, and CI runs do not ask.

Once Security Architecture is written, Analyzer saves a private checkpoint before Management Summary. With unchanged source, context, settings and Analyzer version, `--resume` verifies the saved artifacts and accepted jobs and continues at Management Summary, skipping analysis and report preparation. Quality and publication checks still run. Missing checkpoint files use the normal replay; changed or linked checkpoint files stop the resume. Earlier runs without a checkpoint also use normal replay.

During normal replay, every phase runs again, but only steps without a matching accepted result call a model. A step whose model request changed runs again at additional cost, and the cost of its earlier answer stays counted. The cost or call count of reused steps counts toward the new limit. The header shows the earlier time and spending, and progress marks reused steps and includes their time and cost in the totals. Earlier deliverables stay until the new run completes and removes the files it did not replace. Scanner results for identical source and Analyzer are reused, so the first phases of a repeated start go faster.

Use `status` or `progress` with the output directory to inspect a run, `stop` to cancel it, and `results` to verify the published files. The deterministic `scan-sources` command has its [own result schema](../schemas/deterministic-scan-result.schema.json) and no assessment status.

Monetary costs appear by default only with API billing. Subscription runs, including Claude CLI signed in with a Claude subscription, show call and token counts without costs. Claude CLI with an API key, a cloud provider, a gateway, or a sign-in that `claude auth status` does not report as a subscription counts as API billing. `--show-costs` shows the available costs in every billing mode. Unknown amounts are labelled unavailable, never estimated or shown as zero. When a run shows costs, the lines of finished phases, of the survey and verification, and of each of their components also show the run's total against its limit, such as `USD 9.18 of 20.00 spent`, with the amount in color on a terminal. A model call still running is not counted yet. For subscription usage valued at API prices, the closing cost and retry usage say so; retry usage is already included in the total. The flag changes no accounting, limits, or model use. Spending limits and budget questions stay visible, and `--quiet` still hides live progress. Run Statistics in the report follow the same rule and list calls and tokens per stage and per model.

To use your ChatGPT plan allowance, install Codex CLI 0.163.0 or newer on Linux or macOS, sign in with `codex login`, and run:

```sh
appsec-analyzer assess --repo /path/to/project --profile codex-cli --max-calls 1000 --max-duration 14400
```

This experimental profile defaults to four parallel jobs, rejects USD budgets, and reports monetary cost as unavailable. A plan limit stops the run and keeps accepted work. Wait for allowance, then resume with the same output. See [Codex CLI setup and recovery](profiles.md#use-your-chatgpt-plan-with-codex-cli) for model access, data use, local limits, and qualification status.

### Stop after a phase

`--pause-after PHASE` stops the run before the phase that follows PHASE. Use it to check at low cost whether a repository gets through the first phases, for example before you assess many repositories in a row:

```sh
appsec-analyzer assess --repo /path/to/project --output ~/assessments/project --pause-after controls
```

PHASE is one of `reconnaissance`, `architecture`, `trust-boundaries`, `controls`, `threat-analysis`, `consolidation`, or `abuse-cases`. `controls` is the last phase that runs once for the whole system. From `threat-analysis` on, work and cost grow with the number of components. In Juice Shop standard runs, the phases up to `controls` cost about a tenth of the complete run.

The run stops between two phases, never inside a model call. It writes no report and exits with code 4. The start checks run as for a complete run. Accepted steps stay in the output directory. To continue, run the same command with `--resume` and without `--pause-after`, or with a later phase. The finished phases are not paid again. If the run skips the named phase, for example abuse cases when they are not checked, the message names the last phase that ran.

A run that pauses has passed the phases up to PHASE. That does not show that the rest will finish: the survey, verification, rate limits, and the report can still stop it.

### Source-read failures

Survey jobs receive the exact repository IDs and repository-relative paths they may read. If a required file is not on that list, they must report missing evidence. A file named in an import or an earlier analysis grants no permission to read it.

When a model asks for a well-formed path outside its selection, Analyzer refuses it without reading the file. It asks the model to use permitted sources or to report the evidence as unresolved, within the existing call, time, and read limits. Repeated invalid requests can exhaust the job, but they never widen its source selection.

The message `Model requested a source outside this task's selection` stops the run for unsafe paths, unknown repository IDs, or a path paired with the wrong repository. Diagnostics name the category but not the path.

Accepted jobs stay in the output directory. After you correct the cause, repeat the original command with the same output and `--resume`. If nothing changed, the run continues with its original limits and the time it had left; the pause does not count. If the time limit is used up or the settings changed, `--resume` starts a new attempt that reuses compatible accepted jobs. Changed survey inputs make those jobs run again. Resuming alone does not fix an unchanged model request.

## Survey and verification

Besides scanners and abuse cases, an assessment examines the code with two methods. The survey looks at each component openly and reports any weakness it finds. Verification works through a fixed list of questions for selected security aspects, such as authorization, and answers each question at every place in the code where it applies. The survey always runs. Verification runs after it for the aspects that the assessment depth or your profiles select.

### The survey

A model reads one component at a time, such as the API server or the web frontend, and reports the weaknesses it finds. The six STRIDE categories are its checklist, and each finding carries one of them. The result is a list of weaknesses with evidence in the code, not a STRIDE threat model of possible threats.

Every program file and server-side template belongs to a component, in any language or framework. Files that discovery did not read go to the component whose code lies closest in the folder tree. Tests, documentation, top-level examples, and vendored code stay out. A component without its own program code, such as a database or a build pipeline, gets no files. If code still belongs to no component, for example because no component holds program code, the final summary says how many files. The report lists them by folder. At quick and standard depth, the survey picks the files with entry points, scanner hits, or security-relevant keywords within a component. Client code has its own signals, such as raw HTML bindings, HTTP interceptors, route guards, and browser storage. The report counts, per component, the files the survey did not examine individually. At thorough depth, the survey also examines all remaining program files, in extra jobs that run after verification and side by side. These jobs send more source code to the model host and cost more. They stop first when the budget runs short: they leave a share of it for the steps after them and never ask for more. The report names the files they did not reach as unexamined.

Because the survey is open, it also finds weaknesses that no list foresees. In the pilot runs on OWASP Juice Shop, it reported weaknesses that the verification catalog has no item for, such as an OAuth login without a `state` parameter and a password reset without throttling. The survey does not go through the code route by route, though. When many routes share one weakness, it often reports one finding with a few examples.

### Verification

The [verification catalog](../data/test-cases.yaml) lists verification items per security aspect. Each item is one question. For authorization, `TC-AUTHZ-01` asks whether access to an object checks its owner, and `TC-AUTHZ-02` whether privileged operations check the caller's role. Authorization, input handling, data protection and AI also have broader questions, such as `TC-AUTHZ-06`, which asks whether a caller can read or change data beyond their rights by any path.

Verification takes two steps for each aspect:

1. Without a model, Analyzer collects the places where the items apply. For authorization, these are the application's routes and the hits of the matching scanner rules. For input validation, they are code sites such as raw database queries, shell commands, or HTML output.
2. One model job per component answers every item at every place, with the code of the handlers, middlewares, and guards involved. It records a finding, a control, or another outcome for each item, and it may add places it found itself.

A place that the job could not decide records undecidable. Undecidable, partial, and no finding never count as a control, and comments or documentation are not evidence of one. Catalog IDs start with `TC-`, and settings and result fields use the name `test_cases`.

### An example

In a pilot run on Juice Shop, the survey reported that a user can change another user's basket items through `PUT /api/BasketItems/:id`. Verification checked `TC-AUTHZ-01` on every basket item route. It also found that any logged-in user can read and delete other users' basket items through `GET` and `DELETE` on the same path. In the same run, it found that any logged-in user can read every user record through `GET /api/Users/:id` and create products through `POST /api/Products`. The survey reported neither. Of the nine authorization challenges in Juice Shop, verification found eight and the survey seven. Verifying authorization took nine model jobs in that run and cost USD 4.45.

### How the results come together

Every depth independently reviews findings against source. At `thorough` depth, the evidence verifier also requires explicit support for exploitation: findings with an input-to-operation trace must cite the input, operation, and control locations from source supplied to that review. For findings without such a trace, such as missing authorization, the review must explain and cite who can trigger the problem, what unauthorized effect follows, and why the relevant controls do not prevent it. These additional requirements apply at every severity in thorough mode. Quick and standard keep the existing review without these extra requirements.

The reviewer still judges whether the evidence establishes the attack; incomplete evidence leaves it unproven. An observed insecure practice can be verified without confirming exploitation. The extended check uses the existing review and its source and call limits, with no separate investigation round or live exploit execution. Longer answers and corrections may consume more tokens; the additional cost has not been measured. The built-in Claude profile uses Sonnet for the evidence verifier, including thorough mode. Custom model settings can override this choice.

The survey and verification work independently. Verification starts from routes and scanner results, without seeing survey findings. After both finish, Analyzer combines findings and compares source locations and CWE weakness categories:

| Case | What the report shows |
| --- | --- |
| Verification found the weakness on the same line as a survey or scanner finding, with the same CWE or a CWE of the same weakness family, such as CWE-639 and CWE-862 for missing authorization. | One finding. Its card's reliability line names the methods, such as "found by survey and verification", and the verification items. It keeps every location, item, and scanner rule, the severity of its most severe part, and the evidence review verdict of the survey or scanner finding. |
| Verification found a protecting control on the line where the survey reported a weakness with the same CWE. | The survey finding stays and is marked "Contradicted by verification". Check the code before you close it. |
| Only verification found the weakness. | A finding of its own, with an ID, a priority, and a mitigation like any other. Its card's reliability line says "found by verification". It passes the same evidence review as a survey finding if it concerns injection or if no post-check confirmed it. Confirmed there, it is scored like a survey finding. Refuted there, it stays unscored and is marked "Contradicted by the evidence review" with the review's reason; check the code before you close it. If the review leaves it open, or the budget does not cover the review, it is labelled as unproven and left unscored. |
| Only the survey found the weakness, or verification did not examine the location. | The survey finding stays unchanged. |

A route registration or a matching code pattern confirms where to look. An automatic check can settle other findings when it establishes the control failure for every linked candidate. For injection findings, an independent review still checks the source of the values. This can send more source code to the selected model and use more of the assessment budget. An unresolved finding stays unscored.

When several operations share a source line, each selected operation keeps its own route ID. For client restrictions, Analyzer uses evidence of calls to the server in the same repository to start the check at the receiving route. If the sources do not establish the connection or the server check, the result can remain undecidable.

Findings reported only by verification that still need review receive it during consolidation. It uses one or more calls per affected component, with the evidence-review model and the same source that verification used.

Repeated verification findings share one evidence review when they identify the same component, code location, weakness family, routes and mechanism. The report retains every linked verification item and finding ID. Findings with different routes or traces stay separate. Automatically confirmed findings stay separate from unconfirmed ones, so they neither need another review nor confirm an unreviewed finding.

A separate merge-review call writes a combined title, scenario, and remediation from the findings and their locations. It receives no source files. If the call fails, does not fit the budget, or omits a location, Analyzer keeps the text of the most severe part and lists every part’s remediation.

Findings on neighboring lines stay separate, as do findings about different routes registered on one line. The same weakness can therefore appear twice if methods cite different lines or unrelated CWE families. A refuted survey or scanner finding never absorbs a verification finding.

### Follow-up on open findings

The evidence review checks every finding in the code: whether the weakness is there, how an attacker reaches it, what they gain, and why no protection stops them. Sometimes the deciding source was not in front of it. At `standard` and `thorough` depth, a second round then looks for that source, both for and against the finding, most severe finding first. It covers weaknesses the review could not decide and weaknesses whose attack path has a gap. If only something the attacker needs first is missing, it checks whether the application itself supplies it. For injection findings it does so even if the attack path has another gap. It gets the code that was missing, such as the route registration, the caller, the data model, or the server code behind a page, and can read further files of the same repository that the assessment analyzes, but no tests. It looks at up to five findings at a time and makes additional model calls within your budget. `quick` has no second round.

| Result | What the report shows |
| --- | --- |
| Settled | The finding shows the result of the second round in its **Code check** line. |
| Contradicted | The finding stays in the register, marked "Contradicted by the evidence review" with the reason. It has no score and does not count toward the rating, main concerns, or fixes. It gets no proposed code change, only a manual review entry. Check the code before you close it. |
| Still open | The finding keeps the result of the first round. Its card names the missing evidence. |

A new verdict must cite source beyond the lines that left the question open. If the follow-up fails or does not fit the budget, the finding stays open.

The findings overview states how many findings were settled, contradicted, still open, or not looked at again for budget reasons. These counts are from before findings were combined, so they can be higher than the number of cards. If the follow-up shows that an injection inserts only fixed values, the location is listed as an insecure practice and counted separately. If only an abuse case reported an injection and its check had confirmed the step, a contradicted finding also stays in the register, marked as contradicted. A case with only this step then refers to the finding. If the case had only an indication, or another finding shows the same weakness at that location, no finding is added and the abuse case shows the reason.

The follow-up reads code with the same model as the review. It is neither a runtime test nor a second opinion, and it can be wrong. If no finding counts toward the verdict any more, the report says that no High or Critical concerns were reported and lists no main concerns.

### What each depth verifies

| Depth | Survey | Verification |
| --- | --- | --- |
| quick | yes | none |
| standard | yes | `AuthN`, `SessionMgmt`, `AuthZ`, `InputVal`, `AI` |
| thorough | yes | `AuthN`, `SessionMgmt`, `AuthZ`, `InputVal`, `DataProt`, `AI` |

These defaults come from [data/assessment-depths.yaml](../data/assessment-depths.yaml). No depth verifies `AuthNRoutes`, the check of every route's authentication. In Juice Shop measurements, authorization verification reported the same unguarded routes, so almost all of its own findings repeated another finding. Standard depth also omits `DataProt`, whose findings mostly overlap the survey's, with few new findings of high severity.

`AI` verification runs only for components identified as calling a language model, through a common JavaScript or Python SDK or an architecture flow. For those components, calls through other SDKs and the source lines cited by the architecture also serve as starting points. The startup header lists the verified aspects under "Threat analysis methods".

Verification adds model calls and sends more source to the model. Each component gets one job per aspect, split into several jobs above 40 locations. An aspect gets no job where none of its items applies. Costs therefore depend on the routes and relevant code locations.

Before the survey, Analyzer names the components selected for verification. Before verification starts, it estimates the job costs and says whether the remaining budget covers them. Reused jobs need no new call and are left out of the estimate. Until a verification job finishes, the estimate uses the survey cost per job.

Jobs that do not fit the remaining budget do not run. Their locations stay undecidable, and the summary and the report mark the aspect incomplete. Progress separates Scanners, Survey, and Verify. When a method starts, a heading, such as `Step 5.2 · Component survey` for Survey, says in plain words what it does. The first number is the phase, the second counts its steps in the order they start, without those a run skips. The evidence review has the same heading above its counts. Methods can run at the same time, so each line also names its method. The budget used so far appears when a method or phase ends and on the live status line, not on each component's line. Progress shows each component once verification finishes, with its duration unless reused, and any jobs without a result.

### Configure verification

Analyzer avoids server-route checks for source files it recognizes as text read into a JSON response. This currently covers simple module-relative reads in Express and Flask handlers. Imports and program entry points keep the file eligible for route checks, as do dynamic loading and cases the analysis cannot resolve. File and directory names alone do not exclude code. These files remain available to scanners and source review. This reduces unnecessary route candidates in supported cases; it does not establish that a file can never execute or guarantee lower model costs.

In JavaScript and TypeScript, this includes short local helper chains that return UTF-8 file text, with literal file-name arguments and simple string-built paths. Helpers without arguments can also be imported by name and keep text in a private cache. A flat directory read can supply several text files when the directory and each read are module-relative and every observed consumer returns the result as JSON. Other import forms, recursive directory walks, keyed caches and paths that depend on the working directory remain unresolved. Unclear loaders, launch commands or untraced expressions inside JavaScript template strings anywhere in the selected sources still keep the route candidates.

Verification also skips TypeScript files that the build leaves out of the program production starts. Analyzer accepts this only when the `start` script in `package.json` runs `node` on the compiled output, a script runs `tsc`, and the root `tsconfig.json` excludes the file's folder by name. An import, a script that names the folder, or another `tsconfig` for that folder keeps the file in the checks. These files stay in their component, scanners still read them, and the survey can still examine them. The report lists them under "Not analysed". A project that starts from TypeScript source, for example with `tsx`, is not affected.

README files and common JSON, YAML or TOML configuration do not prevent this classification merely by being present. Their file references still count as evidence of other uses, including unquoted launch paths. Grouping candidates by source locality falls back to the previous packing when it would add jobs for the same candidates.

The route inventory includes these documentation and configuration files when checking source use. If it cannot read them within its limits, it keeps the route candidates. Absolute JavaScript import paths, URL imports other than `node:` built-ins, encoded paths, URL queries or fragments, and package aliases beginning with `#` also keep candidates because their targets remain unresolved. Relative imports must resolve within the selected sources too.

The route inventory reads routes from JavaScript and TypeScript, Python, Java, Kotlin, Scala, C#, PHP, Ruby and GraphQL. For FastAPI, it combines the prefixes of `APIRouter(prefix=...)` and of every `include_router` call above it. A prefix that is not a literal or a constant set once in the repository, such as one read from an environment variable, is marked as unresolved. For Connexion, it reads the OpenAPI or Swagger file that `add_api()` loads and links each operation to its Python function. A `security` entry in that file counts as declared, not as proof that the login is enforced. An OpenAPI file that no `add_api()` call loads adds no routes. For PHP, it reads Laravel, Symfony and Slim routes and pages that a web server runs directly, such as `login.php`. For Ruby, it reads Rails and Sinatra routes. Group prefixes and nested Rails `resources` are part of the path. A path part or method the code does not state is marked as unknown, and a sign-in check counts only as a hint. Routes that a package adds, such as Rails `devise_for`, are not read. The inventory cannot read routes from Go. Go files that register routes in a common way, such as Gin or Chi routers, have no routes in the inventory. The same applies to PHP and Ruby files that use another router, and to an OpenAPI file that Connexion loads but Analyzer cannot find or read completely. Checks that work route by route do not cover the unread routes. The report names them under "Not analysed", and the closing message of `assess` gives their count. If Analyzer finds neither routes nor such files, both name the web frameworks it recognizes in the dependency files, such as Micronaut or Tornado. Test, mock and example code is left out of this list. `scan-sources` and `score` do not name these files.

The inventory also lists the routes that `finale-rest` and `epilogue` create with `resource()` calls, at the line of the call. It reads the endpoint paths from the call, also when a `for ... of` loop over a list in the same file fills in the names. A path built from values the file does not state as plain strings is left out. A route the file also registers itself keeps that registration's row. Guards that `app.use()` attaches to a path before the call count for these routes, as for other Express routes. Guards are recognized by common names such as `isAuthorized` or `requireAuth`; a guard with another name, such as a role check, leaves authentication unknown.

You choose the verified aspects per depth in a scan profile, and an organization can set its own defaults in an organization profile. Analyzer starts from the shipped file, applies the organization profile, and then the scan profile. There is no command-line option for it.

To check every route's authentication and data protection as well at standard depth, and authorization already at quick depth, add this to a scan profile:

```yaml
schema_version: 1
depths:
  standard:
    verify: [AuthN, AuthNRoutes, AuthZ, InputVal, DataProt, AI]
  quick:
    verify: [AuthZ]
```

`verify: []` runs the survey only at that depth. `test_cases: false` does the same for every depth whose `verify` the profile does not set. To leave out a single item, list it under `test_cases.disable` with a reason, and the report shows it as disabled with that reason. An organization profile can make aspects mandatory with `test_cases.required_aspects`, and a scan profile cannot remove them. Profiles inside an assessed repository are rejected, so repository content cannot select or disable verification. [Verification settings](profiles.md#verification-settings) describes every field, and [what each depth does](profiles.md#what-each-depth-does) the other depth settings.

`test_cases: true` records the catalog without model jobs. Only the nine rule-based items then receive an outcome, from the recorded results of their scanner rules, and the other items are listed as not examined. A rule-based item reports a control only when every applicable rule is satisfied and the scanner recorded a result for each. A control here means that the examined files contain the expected configuration. It does not show that the control works in production.

### How reliable a finding is

Every finding card has a **Reliability** line. It says how sure the report is that the weakness is real and not a false positive. Severity is a separate question: a Critical with low reliability is serious if it turns out to be real.

| Level | Meaning |
| --- | --- |
| High | A model review confirmed the finding, and the survey and verification each found it. |
| Medium | A model review confirmed the finding, but the survey and verification did not both find it, or an automatic check confirmed part of the claim. |
| Low | Nothing confirmed the finding, or a review or check contradicts it. The card gives the review's reason when there is one. |

The level is a judgement, not a probability. High is not proof: the same model family reviews what it found, and even a review can confirm a false claim. Check low findings before you act on them, and check high ones before you rely on them for a release decision.

### How injection findings are rated

An injection finding inserts a value into a query, command, expression, template, page, URL, or file path, for example SQL injection, NoSQL injection, command injection, SpEL injection, cross-site scripting, server-side request forgery, or path traversal. Its rating depends on where the inserted values come from:

| Source of the values | Result |
| --- | --- |
| From outside the system: request data, stored or database values, uploaded files, messages, other services, or configuration that administrators or tenants can change in the application | The finding keeps its rating. Confirmation requires evidence that an external input reaches the affected code along a path where protection is absent or ineffective. |
| Unknown, for example a parameter whose callers the review could not read | The finding is rated at most Medium. Its card says **Check first** and asks you to check whether a value from outside reaches it. |
| Only constants in the code, or configuration that users cannot change, such as a property file, an `@Value` property, or an environment variable | No finding. The place is listed under **Insecure practices without a finding** in the Weakness Register, with the cited constant or configuration. |

The source scanner recognizes selected patterns. The survey and verification can also identify injections that the scanner misses. Once a finding enters review, Analyzer looks for assignments, callers and writes to stored fields in the same repository. The examples below describe the coverage of those checks.

| Language | Examples of scanner candidates | Clues for the input review |
| --- | --- | --- |
| Python | SQL including SQLAlchemy `text`, shell commands, outbound requests and file paths | Functions with return annotations, f-strings, concatenation, `%` and `.format` arguments |
| JavaScript and TypeScript, including JSX, TSX, MJS and CJS | SQL templates and calls such as `query` and `execute`, shell commands, outbound requests and file paths | Functions, arrow functions, template substitutions and method calls |
| Java | Spring JDBC and JPA queries, shell commands, outbound requests and file paths | Methods, concatenation, getters and setters |
| Go and C# | SQL, commands, outbound requests and file paths | Go receivers, `:=` and `fmt.Sprintf` arguments, C# methods and interpolated strings |
| PHP and Ruby | SQL, commands, outbound requests and file paths | PHP object access and string concatenation, Ruby methods and string interpolation |
| Kotlin and Dart | Selected mobile SQL calls | Function declarations, concatenation and string templates |
| C, C++, Rust, Scala and Swift | No dedicated scanner rule in this group | Simple function definitions and calls with parentheses |

The Node.js scanner also follows request fields and database reads into executable NoSQL predicates, code evaluation and template compilation. These checks cover JS, TS, MJS and CJS files within one handler and up to 120 lines. For Python, JavaScript and TypeScript, including JSX and TSX, separate checks follow model output into uses such as HTML rendering, SQL execution and outbound requests.

For simple Python and JavaScript SQL assignments the scanner also checks the next line for a call using that variable. During review, Analyzer can look further back for assignments. It parses short Python expressions with the Python syntax parser and uses text patterns for other languages. It can miss aliases, dynamic calls, generated queries and writes through a framework. A matching name can also refer to unrelated code. The reviewer must check each connection against the source.

The scanner can flag a literal, a constant or a configuration read in the same file for the reviewer. To exclude a finding, the reviewer must identify each inserted value and cite both its fixed source and where the operation uses it. If the review leaves out a recognizable input, Analyzer requests a correction within the existing review limits. If the review cannot run or leaves a source unresolved, the finding stays visible with **Check first** and no CVSS score.

A matching pattern alone shows an insecure practice. Even a Critical attack chain cannot raise an unconfirmed injection to Critical.

In **Threat analysis**, progress shows the taint review, which traces where a value inserted into a query or command comes from, as its own step, **Dataflow**, next to Scanners, Survey and Verify. It runs during each component's evidence review, while other components are still in the survey, so it has no phase number of its own. Its first line says in plain words what it does. When a component's injection candidates are reviewed, a line names the component, the number of candidates, and how the review decided their values: from outside input, of unknown origin, only constants or fixed configuration, refuted, or not reviewed. The line also shows the duration. At the end of the phase, a **Dataflow** line sums up all components. While a review runs, the component's bar says **Dataflow review** with the number of candidates in its active review batches. A retry can check the same candidate again, so a component can get a second line.

At the end of **Consolidation**, the console shows **Injection** when there are injection findings or excluded sites. It counts each finding once. **Check first** flags unknown sources. External input alone does not confirm exploitation. The summary also counts distinct locations excluded because all inserted values were fixed.

The overview shows the result of the code check. **Check first** identifies findings that need manual review even when the cards are closed. Injection cards separate each reviewed input and its safeguards from who can reach the operation. For example, binding a customer ID protects that value. A sort field in the same query needs its own check. The injection summary counts findings separately from locations excluded for fixed inputs. When several registrations share a method and URL, the card shows the login requirement and location for the linked registration. Earlier results can lack registration or source details. The report distinguishes missing details from a review that left an input unresolved.

The SARIF export keeps one code flow per reviewed input path with cited locations. Each step retains the order of the citations and, in combined assessments, the repository it belongs to. A single citation can show just one step. Exporting a saved assessment does not repeat the review or reconstruct missing steps.

Each review starts with the affected code and can follow leads only in the files it is allowed to read.

| Depth | What the reviewer follows | Extra read rounds per review job | Total extra excerpts per job |
| --- | --- | ---: | ---: |
| Quick | Nearby code and direct callers | 1 | 12 |
| Standard | Calls across files and writes to stored values | 3 | 24 |
| Thorough | Alternative callers, transformations, safeguards and write paths | 6 | 48 |

These are upper limits shared by the findings in a job. The reviewer requests more code only for open questions. A complete answer ends the review. Deeper reviews can send more source to the selected model, take longer and use more of the authorized budget. Missing code or an exhausted budget can leave paths unresolved. The same source and severity rules apply at every depth, including when an abuse case first identifies the finding.

Every finding card has a [**Code check** line](#does-a-confirmed-finding-still-need-a-runtime-test) with the result of reading the code. No attack was carried out. If the attack is not verified, the attack walkthrough of the finding says so and marks its steps and diagram as assumed. When the finding has a traced data flow, the card also shows it under **Data flow**. The first line says whether the evidence review checked the flow in the code. Analyzer reads code and never tests the running system, so the card says that too. In HTML and PDF, follow the arrows from the entry point to the affected code. Alternative entry points appear together. The highlighted note explains the failed safeguard. Markdown lists the same details.

- **Entry:** the HTTP method and path from the route inventory, whether a login is required, and where the route is registered. A route without a login is reachable from the internet only if the application is exposed there, which the repository does not show. If no route matches, the card says so.
- **Parameter:** the request fields that carry the input, as the finding and its verification plan name them. These names come from the model.
- Where the input is read and where it reaches the affected code. One location shared by these steps is named once.
- **Safeguard:** whether it is missing, ineffective, or bypassed, and why. SARIF reports the evidence tier and, when available, the input source. If the evidence review contradicts a finding, SARIF records the reason as information without a fix.

These rules do not prove that a value is safe at runtime. A constant can still be changed in a later commit, so parameterized queries remain the better fix.

### Does a confirmed finding still need a runtime test?

The **Code check** line of each finding and the column of the same name in the findings overview show what reading the code found. The Management Summary counts each result.

| Shown in the report | Meaning |
| --- | --- |
| ✅ Verified in code | The code shows the attacker's access, the effect, and the missing or ineffective protection. The review named nothing specific that remains open. |
| 🔶 Verified in code, depends on … | The same, but something the card names can still decide whether the attack works, such as a setting, library behavior, generated code, the deployment, or code the review did not read. |
| ⚪ Weakness only | The weakness is in the code, but the review found no attack that works with it alone. If an attacker first needs something else, such as script execution in the page or a copy of the database, the card names it. Something the application itself reveals, such as an ID in a response, does not count. |
| ❔ Not decided | The code the review read does not decide the finding. The card names what is missing. |
| ❌ Contradicted | The code speaks against the finding. It counts toward no rating. |

Start runtime tests with 🔶 findings and check the named condition. All results are the judgment of a model that read the code, not a test result. If you skip the runtime test for a verified finding, a wrong judgment can go unnoticed. The result does not change the severity or order of findings, but only verified findings can have a CVSS score.

"Conditions not recorded" means that the review did not say whether anything remains open. This applies to verified findings in results from earlier versions. "Not at every location" means that a combined finding also holds locations without a shown attack; the card names them.

In the YAML result, `code_check` holds the result as `verified`, `verified-with-condition`, `weakness-only`, `not-decided` or `contradicted`. For verified findings, `code_proof` holds `status` (`settled` or `open`), the cited code locations in `evidence`, and each condition with its `kind` and `reason`. `exploit_prerequisite` names what an attacker needs first. Results from earlier versions do not have `code_check`. SARIF does not contain these fields.

### How a finding could be exploited

A finding can have a **How it could be exploited** list. This includes confirmed findings with a traced data flow. The evidence review fills it in after deciding the finding, in three parts: who can reach the weakness and how (access), what an attacker gains (effect), and which control should stop it and why it does not (controls). The entry points and parameters follow the access part, as on the **Data flow** card. A part the review could show cites its source lines. A part it could not show says *not shown in the reviewed source* and names what was missing, such as middleware whose registration the review did not see.

The list never changes the finding's reliability. If it shows all three parts and the attacker needs no other weakness, the finding counts as verified in code. It is only as complete as the source the review received, and it does not prove that the attack works in the running system. The YAML result holds the same path as `exploit_path`.

### Where to find the results

With verification on:

- Findings from scanner rules carry `rule_ids` and `test_case_ids` in `appsec-assessment.yaml`, and their details link the verification items and rules.
- A configuration rule hit counts as an insecure practice, not as a confirmed exploitable weakness, because a setting alone does not show how it is exploited where the system runs. A hit in a file that serves only local development, such as `compose.dev.yaml`, is marked "Development only" when no build or deployment definition of the repository refers to the file. Such a finding stays in the findings register but does not raise the verdict.
- `appsec-assessment.yaml` gains a `test_case_results` block, with `incomplete_aspects` when the budget ended verification early.
- Every finding names the methods that found it in `found_by`: `survey`, `scanners`, or `verification`. Findings that hold verification findings carry `verification` with their `TCF-` IDs and verification items, and survey or scanner findings that verification contradicts carry `verification_contradicted`. A finding of verification alone or an injection from an abuse case that the evidence review refuted, or any finding its [follow-up](#follow-up-on-open-findings) refuted, carries `evidence_review_contradicted` with the review's reason. `meta.evidence_follow_up` holds the follow-up's counts and is absent when there was none. It stays in the findings register, but the verdict, the risk distribution, weaknesses, and fix recommendations leave it out; only a manual review task names it.
- The report gains the appendix Verification Items. It shows problems and partial protection first, followed by questions the source could not settle and the evidenced controls. Each result names the component and links its findings or explains what remains open. Mixed results keep the counts of protected, unresolved and unexamined locations. Items this run did not examine, disabled items with their reason, and items with neither a finding nor a control have their own tables. Results that are not applicable are only counted; `appsec-assessment.yaml` lists them. The appendix shows each result once, without repeating the catalog's inspection guidance. Full candidate counts, rule results and post-check data stay in `appsec-assessment.yaml`.
- The completion summary shows a Verification row with the outcome counts.
- In SARIF, a linked finding uses the verification item ID as `ruleId`. The finding ID moves to the result property `findingId`.

The aspect `AuthN` (authentication) checks how users and services sign in: token checks, passwords, account recovery, SSO and OAuth integration, and insecure methods such as credentials in URLs. The aspect `AuthNRoutes` checks that every sensitive route, operation, and channel requires authentication. On Juice Shop `AuthN` needs four verification jobs and `AuthNRoutes` six. The aspect `SessionMgmt` is accepted but not investigated yet. The [orchestration contract](internal/contracts/orchestration-actions.md#verification-jobs) describes how the places to check are chosen and how outcomes are decided.

## Spring Boot control coverage

Analyzer reconstructs annotated Java MVC and WebFlux routes from class and method mappings. It reads literal security-chain selectors, ordering, HTTP-method matchers, authenticated fallbacks and enabled class or method authorization. Form-login credentials and sessions, HTTP Basic, configured resource servers and a supported verified-JWS service/filter pattern provide separate authentication evidence for Figure 1. The control analysis receives the exact admitted enforcement files for those routes.

| Source pattern | Deterministic coverage |
| --- | --- |
| Class and method mappings, empty method paths and literal path arrays | Combined endpoint and HTTP method |
| Ordered filter chains, literal request matchers and fallback rules | First applicable chain and first matching request rule |
| Enabled `@PreAuthorize`, `@Secured` and JSR-250 roles | Class rules and method overrides, within supported literal expressions |
| Form login, Basic and evidenced bearer checks | Separate credential alternatives in architecture |
| Servlet form-login processing | Framework-provided POST endpoint, when its active chain matches the login URL |
| Actuator dependency and `management.endpoints.web.*` settings in `application` properties or YAML files | Exposed Actuator endpoints as management routes, with the profile that exposes them |
| Profiles, conditional beans, custom matchers and custom authorization expressions | Unresolved when activation or meaning cannot be established |
| Global web-security customizers and legacy security adapters | Unresolved until their effect on the selected chain is reviewed |

These are static checks, not a complete Spring interpreter. Functional router DSLs, composed application annotations and external configuration are not comprehensively resolved. Actuator exposure set by environment variables, command-line arguments or a configuration server is not read. A configured check does not prove password quality, token lifecycle, object ownership, input validation or production behavior. The survey and selected verification items still examine those concerns separately. Tests use secure and insecure examples; they do not establish complete framework coverage. Spring's [filter-chain endpoint documentation](https://docs.spring.io/spring-security/reference/servlet/configuration/java.html#_securityfilterchain_endpoints) explains the login endpoint and chain-matching constraint.

Analysis version 6 records unresolved route authentication as `auth_required: null` in YAML and lists it separately in the report. Earlier boolean models remain readable. Update external consumers that assume this field is always a boolean. Re-exporting an old result does not repeat source analysis or repair its recorded route evidence.

## Outbound service calls

Analyzer retains source-observed HTTP, WebSocket and RPC destinations even when the architecture model omits them or they fall outside its bounded context. Supported REST patterns include multiline calls, local URL constants, Axios instances, Requests sessions, HTTPX clients, injected Angular HTTP clients, Spring RestTemplate and WebClient, .NET HttpClient, Go HTTP requests, Ruby Net::HTTP and PHP cURL. The scanner follows bounded local assignments; custom wrappers, dynamic factories and unsupported syntax can still leave an integration unrecognized. An unused client configuration or a dependency alone adds no service.

Independent configured destinations and different explicit ports stay separate. Existing evidenced flows and reviewed connections between selected repositories take precedence. A connection added from a call alone leaves authentication unknown and states that deployment activation and payload sensitivity are unverified. Its `Internal` data label is a placeholder, not evidence about the payload. Relative calls without a known external client base, loopback addresses, example domains and excluded source files add no external service. The scanner never contacts a detected endpoint.

## Sign-in through an identity provider

When users sign in through an OAuth 2.0 or OpenID Connect provider, Figure 1 shows each step the code evidences: the sign-in at the provider, the token request, and the requests that carry the provider's access token to your application. Each numbered hexagon names the method and, where the code states it, the grant: authorization code with or without PKCE, client credentials, or the legacy implicit and password grants. A bearer check reads "access token from" followed by the provider when the check and the provider's configuration sit in the same source file or in the component's configuration file.

Recognition works the same for every provider product, such as Keycloak, Microsoft Entra ID, Okta, Auth0, Google or Amazon Cognito. It reads endpoint paths, configuration keys, settings objects and client-library calls, never dependency names. A provider that runs inside your system, for example a Keycloak container, appears as that component when its service name is the provider's host name. Fetching the provider's discovery document or signing keys appears as a grey `0`, because these are public.

Recognized client setups include Spring Security, ASP.NET Core, passport strategies, openid-client, Authlib, Go `oauth2.Config`, oidc-client-ts, MSAL, angular-oauth2-oidc and keycloak-js. Recognized token and session checks include express-jwt, express-oauth2-jwt-bearer, express-openid-connect, keycloak-connect, `passport.authenticate` with a registered strategy, and a `jwtVerify` that rejects invalid tokens.

For JavaScript and TypeScript handlers, recognized methods also include HTTP Basic through express-basic-auth, explicit comparisons of an `x-api-key` header with an environment variable, and checked password comparisons through bcrypt, bcryptjs or Argon2. Password comparisons must use a synchronous result or an awaited result and reject a mismatch. A supported SQL account-and-password lookup with a rejected missing account is also shown as password login. A session-cache lookup qualifies when a missing entry causes a rejected request. A checked TOTP code through otplib keeps its own description; that step alone does not establish multiple independent factors. These checks follow bounded code patterns, including imported aliases. Unsupported forms remain unknown, and recognizing a method does not establish that it is secure.

Limits: an issuer that only an environment variable supplies is not recognized, so the architecture analysis has to model it. Token checks in Java and C# routes stay unknown, because their handlers are not resolved. A hexagon describes the method, not whether its implementation is correct, for example whether audience and issuer are checked.

## Known threats

Place prior findings in `docs/known-threats.yaml`, using the [example](../examples/known-threats.yaml) and [schema](../schemas/known-threats.schema.yaml). The engine validates this declaration and records its repository provenance. A prior finding or accepted-risk statement is input to analysis; it does not establish that an attack works or that a control is effective. `--skip-context` skips business context but keeps known threats available.

## Custom abuse cases

Save business rules as a YAML file anywhere inside the repository being assessed. Select it explicitly; a special directory is not required. For example, save this as `review/abuse-cases.yaml`:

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

Before sending an assessment request or correction, Analyzer checks the instructions, schema, source excerpts and other context for known credentials and recognized secret formats. A failed check stops the request before transmission. Unlabeled secrets in unfamiliar formats can escape detection.

Run a model-backed assessment with an authorized budget:

```sh
appsec-analyzer assess --repo /path/to/project --budget 20 \
  --abuse-case-file review/abuse-cases.yaml
```

The path is relative to the selected repository root, not the working directory or profile directory. Repeat `--abuse-case-file` for several files. Files must be admitted repository files with a `.yaml` or `.yml` extension; absolute paths, parent traversal, and links outside the source boundary are rejected. Keep the file in Git so it is also available when assessing a remote checkout. File selection currently supports a single repository per assessment; assess repositories separately when using these inputs.

For recurring runs, put `abuse_case_files: [review/abuse-cases.yaml]` in an operator-owned [scan profile](profiles.md). CLI file selections replace that list. This selects additional cases alongside enabled built-in and organization cases, rather than restricting the whole assessment to the selected file. Organization settings can still disable cases by ID.

Explicit file selection enables abuse-case verification even at quick depth. `--abuse-cases` also enables it there, for technical and business cases, and at any depth whose `abuse_cases` value is 0; the limit is then 16. It adds model calls, and at quick depth no verification checks the same findings. Up to 16 explicitly requested business cases are selected per run; other applicable business cases have a separate limit of 16 at standard and thorough depth, which a [scan profile](profiles.md#what-each-depth-does) can lower. A file selection accepts at most 32 files, each up to 128 KiB. Budget and source limits still apply, and the report distinguishes unchecked or unresolved cases from supported findings and mitigated cases. The deterministic `scan-sources` command does not perform this model-backed check.

Existing files under `docs/security/abuse-cases/` and `.appsec/abuse-cases/` remain automatically discoverable for compatibility. Automatically discovered cases follow depth and applicability limits; explicitly selecting such a file marks its cases as requested and loads them only once. See the [case schema](../schemas/abuse-cases.schema.yaml) for technical attack chains and additional fields, and [organization profiles](org-profiles.md#business-abuse-cases) for shared organization cases.

The report shows confirmed and partially blocked attack scenarios in detail. Cases that were checked but remain inconclusive appear in a compact table with their unresolved evidence. Cases whose verification did not run appear separately under “Not verified”; an empty verifier result does not count as a completed check. Mitigated and inapplicable cases remain in the coverage overview. Proposed fixes address confirmed steps, but their effectiveness still needs validation; a review task is not a fix.

## Check dependencies for known problems

With `--sca`, `assess` compares the package versions in your lockfiles with the public [OSV database](https://osv.dev/) of known vulnerabilities and reported malware:

```sh
appsec-analyzer assess --repo /path/to/project --sca
```

The report gets at most two findings, however many packages are affected:

| Finding | What it covers | Rating |
| --- | --- | --- |
| Dependencies with known vulnerabilities | Packages used in production with a vulnerability rated High or Critical and an available update. Names the three most important packages with the version to update to and their most severe CVE, and counts the others. Says how many packages have a vulnerability that has been public for more than a year and whether the repository shows a dependency scan or an update tool, and recommends what is missing. | High. Does not change the overall verdict, because versions alone do not show that your application uses the vulnerable code. |
| Malicious code in dependencies | Package versions reported as malicious, development packages included, with the ID of the report | Critical. Makes the overall verdict critical. |

Check a malware report before you act on it. Such reports can be wrong, and a private package can share its name with a reported one. If it applies, treat every machine that installed the version as compromised.

- `sbom.cdx.json` in the result directory is a software bill of materials in CycloneDX format. It lists every package version the check found. All affected packages are also in `meta.dependency_check` of the YAML result.
- The check needs recorded versions. A `package.json` or `pyproject.toml` without a lockfile, a requirements entry without `==`, and a file the scanner cannot read are not checked. The Scope section of the report names them, and the SBOM is then marked as incomplete. Commit a lockfile to close the gap. Dependency files of tests, examples and vendored copies are left out.
- The first use downloads [OSV-Scanner](https://github.com/google/osv-scanner) from GitHub and the database of the ecosystems found, about 300 MB for npm. Later runs reuse the program and update the database. Analyzer checks the program against a fixed checksum. The comparison runs on your machine; no source code, package name or version is sent. Without a connection the check uses the saved database and the report states its date.
- The check runs before the first model call and adds no model cost. No model sees the result, and no other finding or score changes. `--fail-on` does not count its findings.
- The start checks on the console have a `Dependencies` line that shows that the check ran, how long it took, how many packages need an update and whether malware was reported. The closing summary repeats the outcome in a `Dependencies` row with the finding IDs. Malware is also listed first under the key concerns. In the report, the outcome is in the section `Dependencies (SCA)` of the Management Summary, also when nothing was found.
- That section starts with an overall statement on patching. It also names packages that are no longer maintained: release lines of common frameworks such as Django, Spring Boot, Rails, Angular and Vue whose support has ended, and direct npm dependencies that their maintainers marked as deprecated in `package-lock.json`. Other packages are not covered. An unmaintained package without a known vulnerability appears only there and is not a finding.
- If the check fails, the assessment continues. The warning stays visible with `--quiet`, and the report names the cause.

## Signs of a compromised repository

Every `assess` and `scan-sources` run looks for traces that known attacks leave in repositories. The check uses fixed rules, makes no model calls, runs no code from the repository and sends nothing.

| Sign | Why it is suspicious |
| --- | --- |
| Long runs of invisible characters | They can carry code that no reviewer sees |
| Encoded text that is decoded and executed directly | It hides what the code does |
| A GitHub workflow that hands over all secrets with `toJSON(secrets)` | A step can output every secret at once |
| A VS Code task or a coding assistant hook that starts when the project is opened | It runs a command before you have read the code |
| A lockfile entry that loads another package than its name says | It installs code nobody chose |
| Lockfiles with different checksums for the same package version | One of them points to altered content |
| A dependency loaded over `http://` or `git://` | Others on the network can replace it |

`assess` adds one finding rated High that lists the locations. It does not change the overall verdict. Each sign can have a legitimate reason, so read the locations first, without opening the project in an editor that trusts it. If nobody can explain a location, treat every machine and pipeline that ran the code as compromised and rotate its credentials.

The lockfile comparison covers npm, Yarn and pnpm; unencrypted sources are also found in requirements files, `poetry.lock` and `uv.lock`. It does not ask the public registry, so it cannot tell whether a checksum that all your lockfiles share is the published one. Lockfiles of tests, examples and vendored copies are left out.

Scope also names dependencies loaded from Git or a web address and lockfile entries without a checksum. These are often intended and never part of the finding.

An automatic start command alone is only a note under Scope, because many projects use one. Without a sign, Scope says what was searched for and which files could not be read. That does not show that the repository is clean: changed or well disguised attacks are not found. `scan-sources` lists the signs on the console and in `compromise_signs` and `compromise_notes` of its JSON result.

## Check the deployment's HTTPS settings

With `--base-url URL`, `assess` also checks the TLS settings, certificate, and security headers of the deployed application at that address, and `--expected-exposure` states who should reach it. With an `http://` address, it shows whether the deployment leads to HTTPS. The check follows the rules of the [`check-https` command](../README.md#check-https-https-settings-of-a-deployment).

- It runs once per run, after the sources are admitted and before the first model call. The Scope group of the startup header names the address without its query and what the check covers. The start checks show first whether the address answered this machine, then the response, TLS version, remaining certificate days, and how many headers are weak or missing. Without `--base-url`, the start checks show the HTTPS check as skipped and send nothing.
- It sends one anonymous GET to the given path and follows no redirect.
- The Management Summary shows the results in the table Platform & Deployment Checks: for each area, what is in place and what is open or unknown. For an `https://` address this includes the TLS version, the certificate and HSTS. A redirect or an error page shows only how the connection is protected. Values, reasons and limits are in the appendix Platform and Deployment Checks, and Scope names the result in one line. Both appear in Markdown and HTML. YAML holds it in `meta.deployment`. The appendix lists open protections first and says for each observation why it is no finding. The result describes the deployment, not a commit or one repository of a combined assessment.
- If a representative response lacks an expected protection, the report adds one finding for the deployment, rated Medium at most. It lists all open protections and shows the recorded request and response and, for HTTPS, the negotiated TLS version and cipher suite. A missing redirect to HTTPS counts with `--expected-exposure internal` too, because others on the same network can read or change the traffic. A missing `Referrer-Policy` and disclosed versions stay observations in the appendix. The check does not test which other cipher suites or TLS versions the server accepts.
- The finding counts in the totals and appears in all formats. In YAML its `source` is `deployment-check`. It cites no source file, so SARIF names the path `deployment` and the address. No model sees the result, and no other finding, severity, ranking or score changes.
- For a representative response, the report links the open protections of this finding to related topics. Finding cards, Top Threats groups, Operational Strengths and §6 control categories on the same topic carry a note with a link to the check, and each open protection in the appendix lists the related findings and control categories. For example, a missing CSP is noted on cross-site scripting findings and in Browser and Cross-Origin Controls. The topics come from a fixed table of finding CWEs, strength groups and control categories, so a note can occasionally sit next to a finding the observation does not affect.
- If the check fails, the assessment continues. The start and closing warnings remain visible with `--quiet`. The report and `.run-issues.json` record the cause. Invalid input, such as a URL with credentials, still stops the run before the check.
- `--resume` reuses a completed check when the scheme, host, port, full path, query and expected exposure match. A fragment change alone makes no difference. If an older run lacks the request comparison, recorded request, response context or current masking rules, Analyzer checks once more. Re-rendering and exports use the saved result.

Use the status and response type to decide whether you checked the intended page. The request prefers HTML. An API can return an HTML login page or an error from a gateway. Analyzer reads only the headers and cannot tell whether the body matches the declared type. The standalone command returns 0 for any completed response, 1 if the check failed and 2 for invalid input.

| Response | What the check establishes |
| --- | --- |
| Successful HTML or XHTML | Document checks include script and framing restrictions. |
| Successful JSON, including media types ending in `+json` | Check the declared Content-Type. For sensitive data, look for `Cache-Control: no-store`. Its absence alone is no defect. The check cannot establish what caches stored. |
| Redirect, no content, problem details, other or unknown type | The result is limited to this response. The check cannot establish how a normal page or API result is protected. |
| HTTP 401 or 403 | The endpoint denied anonymous access. The headers may describe a sign-in or denial page. |
| HTTP 404, 405 or other error | Check the path, method and service. HTTP 502 and 504, or a 5xx through a configured proxy, leave application reachability unknown. |

Only successful 2xx HTML and JSON responses with no indication of empty content or problem details count as representative for this request. Limited observations and advice stay in the appendix. In structured results, see `http.response_kind`, `http.representative`, `http.limitation` and `http.reachability`. Older reports may lack these fields.

For a valid certificate, the check shows the full days remaining at check time. More than 30 days is OK. With 8–30 days left, a notice suggests confirming the renewal schedule. With 7 days or less, a warning calls for immediate attention. Less than a day still counts as valid until the expiry time. A certificate validation error stops the request.

Below the results, the command and report show the evidence: the request as sent, without proxy credentials, then the status and the evaluated headers of the response, one per line. Other headers, cookies, `Location` and the body are left out. CSP nonces and hashes and URL query values appear as `…`, and long values are shortened. The start checks of `assess` show no header values. Results saved before this excerpt existed have none.

The command and report suggest fixes for each weak, missing or unusable protection. The same guidance appears in `check-https --json` and in the report under `meta.deployment.https_check`. Look for the optional fields `http.notice`, `tls.renewal`, `headers[].recommendation` and `evidence`. Earlier reports may omit these fields.

`--pentest-target` stays a separate option for pentest exports; neither option takes the other's value.

### Interpret browser protections

The command and assessment report distinguish a setting the server sent (`observed`) from a specific behavior the policy limits (`restricted`). A policy can limit one behavior and leave another open. The totals count individual checks, including several checks of the same Content Security Policy (CSP). Older reports keep the results recorded at check time.

- **CSP.** On HTML pages, Analyzer checks script elements, inline event handlers and evaluation of strings as code separately. For example, `script-src-elem 'unsafe-inline'` can permit inline scripts even with `default-src 'self'`. Enforced policies apply together. A report-only policy blocks nothing. The check also covers embedded objects, base URLs, form submissions and framing, and describes connection limits and upgrades of insecure requests. It does not assess individual trusted hosts, nonce quality or policies in the page body.
- **HSTS.** For HTTPS domain names, Analyzer flags a lifetime below 180 days as weak. From 180 to under 365 days it shows a notice. A year meets the Analyzer target. A short lifetime can be intentional during rollout. The result says whether the rule includes subdomains. Preloading is optional.
- **CORS.** A wildcard permits public reads without credentials. A wildcard combined with credential permission is unusable for credentialed reads. The check sends no `Origin` header, so it cannot determine whether the server reflects arbitrary origins or exposes private data.
- **Cookies.** For each cookie the response sets, Analyzer names the cookie and its `Secure`, `HttpOnly` and `SameSite` attributes. It never shows the value. Over HTTPS, a cookie without `Secure` is weak, and `SameSite=None` without `Secure` is weak because browsers reject it. A missing `HttpOnly` is a notice, because scripts may need some cookies; session cookies should have it. Over HTTP, the redirect result covers the transport. Cookies set later, for example after sign-in or by scripts, are not part of this one anonymous request.
- **Optional policies.** For HTML, Analyzer describes simple camera, microphone and geolocation rules in Permissions-Policy, window relationships in Cross-Origin-Opener-Policy (COOP) and embedding in Cross-Origin-Embedder-Policy (COEP). It also describes Cross-Origin-Resource-Policy (CORP) for resource responses. An absent optional policy is `not set`. Unsupported rules are `not checkable`. Neither result establishes a security defect. The assessment report lists absent optional policies in one line below the table.

## Review an assessment with AI

Analyzer checks the launch context and the Markdown and YAML reports before opening the assistant. A report that contains a recognized secret blocks the handoff. After launch, the assistant controls its own file reads and model calls.

After a scan completes, the next steps include `appsec-analyzer review` with that scan's result directory. The command opens interactive Claude Code or Codex with the existing assessment and the bundled [review skill](../skills/review-assessment/SKILL.md) for evidence-based discussion and remediation planning. No export or new scan is needed.

```sh
appsec-analyzer review /path/to/assessment
appsec-analyzer review /path/to/assessment --with claude
appsec-analyzer review /path/to/assessment --with codex --preview
```

Install and sign in to the chosen assistant first. Analyzer uses `claude` or `codex` from an absolute directory on your PATH. Claude Code starts with the same command, environment and sign-in check as for `assess`: `APPSEC_CLAUDE_EXECUTABLE` sets another command; see [provider access](configuration.md#provider-access). Shell aliases do not apply, because Analyzer starts the command without a shell. Before it starts Claude Code, and with `--preview`, `review` shows the command and the program it found. To send Claude Code through a gateway such as LiteLLM, you can also set the gateway's variables under `env` in `~/.claude/settings.json`. A saved `claude-cli` adapter defaults to Claude Code; `codex-cli` defaults to Codex. API providers, including the `codex` API profile, and older results without adapter metadata require `--with` or an interactive selection. The assistant uses its own configured model and account, independently of the assessment's role models and budget. Further usage can incur charges or consume subscription allowance, and native session-history settings apply.

The result must be a private completed assessment with unchanged recorded artifacts, just as for export. Modified, incomplete, incompatible, linked, or secret-containing results are refused. Preview validates the result and shows the skill and context without launching an assistant; use `--with` if no coding assistant was recorded. Launch requires an interactive terminal and has a four-hour limit. Ctrl+C uses the native assistant's cancellation behavior; exit the assistant to return to Analyzer. Analyzer propagates its exit status; preparation errors return 2.

If a newer Analyzer created the result, an older installation cannot read it and says so. In an interactive terminal outside CI, a pipx installation asks whether to run `pipx upgrade --pip-args=--force-reinstall appsec-analyzer`, naming the installed version and the source it installs from. Nothing is installed without a yes. After the update, the message names the newly installed version, and you run `review` again. Other installations print only the hint to update.

The skill is supplied to this session with a read-only facts helper for IDs, severity, components, and topics. No global skill installation is needed. Ask, for example, “Explain F-003 and its evidence,” “Which mitigations should we do first?” or “Prepare a fix and tests for F-003.” The helper reads only validated published model data; an omitted requirements catalog is not evidence of compliance. For moved or deleted checkouts, select the appropriate source before asking for implementation; report discussion remains available.

The session starts in a fresh private working directory with references to the original reports. Codex starts in a read-only sandbox with approval prompts; Claude Code starts in plan mode with project settings and automatic CLAUDE.md loading excluded. Repository and result-directory hooks are excluded; native user and managed controls remain active. User and managed assistant configuration and login remain external to the assessment. This is an external assistant session, not an Analyzer job confined to the original admitted source snapshot. For implementation, explicitly request a change and use the assistant's permission workflow after checking current source against the examined revision. Preserve the saved assessment; proposed fixes or risk decisions do not automatically update findings.

Offline tests cover the handoff, but live interactive behavior and the assistants' own sandbox and permission enforcement have not been qualified.

## Exports and compatibility

To export a saved assessment as HTML and YAML without model calls, run

```sh
appsec-analyzer export --assessment /path/to/assessment \
  --output /path/to/new-export
```

Add `--svg` for separate diagrams, `--pdf` for a PDF, or both for all four outputs. The `--html` switch explicitly requests the HTML report. Each format is written once.

Use `--formats` to replace the default selection. For example, `--formats markdown yaml` gives the previous default files. The switches also work with an explicit selection. For example, `--formats yaml --svg` writes YAML and diagrams without HTML.

`export` requires a completed `.assessment-state.json`, a model that passes the current schema, and artifacts matching every recorded digest. The source directory must be owned by the current user and private (mode 0700). The destination must not exist and must be outside Git checkouts and separate from the source; its parent must exist. Analyzer creates it with mode 0700 and publishes files with mode 0600. An interrupted or failed export is not a completed bundle; retry into a new directory. The saved assessment is left unchanged. Older standalone files without compatible state require explicit migration or reassessment.

A saved assessment can contain up to 64 MiB per published file and 128 MiB across all published files, including optional exports and stamped copies. Analyzer checks these limits before publishing and when opening the result for export or review.

Markdown, HTML and PDF require the saved Markdown report. If the run used `--no-markdown`, select formats that use only YAML, such as `--formats yaml svg`. HTML needs no additional program; PDF requires WeasyPrint. Document conversion embeds only recorded local images, validated embedded SVG, and diagrams that the built-in renderer draws from shapes and encoded text; it rejects active markup and external image resources. HTML draws Mermaid diagrams with that renderer, without a browser; a diagram it cannot draw stays a code block, with a warning. PDF keeps Mermaid source as a code block, with a warning. SARIF and pentest tasks retain the existing evidence and CWE filters, and Threat Dragon is a lossy diagram projection. Keep YAML for the complete model. Missing tools, modified inputs or failed validation cause exit 2 without a success result; success returns JSON with artifact digests and `model_calls: 0`.

`results` checks the hashes of already published files. The published model is `appsec-assessment.yaml`.

### Export individual SVG diagrams

Use `--svg` to add diagrams to the HTML and YAML export. For diagrams alone, run

```sh
appsec-analyzer export --assessment /path/to/assessment \
  --output /path/to/new-export --formats svg
```

The command reads the saved YAML, so it also works after `assess --no-markdown`. It leaves the report unchanged and needs no model calls or extra programs. The diagrams can contain internal file paths, routes, source code lines and case descriptions, so share them like the report.

The diagrams go into the `diagrams` folder of the export, apart from the reports. Files are named `data-flow-<finding-id>.svg` and `abuse-case-<case-id>_<finding-id>….svg`, and the export JSON lists them with that folder, such as `diagrams/data-flow-F-007.svg` or `diagrams/abuse-case-AC-T-002_F-005_F-013.svg`. An abuse-case name lists, after an underscore each, the findings of its steps in step order; a case without findings has none. Remove the fixed prefix, the `.svg` extension and, for an abuse case, everything from the first underscore to get the exact report ID, including its hyphens and leading zeros. A very long list ends with the number of left-out IDs, such as `_and-4-more`; the export JSON lists every finding of each abuse-case diagram under `abuse_case_findings`. The name of an abuse-case diagram changes when a later assessment links the case to other findings. When combining exports from different assessments, pair the ID with the `run_id` from the export JSON.

Each diagram can be read without the report. A one-sentence summary sits at the top and a legend at the bottom.

- `data-flow-F-007.svg` reads from top to bottom. It starts with the entry route, its method and the parameter, then crosses the trust boundary into the function that reads the input. Each step shows its code line, with the attacker-controlled value underlined in red. The safeguard is a hexagon with the reason it does not protect. The vulnerable step has a red frame, and the finding's fix stands beside it. Every injection finding in the register gets a diagram, and so does any other finding with a recorded trace or a reviewed input path with a usable source location. Alternative entry points share one step. If the review could not establish where the input comes from or how it reaches the code, the diagram shows the affected code with its file and line, an amber dashed box with the review's reason in place of the missing steps, and the safeguard as not established. No solid arrow crosses the gap, and the summary says that the flow is not fully established.
- `abuse-case-AC-T-002.svg` is a sequence diagram. The attacker and the parts of the system involved are columns, and each step is an arrow labelled with what the attacker does. The box beside each step gives its result, the finding that makes it possible and, for an open step, why it stayed open. A green box marks the fix that breaks the chain. The header gives the goal, the actor and the overall verdict and flags incomplete checks. Catalog entries without recorded steps get no diagram.

Code lines and function names are recorded during the assessment, while the repository is still there. Results from earlier Analyzer versions, and combined assessments of several repositories, show file and line instead; the code line of an injection finding without a trace is recorded from this version on. A line that may contain a secret is never shown, and a comment at the end of a code line is left out. The function name is read from the nearest enclosing declaration and can be missing. If the finding does not name its route, the diagram uses the route whose handler contains the input and says so. Abuse cases from earlier versions show the recorded outcome of each step between the attacker and the system.

When a review records several inputs or callers, follow the path labels (P1, P2, …) and arrows. A shared step means that the paths cite the same source location. Each path keeps its own safeguard result. The arrows show the order of the recorded evidence. A gap interrupts the arrows. The compact trace and the detailed paths appear separately in the same file when both are available. If every path passes only the lines the trace already shows, the paths are listed without repeating those steps.

The JSON response lists the generated files and their digests and, under `abuse_case_findings`, the findings of each abuse-case diagram. If neither kind of diagram is available, the response includes a warning.

Tools can read the SVG root's `id` and `data-kind` (`data-flow` or `abuse-case`). Each step is a group with `data-step` and a stable `id`, such as `F-007-input` or `AC-T-002-step-1`. In a flow the review did not establish, the gap is the step `gap` and the safeguard carries `data-status="not-established"`. In a data flow, each connection has its own `id` and refers to the step IDs through `data-from` and `data-to`. Source references use `data-file`, `data-line` and, when available, `data-repository-id` and `data-sha256`. Abuse case steps carry `data-verdict`, `data-unverified` and any linked `data-finding-id`; each party is a group with `data-participant`, and a chain-breaking fix carries `data-mitigation-id`. These identifiers refer to the saved assessment. Use the YAML for the complete model.

For each reviewed path, the group with `data-path` gives the input name (`data-name`), source kind (`data-source`), safeguard result (`data-safeguard`) and ordered step IDs (`data-steps`). Steps and connections list the path IDs they belong to in `data-paths`. These lists use spaces as separators. Follow the same path ID through a shared step to keep different callers separate. A step with `data-gap="true"` has no usable citation and no connecting arrows.

### Other workflows

Interactive triage, automated code fixes, baseline installation, and plugin hooks are not part of the public Analyzer CLI. The separate [security score](security-score.md) gives a limited deterministic indication without model calls. The independent [AuthNZ review](authnz-review.md) checks authentication and authorization through Claude CLI without a prior assessment. To check a single abuse case, see the [Threat Analyst guide](threat-analyst.md).
