# Changelog

Notable changes, including development history inherited from AppSec Advisor. Historical entries retain their original command names; see the [README](README.md#commands) for current Analyzer commands.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

<!-- Add entries here as work lands; promote them into a dated heading at release. -->

### Changed

- With several repositories, the start checks name each repository, for example `local Git checkout · web-frontend`. The progress lines number the repositories in a different order, so the number alone was ambiguous.
- Analyzer requires Python 3.12 or later instead of 3.10, which has received no security fixes since October 2026. `appsec-analyzer update` cannot update a pipx installation that runs on an older Python; reinstall it with `pipx install --python python3.12 --force` and the source you installed from, for example `git+https://github.com/appsec-foundry/appsec-analyzer.git`.
- Assessments are published as `appsec-assessment.*` instead of `security-assessment.*`: the report `appsec-assessment.md`, the model `appsec-assessment.yaml`, the figures, and the exports. Results saved under the old name are no longer read. `review` refuses them. A new run in the same output directory replaces them when it completes, but starts a new change history: the history of the old result is not carried over. Give the Verifier `appsec-assessment.yaml`.
- Authorization verification (`TC-AUTHZ-02`) also examines management, debug, and metrics routes such as `/actuator/heapdump` when Analyzer detects no authentication guard on them, and management features that configuration or an import turns on. Before, no verified item examined an anonymous read of such a route, because no depth verifies the item for unauthenticated routes.
- `standard` and `thorough` also verify session management: cross-site request forgery (new item `TC-SESSION-02`), and in `TC-SESSION-01` the SameSite attribute and a new session ID at login. Estimated from an earlier thorough run, this adds about USD 1 per Juice Shop run; no run has measured it yet. A scan profile can still choose the aspects of each depth with `depths.<depth>.verify`.
- Verification items ask more: `TC-AUTHN-05` whether login, recovery, and second-factor checks limit repeated attempts and whether every login path requires an enrolled second factor; `TC-AUTHN-02` whether a failed token check rejects the request; `TC-DATA-04` whether clients validate server certificates; `TC-INFRA-02` also covers Kubernetes and Helm. Cross-site request forgery moved from `TC-FRONT-01` to `TC-SESSION-02`.
- The verification catalog is now version 7. Because its items and starting points change, `--resume` of an unfinished run from an earlier version repeats the accepted verification jobs.
- Findings that a request or other input reaches now carry their runtime verification context (`verification_context`); the survey, test case and open review instructions no longer call it optional. In the Juice Shop run only 1 of 90 findings had it. The longer answers are estimated at 35,000 to 50,000 output tokens per standard run, about USD 0.35 to 0.50 at Sonnet 5.5 prices. Because the instructions change, `--resume` of an unfinished run from an earlier version repeats its accepted survey and test case steps.
- `attack_surface` notes name the code that handles a route where it is defined, for example `registered: server.ts:311; handler: routes/profileImageUrlUpload.ts:16`, instead of calling the registration line the handler. Abuse cases that match a route also read that handler's file. The route inventory records the line in `handler_module_line`.

- Trust-boundary classification no longer sends each crossing of a large component in its own model job. When one crossing alone needs more than 64 KiB of context, usually because a large component's sources come with it, its job may take up to half the host's capacity, so related crossings share that context instead of repeating it. Smaller crossings are batched as before. On a Juice Shop standard run, offline, the 20 crossings need 4 jobs instead of 14; that phase cost USD 1.53 with 14 jobs. Whether the larger jobs change the boundary results is not yet measured live.
- Legitimate roles have plain names everywhere: "<project> User", "<project> Admin", and "<project> Visitor" for anonymous-only access when self-registration is closed. The report, Figure 1, the Threat Dragon export and `security-assessment.yaml` use the same names. Roles that would share a name are drawn as one card. Requests without a named sender start at the User card, so a report no longer lists two actors called "<project> User". Several admin roles stay apart and keep the model's name in brackets, for example "Shop Admin (Support)". Owner-declared roles keep their names. A role whose access the code does not show is now drawn as a User, so a distinction the model made between such roles no longer appears on the card.
- The PHP source rules for SQL and command injection (INJ-PHP-001/002) follow request input through assignments, concatenation, interpolation, `sprintf` and branches within one function or file, including Laravel and Symfony request objects. Escaping counts only inside quotes, `escapeshellarg` only for the shell; casts, numeric checks, allowlists and anchored patterns count as safeguards. A concatenated configuration value no longer counts as injection. On DVWA the rules now find 22 instead of 7 vulnerable calls and no longer report the 4 safe ones; on WordPress 6.4.3 the reports drop from 36 to none. Calls into other functions, object properties set elsewhere, includes and session data are not followed. The score of a PHP repository can change.
- The Claude profile uses Sonnet for reconnaissance at quick, standard and thorough depth. Explicit model selections and spending limits still apply. Cost, runtime and quality effects compared with the earlier Haiku default have not been measured.

- REST-service discovery follows multiline calls, local URL constants and common HTTP-client instances. Independent configured targets and explicit ports remain separate. Assessments retain observed outbound connections the model omitted, including destinations outside its context limit, and an unrelated login flow no longer hides a missing service from diagnostics.

- `assess` uses a spending limit by depth: USD 12 for `quick`, 20 for `standard`, 40 for `thorough`. `--budget` and a profile `budget` still take precedence. A `thorough` run needs about USD 40 on Juice Shop, so the old limit of USD 20 left out later checks such as verification.
- The depth question no longer fails with the Codex CLI and Copilot CLI profiles; it shows their call limit.

### Added

- With several repositories, `assess` checks before the run starts whether each repository links to the others, directly or through another selected repository: a host one names that another declares, a route one serves that another requests, a package dependency, or a shared queue or topic name. The check reads only the selected source and makes no model call. If a repository has no link, Analyzer names it and, in an interactive terminal, continues only after `yes`; any other answer stops before the run starts. Without a terminal, and with `--non-interactive` or `--quiet`, a warning appears with the start checks and the run continues. One repository, `--skip-preflight`, `--resume`, and `--rebuild` skip the check. The run reuses the check's source inventories, so it adds no second scan.
- `assess --console-log` also saves the console output as `console.log` in the output directory, readable only by you and without the live status line. It has no colour codes unless you give `--console-log color`; `--console-log html` writes `console.html`, which shows the console's colours in a browser. `--resume` continues the file. The option makes no model call and changes no result. See [progress and diagnostics](docs/security-assessment.md#progress-and-diagnostics).

- Source rules find code that turns off a framework's CSRF protection (Spring Security, Django and Flask-WTF, Rails, ASP.NET Core, Laravel), management or profiling features that configuration or an import turns on (Spring Boot Actuator, the H2 console, Go's `net/http/pprof`), production debug modes that show detailed error pages (Django, PHP, Rails, ASP.NET Core), and clients that accept any TLS certificate (Python, Go, Java and Kotlin, .NET, Ruby, PHP). Profile files for local development and tests are left out. Like every rule hit, each hit becomes a finding only after the evidence review, so hits add review calls.
- Configuration rules IAC-098 and IAC-099 find Kubernetes Services and Helm chart values that expose a database, broker, or remote-administration port through a NodePort or a public load balancer.
- Verification item `TC-AUTHN-08` asks whether routes that receive webhooks verify the sender's signature in constant time and reject replays. It applies only to components with a route whose path names a webhook or hook.
- Each verification item of an aspect that a depth verifies has example code with and without the weakness under `tests/fixtures/test-cases/`, and a test checks that the item applies to both and finds candidates in the vulnerable code.
- A container image runs Analyzer with Docker or as an OpenShift Job. It contains Claude CLI and HTML export but no PDF export, runs without root rights, and takes credentials only when it starts. The build checks the base image, Python packages, and Claude CLI against pinned digests and hashes and takes only files that Git tracks. See [Run Analyzer in a container](docs/container.md).
- `assess --abuse-cases` checks technical and business abuse cases at `quick` depth, which otherwise skips them. It adds model calls.
- Every finding card states how reliable the finding is, as high, medium, or low, with the reason. The level says how sure the report is that the weakness is real, not how severe it is.
- `assess`, `scan-sources`, `score`, and `audit-requirements` accept a local directory without Git. A `.gitignore` applies as in a checkout, nothing is written into the directory, and the report shows no commit. See [Directories without Git](docs/security-assessment.md#directories-without-git).
- `--requirements` of `assess`, `audit-requirements`, `authnz-review`, and `analyze-threats` also reads OSCAL catalogs in JSON or YAML. Analyzer detects the format from the content, assigns the priority MUST to every control, leaves out withdrawn controls, and records the format and the checksum of the supplied file. Profiles, XML, and catalogs above a command's limit are refused before any model call; see [catalog formats](docs/security-requirements-audit-skill.md#catalog-formats).
- Figure 1 shows OAuth 2.0 and OpenID Connect sign-ins step by step for any provider product, including a provider that runs inside the system: the sign-in, the token request with its grant, and requests that carry the provider's access token to the application. Common client libraries and token checks are recognized, and fetching public discovery documents or signing keys no longer appears as missing authentication.
- Private HTTPS Git URLs and merge or pull request URLs can use a token from `GIT_TOKEN` or `GITLAB_TOKEN` (GitLab hosts only), or from any variable named with `--git-token-env`; a failed access now names the variables it looked for.
- Standard and thorough assessments verify authentication, authorization, input validation, and language model use alongside STRIDE analysis; thorough also checks data protection. Verification adds model cost, shown in advance, and produces item-level results with linked findings and explicit contradictions. Profiles can also record scanner-linked verification items without model calls; see [verification configuration](docs/security-assessment.md#configure-verification).
- Assessment depths and business abuse cases are configurable through organization and scan profiles. Standard and thorough runs check business abuse cases; thorough adds application-specific cases. `appsec-analyzer abuse-cases` lists definitions and saved results without model calls.
- `appsec-analyzer platform-settings` checks GitHub and GitLab repository security settings through read-only API requests, without model calls. A self-hosted GitLab is checked when `GITLAB_HOST` names it. `--platform-token-env` of `assess` now stops at the start when the repositories are on several hosts.
- `appsec-analyzer distribution init` creates an organization's own Analyzer distribution; `distribution update-engine` aligns its engine pins. Both work on local files only.
- `appsec-analyzer repo-profile` shows local repository size, languages, and build manifests without model calls.
- Experimental: the headless runner accepts repeated `--repo` options to assess several checkouts as one system, with cross-repository evidence and attribution. Replacing a combined report requires `--rebuild`.
- Threat Analyst supports code hypotheses, selected abuse cases, change-specific questions (`--question`), and read-only design exploration (`--explore`).
- Headless assessments accept HTTPS and SSH Git URLs with authenticated access and automatic temporary checkout cleanup.
- `appsec-analyzer update` updates a pipx installation of Analyzer with `pipx upgrade --pip-args=--force-reinstall` after an explicit yes. It makes no model call.
- `appsec-analyzer --version` prints the release version, or the commit and its date when the build is not a release.
- `python -m appsec_analyzer` starts the public CLI from a checkout or when the command is not on `PATH`; `python -m appsec_analyzer.cli` remains supported.

### Changed

- A mistyped command now shows the grouped command overview with a short description of each command, and the error last, instead of a bare list of names.
- The survey instructions now match what the survey actually receives and may return. Rules for inputs and fields that no longer exist were removed, and the survey leaves `cvss_v4` empty, as it already did in saved runs. Findings can shift slightly between runs.
- `assess` checks up to 16 optional business abuse cases at `standard` and `thorough` depth instead of three and eight, so all seven built-in business rules run. To check fewer, set `abuse_cases` per depth in a scan or organization profile.
- The `assess` header names skipped abuse cases once, in its Scope block, with the reason.
- The threat overview in the report's Management Summary is about two thirds shorter. Findings stand as IDs by severity under their component, and on screen an ID shows its title when you point at it. The `Fix` column is now `Primary Measures`: two or three measures, one per root cause, most important first. All measures stay in the Mitigation Register.
- The report writes a severity the same way everywhere: a colored dot and a plain word, such as `🔴 Critical`.
- Assessment progress lists abuse cases and their results in the groups `Technical`, `Business`, and `Custom`, and the phase's start line names these groups. `Custom` holds organization, repository, and selected cases, whatever they check. The cases still run side by side, and the checks and the report are unchanged.
- Assessment progress shows the run's total against its limit, such as `USD 9.18 of 20.00 spent`, when a phase, the survey, verification, or one of their components finishes, with the amount in color on a terminal and only in runs that show costs. The verification start now calls its remaining amount `available after the completion reserve`, because it excludes the part reserved for finishing the run.
- Verification keeps candidate locations with shared source files, models and handlers together when dividing work. It avoids overlapping source windows and reviews identical verification findings once while retaining all item and finding links. Live cost and runtime effects have not been measured.
- Catalog verification can omit controller-derived identity fields and source hashes from model replies. Analyzer restores these values from the captured sources and applies the existing evidence checks before saving results. This reduces repeated output data; live token and cost savings have not been measured.
- The report's threat overview lists the most severe threats first. Its order used to come from a list in a data file, so a High threat could stand above a Critical one. Equal risks now compare their three heaviest findings, and the numbers in the table, Figure 2, and the attack path list follow the same order. A threat can therefore carry a different number in two reports.
- When any threat has a Critical or High finding, the threat overview, Figure 2, and the attack path list show only those threats and name the others below the table. Without such findings, the overview shows all threats.
- Report tables are shorter. Rows run by risk, finding lists show IDs with one badge per severity, and long lists fold entries below High into a closed block. Critical and High entries always stay visible. Tables keep their words whole at narrow widths, and the HTML page is wider.
- Run Statistics show the real model time, the examined code, and calls and tokens per stage. A new table lists calls and uncached, cache, and output tokens per model. Costs follow the rule of the console: they appear with API billing or `--show-costs`, and an unknown amount stays unknown.
- `assess` keeps running jobs side by side near its spending limit. A running call used to hold USD 2 of the limit although calls cost a fraction of that, so a USD 20 run fell back to one call at a time from about USD 14. Calls now hold what their kind of job has cost in this run, and the report reserves twice the largest survey job instead of a flat USD 2, which also avoids budget questions a run does not need. The limit stays hard, and a call stopped at the lower amount is repeated once with the full one.
- A call near the limit now holds 1.5 times the largest single call of its kind instead of 1.5 times its largest job, because the limit applies per call and a job can make several. Runs stay parallel longer, which matters most with a lower limit.
- Verification skips TypeScript files the build leaves out of the program production starts, such as code samples served as text. On Juice Shop this removes 155 of 275 apparent routes and 12 of 32 verification jobs, with all 82 scanner hits kept. Live cost and runtime effects have not been measured. The files stay in their component, and the report lists them under "Not analysed".
- Client code assignment leaves out libraries whose file name marks them as vendored, such as `three.js` or `*.min.js`, wherever a build places them. They are named as code outside every component.
- Post-processing reads the report's YAML with the faster parser in the 20 scripts that still used the slower one.
- The `assess` console says what each method and step did: an `Evidence` line counts confirmed, unclear, and refuted findings; the `Merge` line says what rules, the merge review, and verification combined; an `All findings` line counts what each method found alone; and the finalization shows one line per report section and step instead of one changing line.
- The closing summary of `assess` names the cache reads and writes beside the token total, so the total no longer reads as tokens the model processed anew. Hosts that report no cache figures keep the plain total.
- `appsec-analyzer update` and the update that `review` offers for a result of a newer Analyzer show the installed version before they ask and the newly installed version afterwards, as release version or commit and date, so you can see which version you run.
- When the repository's `docs/security` still holds a finished assessment from an earlier release, `assess` starts without it instead of stopping, and names it at the end of the run. Only `--migrate-legacy` imports it, and only before the first run into the destination. `--ignore-legacy` is still accepted but no longer needed.
- `assess` refuses a requirements catalog that needs more than 32 context rows per component before the first model call, instead of silently leaving the later requirements out of the analysis. A remote catalog is read only up to 16 MiB and its redirects are checked against the URL policy.
- Pipeline helpers that validate the threat model and read run costs now start with the interpreter of the running Analyzer instead of the first `python3` on `PATH`, so an environment-managed install no longer fails on a different Python's older libraries.
- The start check of `assess` and `preflight` stops with the `pip install` command when `jsonschema` is older than 4.20, instead of failing in the middle of a run.
- The scanner line of the `assess` console lists the hits of each deterministic scanner (source auth, authz confirm, mass assignment, config/IaC, architecture), including scanners with none.
- The `assess` header shows the model host (Claude CLI, Codex CLI, GitHub Copilot CLI, LiteLLM gateway, Amazon Bedrock API) in a `Host` row before the billing row; Claude CLI also names the gateway host (from `ANTHROPIC_*BASE_URL`) or cloud provider it is routed through.
- Discovery now serves a missing serving unit's entry file with its correction, so a model that omitted the frontend or API component can model it instead of repeating its answer.
- API billing is detected from `ANTHROPIC_AUTH_TOKEN` and from the Claude CLI's own credential source (settings key, key helper, Bedrock, Vertex), not only from `ANTHROPIC_API_KEY`; such runs no longer show as subscription usage.
- Git URL preflight honors `HTTPS_PROXY` and `NO_PROXY`, announces the host it is checking, and names the host in a timeout message.
- A failed Git URL access now names the cause, such as a rejected token, an unreachable host, a rejected certificate, or a missing repository, instead of one general message.
- An HTTPS Git URL without `.git` that fails is tried once with `.git` on the same host, so a GitLab URL copied from the browser works. The output shows the URL that worked.
- The remaining time in the `assess` console follows phase durations measured on quick and standard runs. Quick no longer starts with about 30 minutes for a run of about 22, and standard no longer shows too little time during threat analysis and finalization. The estimate accounts for the depth's quality checks and the architect review of thorough.
- A resumed run, or a new run that takes over an unfinished one, shows a `Resumed` row in its header with the reason, and skips repeating the deterministic scanners when source and Analyzer are unchanged. Scanner results are kept in the output's work directory, never inside the analyzed checkout.
- `assess --resume` no longer refuses an unfinished run whose source, settings, limits or time limit changed. It continues as a new run that reuses the accepted steps that still match, with the limits of the command, and the run header names the cause. A completed run still needs a start without `--resume`.
- Assessment reports name the tool as AppSec Analyzer instead of appsec-advisor and show the Analyzer version of the run. A report rendered again later keeps the version that ran the assessment.
- `assess` no longer sends a test prompt to a low-cost model before the run. The access and provider checks remain; a rejected login, key or quota now shows at the first model call in Reconnaissance.
- `appsec-analyzer scan` is renamed to `assess`. `assess --non-interactive` requires `--repo` and an explicit `--profile` (or legacy `--host`). Starting without a command shows examples and help guidance, with exit code 2.
- Standard and thorough runs prioritize built-in business abuse cases not already covered by verification; team-supplied and explicitly requested cases keep their place.
- Management summaries group remediation by root cause and severity. Critical Findings by Root Cause replaces the Critical Attack Tree.
- Headless controller assessments analyze up to four components concurrently within the budget and retain an explicitly incomplete snapshot when required work cannot finish.
- Headless findings count as confirmed exploitable only with source evidence of insecure code, attacker reachability, and no stopping control. Reports identify unresolved checks and coverage gaps.
- Architecture diagrams distinguish network and build trust boundaries, unauthenticated requests, and client-to-route calls more precisely.
- Threat Analyst uses existing threat-model context unless `--isolated` is passed; reviews follow relevant imports and earlier finding references.
- `scripts/run-headless.sh` uses the controller for single-repository assessments and rejects `--incremental`, `--rerender`, and `--pr-mode`. `--audit-requirements` uses the repository named by `--repo`.
- Headless output shows component progress and delivered files, with detailed diagnostics under `--verbose` and wrapping controlled by `--width`.
- The start line of each phase says what the phase does and names the models of its agents in parentheses, for example `(Sonnet 5.5)`, instead of only the model. In the threat analysis, the start line names the methods from the run header, such as `Scanners, Survey and Verify`, and the start lines of Survey and Verify name their models.
- The Opus roles of the `opus` and `opus-cheap` reasoning models run on `claude-opus-5-5` instead of the `opus` alias, so the console and the cost estimate name the version that ran. Haiku roles still use the `haiku` alias, which follows the host. `--no-opus` still applies.
- Repository abuse cases move to `docs/security/abuse-cases/`; `.appsec/abuse-cases/` remains supported.
- Trust-boundary review and abuse-case checks run up to `max_parallel` jobs at once instead of one after another. A run paused by provider rate limits names a smaller `--max-parallel` value for a new run that reuses the accepted jobs.
- `max_parallel` defaults to 4 instead of 2, or 3 for a run on the default whose components divide by three, and stays 2 for Codex and Copilot subscriptions.
- A component's evidence-review batches run side by side, and the run caps all simultaneously running model calls at `max_parallel`.
- At every depth, a component's survey jobs run side by side after its first job, so a large component no longer holds up the run. `--resume` reuses them as before.
- The completion summary's Verification line counts findings, controls, partial and undecidable items only, and names the other report formats by short name.
- With a Claude subscription, USD limits and budget prompts say that they count subscription usage at API prices. The limits themselves are unchanged.
- The Verification Items appendix starts with the results that need attention: findings and partial protection, then undecided items and evidenced controls, each with its title, component, reason, and findings. Not-applicable, not-examined, and disabled items share one line per aspect, and only items with a result get a detail section. Before, the appendix listed every item for every component, mostly as not applicable, with internal candidate counts.
- A thorough assessment examines every program file of each component, in extra survey jobs that run side by side after verification; they leave a share of the budget for the steps after them, never ask for more, and files they do not reach are named as unexamined (REQ-004). Client code gains its own security signals at every depth, such as raw HTML bindings, HTTP interceptors, route guards, and browser storage. Thorough runs send more source code to the model host and cost more; the run header says so.

### Fixed

- Credentials with camelCase names, such as `dbPassword`, `adminApiKey` or `githubToken`, and `SECRET_KEY` assignments no longer reach a model in clear text. Before, only names such as `db_password` or `DB_PASSWORD` were recognized, in source code, JSON keys, and YAML values alike. Reports and the publication check recognize the same names. A camelCase name assigned a function call, such as `verifyToken = promisify(jwt.verify)`, stays readable.
- A directory without Git that contains another selected Git checkout is rejected as an overlapping selection before anything is copied. Before, Analyzer accepted both and left the checkout out of the directory's copy.
- `SIGTERM` before the analysis of `assess` starts, for example while a Git URL is cloned, removes the temporary checkouts and ends with exit code 130, like Ctrl+C. Before, the process ended at once and left the checkout behind, and the next run with the same output directory refused to start until you removed it by hand.
- A model answer no longer needs a correction call when a citation leaves out its repository, as a finding's runtime verification context allows. The source check rejected each such citation as outside the scope: a thorough Juice Shop run paid 13 corrections on Opus, about USD 7.30, only to add the repository. Analyzer now sets the repository when exactly one repository of the run holds the cited file. When several hold it, the model still has to name one, and the checks that the job read the cited lines are unchanged. `--resume` of an unfinished run from an earlier version checks its stored answers again without new model calls.
- The remaining time (LEFT) no longer jumps once verification is planned. The run's progress share never falls, so after the verification jobs enlarged the threat analysis, the next surveyed components seemed to add no work. A resumed thorough Juice Shop run showed about 2h21m left after its first surveyed component; replayed with the fix, its timeline gives about 1h06m. A new run's estimate came out too short instead. LEFT now counts finished and remaining work in the phases' nominal minutes, and work taken over from an earlier attempt still stays out of the measured speed.
- The output contract of survey and test case steps no longer allows values that a later check rejects. A thorough Juice Shop run stopped in threat analysis because a finding rated its likelihood `Critical`: the model host accepted it, and the review rejected it only on the last attempt, after other corrections had used up the earlier ones. The contract now allows only what the review, the merge, and the report checks accept: likelihood `High`, `Medium`, or `Low`; no `Informational` impact or risk; at most 8 violated requirements; no empty `control_scope`; no `null` as `architectural_theme` or `generic_threat_title`; no CVSS source `dep-scan`. Three of these values passed the review and stopped the run only at the merge, after every step was paid. Security controls also need a non-empty name. Because the contracts change, `--resume` of an unfinished run from an earlier version repeats its accepted controls, survey, and test case steps.
- Hits of architecture rules (ARCH-*) now become starting points of the verification items that name them; before, the item selection read only the keys of source and configuration rules and dropped them.
- A repository whose only infrastructure files are Kubernetes manifests, Helm charts, Terraform, `compose.yaml`, or a `Dockerfile.<name>` now gets the configuration scan; before, the scan ran only when it also found a Dockerfile, a `docker-compose` file, a workflow, or an update or agent configuration, so the Kubernetes, Helm, and Terraform rules never ran there.
- The tenant isolation item (`TC-AUTHZ-04`) now starts from the code that reads or filters by a tenant or organization identifier; its starting point named a fact that nothing evaluated, so it always started without candidates.
- Findings no longer publish route IDs that the assessment does not contain. Each `attack_surface` entry lists in `route_ids` the routes it stands for, and a finding keeps only the IDs it can be resolved to there.
- When two test case steps report the same weakness, the finding that stays keeps the runtime verification context of both. A survey answer whose runtime verification context alone is still rejected after the last correction is accepted without that context instead of failing the step.
- `assess` no longer stops in Threat analysis with "Assessment job artifact violates its output contract at threats/N/title" when a finding title already ends in its own bracket, such as "(IDOR)". Analyzer appended the file and line as a second bracket, which the title rule forbids, and then asked the model three times to correct a title it had written correctly. The location is now added only when the title rule still accepts the result, in survey, verification and the open review alike. If Analyzer's post-processing ever makes a valid model answer invalid again, the run stops after that one call as an Analyzer defect instead of paying for corrections. In the 331 stored model titles of four local runs, only this one title was affected.
- `--resume` after an Analyzer update no longer pays again for accepted steps that are still valid. When an update changes only how Analyzer processes a model answer, such as setting citation hashes itself, the stored answer is processed and checked again and kept if nothing changes; only steps whose question to the model changed, or that fail today's checks, are redone. A Juice Shop standard run resumed after such an update had paid USD 4.55 again for steps that were still valid. Receipts written before this change carry no question fingerprint, so their steps are still redone once. The closing Cost rows name the calls of an earlier attempt that were redone and their cost.
- `assess` no longer stops in Threat analysis with "Architecture source content hash does not match admitted bytes" when a finding's runtime verification context cites a source without its content hash. Analyzer now sets the content hash of each cited file itself for every analysis role instead of checking the model's copy; scope, retrieval and line checks are unchanged. A citation that is still rejected is named by repository, file and line, so the correction turn can repair it. A run resumed after this update repeats the accepted jobs of analysis roles that cite sources.
- On a terminal, `assess` progress no longer leaves a frozen copy of its status line, with spinner and progress bar, when code in the run prints a warning directly. The warning used to be overwritten; it now stays readable above the next progress line.
- PHP source checks: the path and file-inclusion check no longer matches `require` or `include` inside a longer name such as `$requiredIndent`. PHP findings name `php_source` as their source type instead of `nodejs_source`.
- The weak-random checks of all languages also find secret names written as `session_token`, `resetToken` or `API_KEY`, and still ignore longer words such as `tokenizer`.
- A finding that its analysis called exploitable counts as confirmed again when a confirmed abuse-case step settles its open evidence review. It used to stay an insecure practice, so a verified Critical finding could be missing from the summary's counts. The weakness register now follows this result, because it is rebuilt after abuse-case verification.
- A finding whose evidence the review left open or refuted is no longer raised to Critical by the always-critical rule of its weakness type.
- Fixes for findings that the ranking raises move to the matching priority band, for example from P2 to P1, if they have the steps and verification of an urgent fix. `critical_findings` in `security-assessment.yaml` follows the same ranking. It holds Critical and High findings, despite its name.
- The Management Summary shows the findings register's counts next to the risk distribution when the two differ, and each scenario in the verdict names the cited findings that the evidence review left open.
- Outbound calls to a URL from an environment or application setting, such as a webhook, now count as leads for the data flows and the survey. They used to be ignored, so such a call could stay out of the report. Settings of a client bundle, whose base URL is normally the client's own backend, stay excluded.
- Budget figures in `assess` progress and on a stopped run count finished model calls only, as the stop message always said. They used to include what running calls had reserved, so the amount rose too high and then fell. The spending limit still counts those reservations.
- The live status line of `assess` wraps instead of ending in `…`, so the running step, its age and the model's state stay readable. It breaks between its parts and continues in its own column, or after the time stamp where the window leaves that column too narrow. Between model calls it names a step once and adds only its age. A running call shows its state as `writing (~12,426 chars)` or `thinking (~4,550 tokens)`. Rows and list entries that do not fit a line break between their ` · ` parts and continue in their column, without extra indentation.
- Reports keep only a fixed set of formatting tags, in the Markdown report and in the HTML and PDF exports. Other HTML from a repository or a model appears as text, and a remote image becomes a link, so opening a report requests nothing from other hosts.
- Finding titles no longer end in a leftover word such as "in and" after their file paths are removed, and ordinary words with a slash such as `secret/token` stay in the title.
- Whole source files used as text in recognized Express and Flask JSON responses no longer create server-route checks. JavaScript and TypeScript reads can pass through short private helper chains and paths built from literal strings. Helpers without arguments can also use direct named imports, private caches and bounded flat directory reads when every observed use reaches JSON. README files and common configuration alone do not invalidate the classification; their loading references still count. Imports, program entries and uncertain loading retain candidates. Scanners and source review keep access to the files; no directory names are excluded. Live cost effects have not been measured.

- Verification supplies preceding middleware context for inventory routes also served by a REST resource generator, including method-specific guards on chained routes. Candidates inside handlers preload their reaching routes' guards before less relevant source. JavaScript route extraction excludes quoted registration and guard examples, while retaining uncertain string execution and interpolated templates for review. Source locality keeps the previous candidate packing when regrouping would require more jobs.
- A new assessment that cannot write its state, for example on a full disk, leaves the earlier run intact, so `--resume` and a new run still work. A stop request or a half-written file left by a killed run no longer blocks the next run, and the message about a stale temporary checkout names the directory to remove.
- Ctrl+C no longer turns a running analysis step into a failed run with a traceback. `nohup` keeps a detached run alive, `SIGTERM` stops `score` and `scan-sources` with their temporary files removed, and `status` reports a killed run as interrupted instead of running.
- A subscription provider that rate-limits a call is retried like a free failure instead of counting as a paid one, which ended runs too early.
- A failure message from Codex or Copilot no longer takes a number in an unrelated text, such as an HTTP status inside a longer number, for the cause. A failure without a result from Claude names a rate limit.
- The missing-lockfile check for npm applies only to repositories with a `package.json`. The documented exit codes match the behavior: one Ctrl+C, `SIGTERM`, and `stop` return 3, a second Ctrl+C returns 130.
- A reply that is not JSON, is too large or breaks the exchange contract no longer ends the run when its job is optional. The reply is discarded, the job is replaced by its fallback, and the gap is recorded. A required job still ends the run.
- A source file without read permission no longer stops the capture of the whole source. It is excluded and named as not analysed in the console and in the report. The report also names post-processing steps that failed, so a report that lacks their checks no longer looks complete.
- `assess` with OpenAI API, LiteLLM, Amazon Bedrock, or GitHub Copilot CLI no longer rejects every assessment prompt before sending it, and an API call may wait for its reply as long as the call is allowed to run instead of failing after 10 seconds.
- `--fail-on` and the changelog compare a reassessment with the captured source of the earlier run. Before, a run on a source without a readable commit counted as unchanged, so new findings were never reported and the gate passed.
- A text file in another encoding, such as Latin-1 or UTF-16, is named as not analysed in the console and in the report, as an oversized file already was, instead of being dropped as binary without a word.
- A Kubernetes, Compose, or workflow file that cannot be parsed, such as a Helm template, is named as not parsed in `scan-sources`, `score`, and the report. Before, its resource checks were skipped without a trace.
- The delivery check for unmasked secrets covers every published text file, including `pentest-tasks.yaml`, which is created after the report checks.
- `scan-sources` with a path that does not exist no longer advises `--trust-mode trusted`.
- A cited ignore-file pattern such as `*.env` or `**/node_modules` in `.dockerignore` or `.gitignore` counts as configuration, not as a block-comment line. Before, a control that rested on such a file could never cite valid evidence, and the Controls step stopped the assessment after three attempts.
- A configuration rule hit is rated insecure practice instead of confirmed exploitable, and a hit in a file that serves only local development, such as `compose.dev.yaml`, is marked "Development only" and does not raise the verdict (REQ-009). A file that the repository's CI, Dockerfile, or Makefile names is not development only.
- Remediation Priorities names a measure to do first when no measure has priority P1 or P2; it then shows the best priority present. A root cause without any measure of its own says that its lasting fix applies. Before, an assessment with only Medium findings showed every row with empty cells.
- A finding that only verification reported and that the evidence review refuted no longer supports the verdict, the risk distribution, a weakness, or a fix recommendation. It stays in the findings register with the review's reason and its manual review task (REQ-040).
- `assess --resume` without a depth option continues at the depth of the saved run. Before, it fell back to `standard`, so a resumed thorough run silently became a new standard run.
- The route inventory recognizes administrator guards such as `requireAdmin()`, guard lists passed as `router.use(...guards)`, and routes whose path is a constant or a configuration value, such as an OIDC callback registered with `router.get(config.oidc.callbackPath, …)`, and each method of a chain such as `router.route('/items/:id').get(…).patch(…)`. Before, admin routes showed unknown authorization and the sign-in callback was missing from the attack surface.
- A route with a detected guard is no longer listed as public by design because of its name, and `refresh` and `status` mark a route as public only as a token refresh or a top-level probe. Before, `POST /backoffice/refresh` behind an admin guard appeared as public.
- A control outside the identity and session sections, such as a registry credential helper in the build pipeline, no longer counts as password sign-in. Before, an OIDC-only application received a "Password Reset: Missing" control.
- A finding whose evidence lies in a route file takes its attack vector from the route registered just before the evidence line. Before, a shared file name token could match an unauthenticated login route, and a session finding was reported as reachable without sign-in.
- Finding titles keep a clause such as "using a withdrawn right" when it names the object of the sentence. Before, the title "User keeps using a withdrawn right" was shortened to "User keeps".
- When an architecture result cites a comment or blank line as evidence for a flow's authentication or an external service's role, Analyzer now asks the model to fix only those lines, as it already did for threat analysis. Before, the model had to regenerate the whole result, often repeated the citation, and the assessment stopped.
- Flows to an identity provider's public discovery document or signing keys no longer stop an assessment at the trust-boundary step with `Additional properties are not allowed ('public' was unexpected)`. Two internal schemas had not been updated for the provider fields `public` and `issuer`; a schema test now compares nested fields of these schemas.
- A stop that is not a model rejection now shows the Analyzer check that raised it. A schema violation names the field, the rule and the schema rule path instead of printing the whole schema.
- When an analysis job stops after rejected results, the message names the Analyzer check that rejected each result and the correction that followed, so the cause can be traced from the message alone.
- A Claude model call whose answers keep failing the output schema now stops after three attempts and runs once more, instead of using up its spending limit and stopping the assessment.
- A stopped assessment now names the host's actual limit or error, such as a model call's spending limit, instead of `transport; check the selected host`.
- Every program file and server-side template now belongs to a component, so the survey also covers code that discovery did not read. Before, only files that discovery's model had read belonged to a component, unless Analyzer recognized the framework's routes. Most of the code of PHP, Go, Ruby, ASP.NET MVC, Razor Pages and Java servlet applications went unanalysed, as did the services and data access of recognized applications. A Spring application in the default `com.example` package was not recognized as an application at all. Assessments now send more code to the survey model, so they cost more and take longer. Code that still belongs to no component is counted in the final summary without `--verbose`.
- An assessment no longer stops with `KeyError: 'jobs'` after verification when a component had no verification item to check.
- A report with exactly one Critical finding is published again. Its attack walkthroughs linked to Critical Findings by Root Cause, a section that appears only with two or more Critical findings, and the quality check stopped the report.
- When report composition stops at a quality check, the message names the failed checks and their issues instead of the check's raw JSON output.
- An unexpected internal error now ends a command with a short message instead of a Python traceback. The message names the error and the line in Analyzer's code where it happened; `assess` keeps its finished steps, and once an update fixes the error, `--resume` continues the run. `.run-issues.json` records the same details. With `APPSEC_PLUGIN_DEV=1`, the traceback follows the message.
- With API profiles (OpenAI, Bedrock, LiteLLM), a failed model call no longer uses up its whole call allowance. A request the provider refuses, including a rate limit, costs nothing and is repeated as intended; a rejected answer counts the tokens it used; any other failure counts at most the request's worst case. When too little budget is left for a call, Analyzer sends nothing and asks for a higher limit or keeps the finished work in an incomplete result, and the report keeps a reserve for one worst-case call.
- The warning about repeated model calls names what the failed attempts cost, and the verification aspects' costs add up to the step's cost. A Claude CLI result that reports no cost for used tokens counts as unknown cost instead of free.
- Reports of applications whose sign-in runs through an SSO or identity provider now show the people who use the browser client as a legitimate role, instead of showing attackers only.
- OAuth and OIDC client registration endpoints such as `/connect/register` no longer count as open user self-registration, which had grouped authenticated users with anonymous attackers.
- A `GET` login route that redirects to an SSO or identity provider, and the `POST` callback of a SAML or OIDC sign-in, no longer count as password authentication, so reports no longer list User Registration and Password Reset as missing controls for such applications. An unrelated control whose name contains "reset" no longer hides a missing password reset.
- Mitigations for exposed ports, storage or namespaces (CWE-668) and for untrusted build components (CWE-1357) get titles that describe their fix, instead of "Scope real-time events to authorized recipients" and "Set least-privilege CI workflow permissions".
- Shared workspace packages of a monorepo that an API or client imports (`@acme/shared`), also transitively, now belong to that component and are analysed.
- Discovery gets one correction for a client application or API it left out; if the model still omits it, the assessment models the component from the code itself instead of stopping.
- A MongoDB, PostgreSQL, MySQL or Redis database that application code connects to now appears as a data component with the connection to it, also in monorepos, even when the discovery model left it out. Before, the data layer and its flows depended on that model.
- An API component now comprises its whole package (route files, services, configuration) instead of only the files the discovery model happened to read. Before, the rest stayed unowned and no analysis step examined it, so sign-in code, routers and the data flows they implement could be missing from the report.
- TypeScript imports written with a `.js` extension (ESM/NodeNext style) now resolve to their `.ts` source, so mounted routers, their guards and handler code are found in such projects.
- An assessment no longer stops in discovery when the model models a client application but leaves out its entry file; the one client component below the app's folder carries it and receives the entry file.
- Express and Koa routers mounted with `use`, from the same file or imported from another one, now appear in the route inventory with their full path and take the authentication of a guard at the mount. Client requests to such routes become data flows with their authentication instead of `?`, and these routes no longer read as unauthenticated.
- A handler that checks an express-session session (`req.session`) now shows cookie authentication instead of `other`.
- SSO verification now starts on applications that sign in with the functional `openid-client` 6 API (`discovery`, `buildAuthorizationUrl`, `authorizationCodeGrant`); before, it ended as undecidable without a verification job.
- Protection-mechanism findings (CWE-693), such as a weak CSP or an architecture finding without its own CWE, no longer appear as an outdated dependency in the weakness register.
- A weakness whose CWE several mechanisms share takes the narrative of the one the finding describes, so an OIDC callback state gap no longer reads as a cookie CSRF weakness.
- Input-validation design weaknesses no longer cite whitespace `.trim()` calls as deny-list validation.
- A scanner rule finding at a location where verification evidenced a control now shows "Contradicted by verification", as a survey finding already did. The report card also shows this note for findings that several methods found; before, it was missing there.
- An abuse case no longer takes a documentation file, such as a Markdown file outside `docs/`, as source evidence for a step.
- The abuse case for exposed secret material binds its first step to a key that signs the application's tokens, when one is reported, instead of an unrelated secret with the same weakness type.
- A run stopped by an exhausted Claude usage allowance says so and names the reset time. It no longer reports a rate limit or advises a lower `--max-parallel`, which does not shorten that wait.
- Hardcoded secrets, including keys passed as arguments, are masked in all report outputs; the secret gate fails if one remains.
- Threat Analyst honors organization Opus bans.
- Authentication checks follow more JavaScript middleware and imported handlers; ownership controls count only when they protect every recognized handler registration.
- Abuse-case verification excludes unrelated findings, distinguishes confirmed and unresolved results, and rejects invalid case files without dropping valid ones.
- Trust-boundary detection covers varied layouts, separate deployments, build channels, and outbound calls, including request-chosen URLs.
- Source analysis excludes archived reports as code evidence, avoids false wildcard-CORS findings without credentials, and detects OAuth implicit-flow tokens read from `location.hash`.
- Reports handle empty registers and repair or stop on broken links. STRIDE mappings follow weakness classes, and the Figure 1 legend no longer claims per-element STRIDE coverage.
- AI / LLM Exposure lists verification findings under the OWASP LLM categories of their verification items and no longer files a user role set from the request body under prompt injection.
- Verification no longer asks the model to correct a finding anchored at a route registered in another component's file; it may anchor there, and the instructions tell it to cite data models and guards as the trace.
- An assessment no longer stops after the merge with "Merged finding anchor is outside its component ownership" when verification anchored a finding at a route registered in another component's file. The model build and check accept such an anchor in a repository of the finding's component.
- The remaining time (LEFT) of a resumed assessment, or one that takes over an earlier run's results, no longer drops below a minute while work is still ahead. Steps taken over from the earlier run no longer count toward the measured speed.

## 0.6.0-beta.4 (2026-10-06)

### Added

- Experimental [Threat Analyst](docs/threat-analyst.md) checks planned features and selected code changes through `/appsec-advisor:analyze-threats` and `scripts/appsec-analyst-cli`.
- Figure 1b maps build inputs, release artifacts, evidenced attacks, and controls, with GitHub Actions and GitLab CI support.
- `scripts/analyzers/repo_scan.py` lists findings, endpoints, and technologies without a threat model. It and Security Score accept HTTPS GitHub/GitLab URLs and YAML or JSON output.
- `.appsec/actors.yaml` accepts `legitimate_roles` whose login is outside the repository.
- Report figures support dark mode.
- `export-threat-model` and `authnz-review` accept `--slug` for named exports.

### Changed

- Malicious insiders and attackers holding a user's device require explicit opt-in and otherwise appear as not assessed.
- Interactive runs confirm application purpose and worst plausible business impact, saving answers in `docs/security/business-context.md` with legacy-path fallback.
- `--stride-cap` and quick assessments retain all Critical and High findings.
- `create-threat-model` uses `auto` and `bypassPermissions` mode without a separate `Bash(*)` allow-list and reports unreadable settings.
- Management summaries identify the system and use case, distinguish confirmed from unverified findings, and avoid claims of exploitability or release readiness.
- Reports consolidate architecture and control coverage, link attack routes to prerequisites and impact, and simplify finding and remediation tables. Figure 1 adds technology and authentication labels, detail views, and a PDF appendix; older models need reassessment for authentication evidence.
- Configuration scans cover secrets and exposed data ports in Kubernetes, Helm, Terraform, and Compose, with workload attribution and explicit coverage limits. Supply-chain controls rely on repository and CI evidence; tools that may run elsewhere appear as not evidenced.
- LLM and agentic assessments report coverage for each applicable OWASP Top-10 item.
- Thorough assessments include more source evidence within the same token budget.
- Architect review checks ratings and mitigations, removes refuted and below-threshold findings, and retains accepted corrections across report rebuilds.
- Completion summaries prioritize grouped fixes and unresolved team decisions. Run Issues flag duplicate findings, missing evidence, incomplete reviews, and sharp drops in severe findings.
- `/appsec-advisor:report-error` prepares anonymised issue drafts for explicit publication approval; `--bundle-only` keeps diagnostics local.
- Baseline installations load verified modules on demand; updates use compatible signed installers and preserve installation scope and mode. The bundled baseline advances to `aiscb-0.1.19`.
- `/appsec-advisor:help` starts with a quick guide; `--all` shows the full reference.

### Fixed

- Private keys are fully redacted, and pentest exports are checked for leaked secrets.
- Config/IaC findings reach reports with correct categories and components; checks respect Git ignores, tracked agent settings, and valid workflow permissions.
- Authorization checks detect object-level gaps and mass assignment without stale results or read-only-field false positives. Route guards apply only to the handlers they protect.
- HTTP handlers remain in scope even in internal components; large components retain source coverage and prioritize severe scanner evidence.
- `authnz-review` retains scanner findings, checks unresolved permissions and disabled JWT validation, and fails its gate on incomplete analysis.
- Finding merges preserve risk, evidence, and scenario references while keeping distinct JWT failures separate. Ratings respect policy limits and verified attack-chain impact.
- Confirmed business impact reaches all runtime components; prior findings count as verified only when explicitly referenced.
- LLM analysis retains component-specific RAG and agent evidence; AI / LLM Exposure includes only relevant OWASP-tagged findings.
- Supply-chain findings account for repository-wide control coverage and identify searched files.
- Architecture diagrams distinguish endpoint controls from host controls and in-process calls from separate services.
- Reports retain assessed controls and handle free-text control domains without aborting.
- Security Score withholds ratings when required scanners fail or return invalid output.
- Large inventories, out-of-range evidence lines, and metadata no longer abort runs; omitted context and exhausted analysis budgets appear as coverage gaps.
- Retries resume saved work without duplicate attempts; interrupted runs release their locks, and rerendering preserves other runs' locks.
- Logs retain prior events, and cost totals avoid duplicate sub-agent usage while flagging missing measurements. Run plans warn when requested exports cannot complete.
- Plugin update checks advertise released versions only; error-report prompts exclude known defects.

## 0.6.0-beta.3 (2026-09-14)

### Added

- Summaries suggest up to three concrete questions for manual threat modeling, linked to findings.
- `--soft-budget` and organization profiles provide cost budgets, spending warnings, and per-phase headless totals.
- `/appsec-advisor:repo-profile` shows repository size, languages, and build manifests without model calls or network access.

### Changed

- Figure 1 groups attack scenarios, data flows, actors, and severe findings; scenario tables show verification status.
- Actor grouping recognizes self-registration and public access while preserving login and privilege requirements.
- `fix-run-issues` requires a diagnosis and gives manual remediation guidance.
- Examples move to `appsec-advisor-examples`.
- Baseline installations and updates verify release signatures and checksums.

### Fixed

- Headless runs handle asynchronous agents, interruptions, and lock conflicts; progress and tracing settings reflect the active run.
- Cost reports use actual model rates, retain stopped-agent usage, and flag missing measurements.
- Unattended runs no longer prompt for context. Discarding completed analysis with `--full` or `--rebuild` requires confirmation or `--force`.
- Deeper scans reuse unchanged reconnaissance; rebuilds preserve model details.
- Injection checks cover more NoSQL, code, and template sinks and distinguish stored, reflected, and DOM-based XSS.
- Reports retain controls and editorial work, merge duplicates, exclude refuted chains from open questions, and avoid formatting and masking corruption. Completion summaries list all requested exports.

## 0.6.0-beta.2 (2026-09-04)

### Added

- Findings and mitigations link to requirements and blueprint guidance. Summaries list failed requirements; audits identify the catalog and its age.
- Blueprint sources support separate catalogs through `catalog_file`. YAML and Threat Dragon exports retain requirements provenance and applicable assessment traces.
- `/appsec-advisor:status` reports installed versions, skills, and active profiles; `--check-updates` checks baseline and core updates.
- `/appsec-advisor:security-score` rates repositories from scanner results without a threat model.
- Scanners flag unchecked LLM output reaching rendering, interpreters, or privileged actions.
- `/appsec-advisor:update-baseline` updates an installed baseline, including organization-defined sources.
- Headless runs accept an environment-configured Claude Code wrapper.
- `authnz-review` supports pentest-task exports and organization defaults.
- Run Issues flag inconsistent agent counts, missing source context, and requirements results absent from YAML.

### Changed

- Enforcing baseline checks distinguish outdated installations from foreign ones and reject both.
- Final editing polishes prose while preserving findings, ratings, evidence, links, and numbers.
- Missing lockfiles, image digests, workflow permissions, and action pins are rated Medium rather than High.
- `--context` records its source and stops on unreadable input.
- Help and completion guidance remove unsupported options and clarify next steps.

### Fixed

- Hooks use the run's output directory; stale locks and asynchronous agent completion no longer block later work.
- Plain HTTP URLs in comments no longer cause transport findings for bundled third-party files.
- Skipped abuse-case verification appears as a coverage gap. Release gates write the failed chains and ranking before stopping.
- Disabled requirements checks ignore empty catalogs and stale counts; harvesting retains complete sections, unbracketed IDs, and declared formats without duplicates.
- Stored business context containing credentials is withheld. `--skip-context` is honored, context cannot leak between runs, and unmatched context produces a run issue.
- Reports preserve complete code references; `--slug` also names PDF and HTML exports. Run statistics, failure diagnostics, and temporary-file cleanup reflect the outcome.

## 0.6.0-beta.1 (2026-08-23)

From this release, `-beta.N` identifies a numbered prerelease of the upcoming version; in 0.4 and 0.5, `-beta` named the release line.

### Added

- Scans assess committed coding-agent permissions, approvals, hooks, and tool trust for Claude Code, Codex, Copilot, Gemini CLI, and Kiro.
- Requirements harvesting exports selected functional requirements as OpenSpec and SpecDD files.
- Optional business context, supplied interactively or with `--context`, guides scope and impact; `--skip-context` omits it.
- LLM analysis checks prompt-only restrictions, action auditability, data permissions, and approval gates, with organization policy through `llm_policy`.
- Alpha OWASP Threat Dragon v2 export supports Threat Dragon and ThreatAtlas.
- Stable trust-boundary IDs link declarations and findings across Markdown, YAML, query, and SARIF output.
- Baseline install, verification, and removal skills include `verify-baseline --enforce` for CI. Organization profiles can ship skills, baselines, and banners or disable shipped skills.
- Help shows active configuration.
- `/appsec-advisor:report-error` creates a local anonymised diagnostic bundle without sending it.

### Changed

- Reference runs cost 39.8% less at quick depth and 26.8% less at thorough depth.
- Progress identifies active steps and components; summaries explain code-derived assessment limits and reporting thresholds.
- Attack walkthroughs cover more threat categories. Verified findings at confirmed internet entry points may rise one severity level, up to High.
- Findings remain separate across trust boundaries and show STRIDE categories. `show-threat-model` includes the saved verdict, worst-case scenarios, severity counts, and stale-model warnings.

### Removed

- Runs support only full, rebuild, and rerender. Incremental, resume, PR mode, assessment dry runs, baseline restore, `--max-wall-time`, `--max-cost`, and `APPSEC_LIVE_PHASE=1` are rejected; use `--full` to reassess while preserving report history.
- The retired `--qa-scan-repo` option is rejected.

### Fixed

- Scope mismatches narrow analysis without losing cited evidence; large repositories retain required sections and report partial source coverage.
- Diagrams honor component tiers and counts, include LLM endpoints, and avoid treating browser code as a trust zone.
- Finding tables preserve references, categories, locations, and consistent severity without duplicate workflow findings.
- Long, interrupted, and malformed runs retain completed work or terminate cleanly; lock conflicts offer recovery, and cost summaries flag incomplete accounting.
- Abuse-case selection works at every depth, and verification cannot be silently skipped before rendering.
- Prompt text alone no longer counts as an injection control. Other repositories and earlier reports cannot stand in for target-source evidence.
- Supply-chain checks assess tools actually run and retain PHP dependencies. Reconnaissance detects predictable OAuth-derived and bundled client credentials.
- Requested exports are written and listed; invalid YAML cannot replace the last valid artifact. Report gates and rendering accept the same valid output.

## 0.5.1-beta (2026-07-26)

### Added

- Authentication scans detect security-question resets and password policies allowing fewer than eight characters.
- `ask-threat-model` filters by severity, component, and evidence state.
- Headless runs report per-model token usage and cost from Claude Code accounting.
- Smaller-budget screening for internal components is enabled at quick and standard depth, configurable with `--cheap-stride` and `--no-cheap-stride`.
- Agentic assessments check Claude Code permissions and hooks.

### Changed

- Large assessments use resumable component batches. Evidence checks and report review take less time and cost; supply-chain scoring better recognizes Python and npm safeguards.
- Attack walkthroughs clarify action order and technical details; preflight summarizes STRIDE depth and screening.

### Fixed

- Long runs preserve evidence and completed work, resume after analysis, and isolate concurrent runs. Component analysis no longer runs serially by mistake.
- Findings retain locations, sources, and consistent severity; stored XSS requires evidence of persistence and unsafe HTML output.
- Attack chains count as fully viable only when every step is confirmed; control assessments use verifier evidence.
- Report diagrams and control sections handle large models without broken links. Secret masking preserves unsigned-token and SQL-injection reproduction payloads.
- Packaged plugins support custom namespaces in headless mode.

## 0.5.0-beta (2026-07-18)

### Added

- `/appsec-advisor:ask-threat-model` answers questions about saved models with finding references.
- `/appsec-advisor:review-threat-model` supports bulk triage, saves a remediation plan, and retains decisions across reassessments.
- A Weakness Register groups systemic and design weaknesses by evidence and control implementation, including supply-chain risks and committed secrets.
- Access-control, cryptography, and mass-assignment scanners extend beyond JavaScript/TypeScript to Java, Python, Go, PHP, C#/.NET, Ruby/Rails, and mobile.
- Headless runs accept Claude subscription authentication through `CLAUDE_CODE_OAUTH_TOKEN`.
- Abuse cases can be selected from repository signals, paths, or source probes and gated on verified chains.
- Organization profiles can package MCP servers, requirements and severity gates, remote-fetch allowlists, Security Coach rules, and event hooks. Per-run gate options remain available.
- Agentic applications gain OWASP Agentic Top-10 coverage and linked finding tags.
- Architecture diagrams show missing tiers as placeholders.

### Changed

- OWASP Top-10 mappings and coverage checks target the 2025 edition.
- Management summaries use plain language; Security Architecture precedes the Weakness Register, with shorter tables.

### Fixed

- Refuted findings are removed; merging preserves locations and scenarios, and scanner findings receive remediation guidance.
- Abuse-case verification avoids weak matches and marks incomplete chains provisional.
- npm install-script checks exclude non-JavaScript images.
- Interrupted runs explain failures and retain context across retries and compaction.
- `--slug` names pentest-task exports to prevent overwrites.

## 0.4.0-beta (2026-07-07)

First public release, intended for guided use rather than unattended CI.

### Added

- `/appsec-advisor:create-threat-model` generates STRIDE models with architecture diagrams, trust boundaries, risk-ranked findings, and remediation guidance at quick, standard, or thorough depth.
- Markdown, YAML, PDF, HTML, SARIF, and pentest-task exports; findings link to reachable threat actors, and abuse cases combine findings into attack scenarios.
- Incremental scans reuse unchanged analysis. Business context, related repositories, and organization profiles guide assessments.
- Standalone security-requirements audits and publication of reviewed reports; generated reports are git-ignored by default.

### Known limitations

- Run `/appsec-advisor:check-permissions --update` after installation.
- Large repositories (roughly 8–10 or more components) are slower and not yet parallelized.
- Supply-chain assessment covers posture, not known CVEs; use a dedicated dependency scanner.
