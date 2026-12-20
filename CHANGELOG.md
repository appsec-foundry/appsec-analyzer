# Changelog

Notable changes, including development history inherited from AppSec Advisor. Historical entries retain their original command names; see the [README](README.md#commands) for current Analyzer commands.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

<!-- Add entries here as work lands; promote them into a dated heading at release. -->

### Added

- Every assessment result now includes a [`README.md`](docs/security-assessment.md#output-and-continuation) that lists its files, gives the main counts and shows how findings, mitigations and abuse cases relate. A `README.md` of your own in the output directory stays as it is.
- Export traced finding data flows and recorded abuse cases as [individual SVG diagrams](docs/security-assessment.md#export-individual-svg-diagrams) that can be read without the report, kept in their own `diagrams` folder of the export. Data flows show the route, functions, code lines and fix; abuse cases show each attacker step as an arrow between the parts of the system involved.
- The findings overview counts the findings with [runtime-test details](docs/security-assessment.md#run-an-assessment) and those without, and finding cards list their open test questions. The counts describe test plans, not test results.

### Changed

- [Exporting a saved assessment](docs/security-assessment.md#exports-and-compatibility) now writes HTML and YAML by default. Add SVG diagrams or a PDF with a switch, or use `--formats markdown yaml` to keep the previous output.
- [Injection reviews](docs/security-assessment.md#how-injection-findings-are-rated) now follow assignments, callers and stored values across more languages and check safeguards on each path, including findings from automatic checks and abuse cases. Additional SQL patterns and deeper checks can increase model costs.
- The findings overview flags unconfirmed exploitation and manual checks, including injection findings with unknown sources at Medium or below. Confirmed exploitation now reads "confirmed by static analysis", because the analysis runs no attacks. The report counts locations with fixed inputs separately and SARIF shows the cited steps for each reviewed input path.
- The [data flow](docs/security-assessment.md#how-injection-findings-are-rated) on a finding card now names the HTTP entry point, login requirement and request parameters and says whether the review checked the flow in the code. Routes sharing a URL and method keep their own login details.
- Verification now also checks Java code that evaluates expressions or templates, such as SpEL, OGNL, Groovy or FreeMarker, and Java code that deserializes data with Jackson default typing, XStream, SnakeYAML, Kryo, Hessian or Fastjson. Results for Java projects can contain more findings, and assessments can make more model calls.
- The [deployment HTTPS check](docs/security-assessment.md#check-the-deployments-https-settings) explains certificate renewal, browser policies, cookie attributes and JSON cache settings with masked header evidence. Only representative responses add notes to related findings, strengths, controls and the summary.

### Fixed

- Many findings in the YAML result had no runtime-test details, and combined findings listed "no runtime context" beside real test variants. The analysis now asks for test details or the reason they are missing on every finding, and combined findings keep only the real details.
- An injection weakness that the survey or a scanner and verification both found could appear as two findings. It is now one finding that names each method when both trace the same input and code line.
- Deployment reports now hide unnamed cookie values and query values that could appear in header evidence or server descriptions.
- A failed deployment check now warns you even with `--quiet`. The assessment continues and records the cause.
- A protected value could appear exploitable, or a fixed value could hide another input at the same location. Injection reviews now check that the evidence covers the affected operation and each identified input.
- `scan-sources` now identifies Go, C#, Ruby, Dart and Kotlin findings by their source language. Earlier scans labelled them as Node.js or Java.
- When a LiteLLM gateway budget is used up, `assess` now stops at once and says so, instead of reporting an unnamed host error. Stop messages also show the HTTP status, the exit code and, with Claude CLI, the provider's own error message.
- The report could understate the survey cost when a component needed several jobs. The total cost and spending limit were unaffected.
- The severity summary showed Low as `n/a` even when Low findings were in the findings register, so the counts did not add up to the total. It now shows their number.
- When a run stops, the message now also lists the checks it replaced, the model calls it repeated, and fallback-model answers before the stop. Timeouts and invalid model replies are named by their cause.
- Resuming a [deployment check](docs/security-assessment.md#check-the-deployments-https-settings) now detects changes to query parameters and long paths. Slow name resolution can no longer hold up the assessment beyond the check's time limit.

## 0.2.2 (2026-12-14)

### Changed

- [Codex CLI assessments](docs/model-selection.md#codex-cli-profile) now run four jobs in parallel by default. If you hit plan limits, use `--max-parallel 2`.
- The HTML report no longer needs Pandoc. See [reports and exports](README.md#reports-and-exports).
- `assess --pdf` now stops before any model call when WeasyPrint is missing.

### Fixed

- `assess` no longer stops in the Architecture phase with "Outbound call has ambiguous component ownership".
- Findings based only on a matching code pattern or route registration no longer skip [evidence review](docs/security-assessment.md#survey-and-verification).
- `score` no longer rates Authentication & Session and Access Control 100/100 when it found no routes. Scores can change.
- Route checks find more routes in Express, Spring Boot and FastAPI projects.
- Permission, Docker and GitHub Actions checks give more accurate results.

## 0.2.1 (2026-12-10)

### Added

- Findings without a traced data flow now show how they could be exploited: who can reach the weakness, what an attacker gains, and which control should stop it. Runs take somewhat longer. See [how a finding could be exploited](docs/security-assessment.md#how-a-finding-could-be-exploited).
- Scans now cover Vue and Svelte files (`.vue`, `.svelte`) and recognize current AI model and provider names. Results for such code can contain more findings, and assessments can make more model calls.
- `assess --pause-after controls` stops a run before the survey, so you can check at low cost whether a repository gets through the first phases; `--resume` finishes it later. See [stop after a phase](docs/security-assessment.md#stop-after-a-phase).

### Changed

- `assess` with a Git URL no longer needs `--output`; results go to the same directory as for a local clone of that repository. See [Git URLs](docs/security-assessment.md#git-urls).
- `assess` also uses the token from `--git-token-env` for the platform settings check when all repositories are on one host, so `--platform-token-env` is no longer needed there. See [platform security settings](docs/platform-security-settings.md#in-a-scan).
- `review` now starts Claude Code the same way as `assess` and shows the command first. All commands now look for `claude` only in absolute PATH directories; otherwise set `APPSEC_CLAUDE_EXECUTABLE`. See [provider access](docs/configuration.md#provider-access).

### Fixed

- Model-backed commands work again with a Claude gateway such as LiteLLM and no longer stop with "Claude CLI authentication status is unavailable". Such runs now show API billing instead of "Subscription". See [provider access](docs/configuration.md#provider-access).
- `assess` now completes on large repositories and monorepos such as Ghost or WordPress. Before, runs stopped with "Assessment packet exceeds its context limit" or "Selected sources exceed the aggregate admission limit", or ended after about 17 minutes with exit code 139.
- `assess` no longer stops when ordinary text, code names or paths in a repository look like a secret, such as a token placeholder in documentation, a function called `authenticate`, or a password that is also part of a path. Such runs stopped with errors about secret values, uncaptured source, or rejected quotations.
- `assess` no longer stops in the architecture phase on certain repository layouts: paths with brackets such as Next.js or Nuxt routes, client apps whose entry file is covered by a folder, identity configuration in stub folders, and calls between repositories in a multi-repository run.
- `assess` corrects more rejected model results instead of stopping, for example citations outside a job's scope. If a job still runs out of model calls, the message says why its results were rejected.
- `assess` no longer stops at the budget question when nobody answers for hours; waiting time no longer counts against the time limit.
- `assess` no longer stops at the end with "unresolved TOC/link anchor" when the report mentions a finding without its own entry, such as a duplicate.
- The repository check no longer refuses repositories with IDE configuration such as `.vscode/tasks.json`, or, in the container image, with a symbolic link to themselves. When it still refuses, it lists each path with its reason.
- A new organization distribution no longer fails with "bundled organization profile is invalid". In an existing one, update `compatibility.core` in `org-profile.yaml`.

## 0.2.0 (2026-12-06)

### Added

- `check-https --base-url URL` checks a deployed HTTPS address with one anonymous request and without model calls: TLS version, certificate, security headers, CORS, and disclosed server versions. `assess --base-url URL` adds the result to the report without sending it to a model. See [`check-https`](README.md#check-https-https-settings-of-a-deployment).
- `assess` and `audit-requirements` check up to eight requirement catalogs as one set when you repeat `--requirements`, for example guidelines, blueprints, and OSCAL catalogs. See [several catalogs](docs/security-requirements-audit-skill.md#several-catalogs).
- `--claude-token-env NAME` reads the Claude API key or OAuth token from a variable you name. `APPSEC_CLAUDE_EXECUTABLE` can name a launcher with arguments, such as `my-launcher claude`, and now applies to every command that starts Claude, not only `assess`. See [provider access](docs/configuration.md#provider-access).

### Changed

- Each finding in the report shows its affected code and its fix on one card, with a proposed code change where it matches the examined source. Proposing changes adds model cost that has not been measured yet.
- `assess` also writes an HTML report, `appsec-assessment.html`, that loads nothing from other hosts and draws its diagrams without the Mermaid CLI, also in the container image; `export --formats html` now draws them too. `--no-html` skips it and `--no-markdown` leaves out the Markdown report instead; without Pandoc, the run names the command that creates the HTML report later.
- The report no longer shows the table of earlier runs. Labels under its title show when the assessment ran, at which depth, and that no finding was tested in the running application; the run history stays in `appsec-assessment.yaml`.

### Fixed

- An assessment no longer stalls after reconnaissance when the repository contains minified JavaScript, such as a bundled jQuery.
- `assess`, `score`, and `scan-sources` no longer stop on secret masking, for example with "Model input could not be checked for secrets", when the repository contains a very short or blank password, such as in a test, or quotes Analyzer's own redaction markers. The model can now also read and cite files whose name is partly masked.
- When a model declines a request under its usage policy, such as a cyber safeguard, the run names the refusal and its category and suggests another model or a narrower scope, instead of an unnamed error. Analyzer no longer repeats a declined call; refusals from Codex CLI and Copilot CLI are not yet recognized.
- A run with the Claude CLI stops within seconds when the API rejects the credential (HTTP 401 or 403), instead of after about three minutes. The message names an expired `ANTHROPIC_AUTH_TOKEN` as a possible cause.
- `stop`, Ctrl-C, and `docker stop` pause an assessment within seconds also during steps without model calls, such as a scanner, and no longer leave a partly written threat model behind.
- `progress` no longer fails while a run writes an event.

## 0.1.0 (2026-11-28)

First release of AppSec Analyzer as a standalone command. The notes compare it with AppSec Advisor 0.6.0-beta.4, the last release in the history below.

### Added

- Standard and thorough assessments verify authentication, authorization, session management, input validation, and language model use alongside the survey; thorough also checks data protection. Verification adds model cost, shown in advance, and produces item-level results with linked findings and explicit contradictions. Profiles choose the aspects of each depth with `depths.<depth>.verify` and can record scanner-linked items without model calls; see [verification configuration](docs/security-assessment.md#configure-verification).
- Verification items cover cross-site request forgery and session handling, repeated-attempt limits and second factors, webhook signatures and replays, certificate validation by clients, Kubernetes and Helm, tenant isolation, and management, debug, and metrics routes without a detected guard, such as `/actuator/heapdump`. Session checks add model cost.
- Business abuse cases: `standard` and `thorough` check up to 16, so all seven built-in business rules run, and prefer cases that verification does not already cover; `thorough` adds application-specific cases, and `assess --abuse-cases` adds technical and business cases at `quick`. Organization and scan profiles configure depths and abuse cases, repository cases live in `docs/security/abuse-cases/` (`.appsec/abuse-cases/` still works), and `appsec-analyzer abuse-cases` lists definitions and saved results without model calls.
- Experimental: `assess` accepts several `--repo` options to assess checkouts as one system, with cross-repository evidence and attribution; replacing a combined report requires `--rebuild`. Before the run, it checks without a model call that each repository links to the others, for example through a host, a route, a package dependency, or a queue name. An unlinked repository needs a `yes` in a terminal and otherwise causes a warning; `--skip-preflight`, `--resume`, and `--rebuild` skip the check.
- `assess`, `scan-sources`, `score`, and `audit-requirements` accept a local directory without Git. A `.gitignore` applies as in a checkout, nothing is written into the directory, the report shows no commit, and a directory that contains another selected checkout is rejected. See [Directories without Git](docs/security-assessment.md#directories-without-git).
- Assessments accept HTTPS and SSH Git URLs, including merge and pull request URLs, and remove the temporary checkout afterwards. Private HTTPS repositories can use a token from `GIT_TOKEN`, `GITLAB_TOKEN` (GitLab hosts only), or a variable named with `--git-token-env`. Access honors `HTTPS_PROXY` and `NO_PROXY`, retries a failed HTTPS URL once with `.git`, and names the cause of a failure, such as a rejected token or certificate.
- `--requirements` of `assess`, `audit-requirements`, `authnz-review`, and `analyze-threats` also reads OSCAL catalogs in JSON or YAML, gives every control the priority MUST, leaves out withdrawn controls, and records the format and checksum of the file. Profiles, XML, catalogs above a command's limit, and catalogs that need more than 32 context rows per component are refused before any model call; see [catalog formats](docs/security-requirements-audit-skill.md#catalog-formats).
- Source and configuration rules find code that turns off a framework's CSRF protection, management or profiling features that configuration or an import turns on (Spring Boot Actuator, the H2 console, Go's `net/http/pprof`), production debug modes with detailed error pages, clients that accept any TLS certificate, and Kubernetes Services or Helm values that expose a database, broker, or remote-administration port. Local development and test profiles are left out. A hit becomes a finding only after the evidence review, so hits add review calls.
- Every finding card states how reliable the finding is, as high, medium, or low, with the reason. The level says how sure the report is that the weakness is real, not how severe it is.
- Figure 1 shows OAuth 2.0 and OpenID Connect sign-ins step by step for any provider, including one that runs inside the system. Fetching public discovery documents or signing keys no longer appears as missing authentication.
- A container image runs Analyzer with Docker or as an OpenShift Job, without root rights and with credentials supplied only at start. It contains Claude CLI and HTML export but no PDF export. See [Run Analyzer in a container](docs/container.md).
- Commands without model calls: `platform-settings` checks GitHub and GitLab repository security settings through read-only API requests (a self-hosted GitLab through `GITLAB_HOST`); `repo-profile` shows repository size, languages, and build manifests; `distribution init` and `distribution update-engine` create an organization's own Analyzer command and align its engine pins.
- `appsec-analyzer update` updates a pipx installation after an explicit yes and shows the version before and after. `appsec-analyzer --version` prints the release version, or the commit and its date for other builds. `python -m appsec_analyzer` starts the CLI when the command is not on `PATH`.
- `assess --console-log` also saves the console output as `console.log`, readable only by you; `--console-log color` keeps the colours and `--console-log html` writes `console.html`. See [progress and diagnostics](docs/security-assessment.md#progress-and-diagnostics).
- Threat Analyst supports code hypotheses, selected abuse cases, change-specific questions (`--question`), and read-only design exploration (`--explore`). It uses existing threat-model context unless `--isolated` is given, and honors organization Opus bans.

### Changed

- `appsec-analyzer scan` is now `assess`. `assess --non-interactive` requires `--repo` and an explicit `--profile` (or legacy `--host`). Starting without a command shows examples with exit code 2, and a mistyped command shows the grouped command overview.
- Assessments are published as `appsec-assessment.*` instead of `security-assessment.*`, including the report, the YAML model, the figures, and the exports, and reports name AppSec Analyzer and the version that ran the assessment. Results saved under the old name are no longer read, and `review` refuses them. A new run in the same output directory replaces them but starts a new change history. Give the Verifier `appsec-assessment.yaml`.
- Analyzer requires Python 3.12 or later instead of 3.10, which has received no security fixes since October 2026. `appsec-analyzer update` and `pipx install --force` cannot move a pipx installation to a newer Python; run `pipx uninstall appsec-analyzer`, then `pipx install --python python3.12 git+https://github.com/appsec-foundry/appsec-analyzer.git@main` or the source you installed from.
- Releases are published on `main`, and development continues on `dev`, the new default branch on GitHub. Install with `git+https://github.com/appsec-foundry/appsec-analyzer.git@main`. An installation from the URL without `@main` follows `dev`, also through `appsec-analyzer update`, until you reinstall it with `@main`.
- `assess` uses a spending limit by depth: USD 12 for `quick`, 20 for `standard`, and 40 for `thorough`; `--budget` and a profile `budget` take precedence. With a Claude subscription, limits and budget prompts count usage at API prices.
- Every program file and server-side template belongs to a component, so the survey also covers code that discovery did not read: an API component comprises its whole package, monorepo workspace packages that a component imports belong to it, and databases that code connects to appear as data components. Before, most code of PHP, Go, Ruby, ASP.NET, and Java servlet applications went unanalysed. Assessments send more code to the survey model, so they cost more and take longer.
- When discovery leaves out a client or an API, Analyzer asks once for a correction and otherwise models the component from the code. Vendored libraries such as `*.min.js` stay outside every component, and code that belongs to no component is counted in the final summary.
- `thorough` examines every program file of each component in extra survey jobs that leave a share of the budget for later steps and name the files they do not reach. Client code gains its own security signals at every depth, such as raw HTML bindings, HTTP interceptors, route guards, and browser storage. Thorough runs send more source code to the model host and cost more; the run header says so.
- Findings that a request or other input reaches carry their runtime verification context. This adds an estimated USD 0.35 to 0.50 per standard run.
- A finding counts as confirmed exploitable only with source evidence of insecure code, attacker reachability, and no stopping control. Reports name unresolved checks and coverage gaps.
- More work runs side by side: `max_parallel` defaults to 4 (3 when the components divide by three, 2 for Codex and Copilot subscriptions), and trust-boundary review, abuse-case checks, evidence-review batches, and a component's survey jobs run in parallel up to that cap. Near the spending limit a call holds 1.5 times the largest call of its kind instead of a flat USD 2, so runs stay parallel longer; the limit stays hard. A run that cannot finish required work keeps an incomplete result marked as such.
- Trust-boundary classification groups the crossings of a large component into fewer model jobs, which lowers the cost of that phase.
- The PHP SQL and command injection rules follow request input within one function or file, including Laravel and Symfony request objects, and recognize common safeguards. On DVWA they find 22 instead of 7 vulnerable calls; on WordPress they no longer report false positives. The score of a PHP repository can change.
- The report is shorter and ordered by risk. The Management Summary's threat overview lists the most severe threats first, shows only threats with Critical or High findings when any exist, and lists two or three `Primary Measures` per threat; remediation is grouped by root cause, and Critical Findings by Root Cause replaces the Critical Attack Tree. Tables show finding IDs with one badge per severity and fold entries below High; Critical and High entries always stay visible. A threat can carry a different number than in an earlier report.
- Legitimate roles have plain names everywhere: "<project> User", "<project> Admin", and "<project> Visitor" for anonymous-only access when self-registration is closed. Roles that would share a name are drawn as one card, and a role whose access the code does not show is drawn as a User. Owner-declared roles keep their names.
- Run Statistics show model time, examined code, and calls and tokens per stage and per model. Costs appear with API billing or `--show-costs`, and an unknown amount stays unknown.
- The `assess` console says more about the run: the header names the model host and, for Claude CLI, its gateway or cloud provider, and a resumed run shows the reason; phase start lines name their models and methods; `Evidence`, `Merge`, and `All findings` lines count what each method found; progress shows spending against the limit, such as `USD 9.18 of 20.00 spent`; and the closing summary names cache reads and writes. The live status line wraps instead of being cut off, the remaining time follows measured phase durations, and `--width` sets the wrap width.
- `assess --resume` continues an unfinished run whose source, settings, or limits changed as a new run that reuses the accepted steps that still match, and keeps the saved depth when no depth is given. After an Analyzer update, stored answers are checked again without new model calls, and only steps whose instructions or contracts changed are redone. Unfinished runs from earlier builds redo most accepted analysis steps once.
- The Claude profile uses Sonnet for reconnaissance at every depth; explicit model selections and spending limits still apply. Cost and quality effects against the earlier Haiku default have not been measured. The Opus roles run on `claude-opus-5-5` instead of the `opus` alias, so the console and the cost estimate name the version that ran.
- `assess` no longer sends a test prompt to a low-cost model before the run; a rejected login, key, or quota shows at the first model call. API billing is also detected from `ANTHROPIC_AUTH_TOKEN` and the Claude CLI's own credential sources.
- When `docs/security` in the repository still holds an assessment from an earlier release, `assess` starts without it and names it at the end of the run. Only `--migrate-legacy` imports it; `--ignore-legacy` is no longer needed.

### Fixed

- Credentials with camelCase names, such as `dbPassword` or `githubToken`, and `SECRET_KEY` assignments no longer reach a model in clear text; reports and the publication check recognize the same names. Hardcoded secrets, including keys passed as arguments, are masked in all report outputs, and the delivery check covers every published text file, including `pentest-tasks.yaml`.
- Reports keep only a fixed set of formatting tags in the Markdown, HTML, and PDF outputs. Other HTML from a repository or a model appears as text, and a remote image becomes a link, so opening a report requests nothing from other hosts.
- `assess` with OpenAI API, LiteLLM, Amazon Bedrock, or GitHub Copilot CLI no longer rejects every assessment prompt before sending it, and an API call may wait as long as the call may run instead of failing after 10 seconds.
- `--fail-on` and the changelog compare a reassessment with the captured source of the earlier run. Before, a run on a source without a readable commit counted as unchanged, so the gate passed without reporting new findings.
- Failed model calls use less of the budget: with API profiles a refused request, including a rate limit, costs nothing and is repeated; a subscription rate limit is retried as a free failure; a Claude call whose answers keep failing the output schema stops after three attempts; and a citation that leaves out its repository needs no paid correction when only one repository holds the file. When too little budget is left for a call, Analyzer sends nothing and asks for a higher limit or keeps the finished work as an incomplete result. A Claude CLI result without a cost for used tokens counts as unknown instead of free.
- Assessments no longer stop on answer values that a later check rejects, such as likelihood `Critical`; on a comment or blank line cited as evidence for a flow's authentication, which is now corrected line by line; on an ignore-file pattern such as `*.env` cited as evidence; on flows to an identity provider's discovery document or signing keys; or when discovery leaves out a client's entry file.
- Interruptions leave usable state: Ctrl+C no longer turns a running step into a failed run with a traceback; `SIGTERM` removes the temporary checkouts of `assess` before the analysis starts and the temporary files of `score` and `scan-sources`; `nohup` keeps a detached run alive; and `status` reports a killed run as interrupted. A run that cannot write its state, for example on a full disk, leaves the earlier run intact, and a stop request or half-written file from a killed run no longer blocks the next run.
- Files that Analyzer cannot read are named as not analysed in the console and the report instead of stopping the capture or disappearing without a word: files without read permission, text in another encoding such as Latin-1 or UTF-16, and Kubernetes, Compose, or workflow files that cannot be parsed, also in `scan-sources` and `score`. The report also names post-processing steps that failed.
- A reply that is not JSON, is too large, or breaks the exchange contract no longer ends the run when its job is optional; the job uses its fallback and the gap is recorded.
- Stops and errors name their cause: the Analyzer check that raised a stop, with field and rule for a schema violation; the check that rejected each result and the correction that followed; the host's actual limit or error instead of `transport; check the selected host`; the failed report quality checks; and an exhausted Claude usage allowance with its reset time. An unexpected internal error ends with a short message and the code location instead of a traceback, and `--resume` continues once an update fixes it. `scan-sources` with a missing path no longer advises `--trust-mode trusted`.
- Finding ratings follow the evidence: a finding settled by a confirmed abuse-case step counts as confirmed; a finding whose evidence the review left open or refuted is no longer raised to Critical by its weakness type; and a configuration rule hit counts as insecure practice, marked "Development only" without raising the verdict when its file serves only local development, such as `compose.dev.yaml`.
- Applications that sign in through SSO or OIDC show their browser users as a legitimate role and no longer get missing User Registration or Password Reset controls: a `GET` login that redirects to an identity provider, SAML and OIDC callbacks, OAuth client registration such as `/connect/register`, and unrelated controls such as a registry credential helper no longer count as password sign-in or open self-registration. A route behind a detected guard is no longer listed as public by design because of its name, and a finding in a route file takes its attack vector from the route registered just before it.
- Route and flow detection finds more: Express and Koa routers mounted with `use`, with the guard at the mount; route paths from constants or configuration, such as an OIDC callback; each method of a route chain; admin guards such as `requireAdmin()`; `req.session` as cookie authentication; TypeScript imports written with `.js`; REST calls across lines, URL constants, and HTTP-client instances; and outbound calls to URLs from settings, such as webhooks. `attack_surface` notes name the handler code, for example `registered: server.ts:311; handler: routes/profileImageUrlUpload.ts:16`.
- Trust-boundary detection covers separate deployments, build channels, and outbound calls, including request-chosen URLs, and architecture diagrams distinguish network and build boundaries, unauthenticated requests, and client-to-route calls.
- Scanners report fewer false positives and miss less: the configuration scan also runs for repositories with only Kubernetes, Helm, Terraform, or Compose files, and source analysis follows more JavaScript middleware and imported handlers.
- Reports are more consistent: priorities, counts, finding titles, and mitigation names match the findings they describe, and reports handle empty registers and broken links.
- Abuse cases no longer take documentation files as source evidence, bind the exposed-secret case to the key that signs the application's tokens, exclude unrelated findings, and reject invalid case files without dropping valid ones.
- Progress figures: spending counts finished calls only, the remaining time no longer jumps or drops below a minute in resumed runs, and a warning printed during a run no longer leaves a frozen status line.
- Pipeline helpers start with the interpreter of the running Analyzer instead of the first `python3` on `PATH`, and the start check names the `pip install` command when `jsonschema` is older than 4.20.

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
