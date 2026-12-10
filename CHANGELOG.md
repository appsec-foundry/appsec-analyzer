# Changelog

Notable changes, including development history inherited from AppSec Advisor. Historical entries retain their original command names; see the [README](README.md#commands) for current Analyzer commands.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

<!-- Add entries here as work lands; promote them into a dated heading at release. -->

### Added

- Findings without a traced data flow now show how they could be exploited: who can reach the weakness, what an attacker gains, and which control should stop it, each with its source lines or the gap the review could not close. The path never changes a finding's verdict, and runs take somewhat longer. See [how a finding could be exploited](docs/security-assessment.md#how-a-finding-could-be-exploited).
- `assess --pause-after controls` stops a run before the survey with exit code 4, so you can check at low cost whether a repository gets through the first phases; `--resume` finishes the run later. See [stop after a phase](docs/security-assessment.md#stop-after-a-phase).

### Changed

- `review` now starts Claude Code like `assess`: with the same command, environment, and sign-in check. Before starting, it shows the command, and `--preview` shows it too. All commands now find `claude` only in absolute PATH directories; if yours sits in a relative one such as `./bin`, set `APPSEC_CLAUDE_EXECUTABLE`. See [provider access](docs/configuration.md#provider-access).
- `assess` with a Git URL no longer needs `--output`. Without it, results go to the same private directory as for a local clone of that repository, so both runs continue one assessment. See [Git URLs](docs/security-assessment.md#git-urls).
- `assess` now uses the Git token you name with `--git-token-env` for the platform settings check too, when all repositories are on one host, so you no longer need to repeat it with `--platform-token-env`. Results can therefore show more checked settings than before. See [platform security settings](docs/platform-security-settings.md#in-a-scan).

### Fixed

- `assess`, `review`, and the other model-backed commands work again with a Claude gateway such as LiteLLM. They no longer stop with "Claude CLI authentication status is unavailable" when a gateway token is set in `ANTHROPIC_AUTH_TOKEN`, or when a launcher prints a notice before Claude CLI's answers. If the sign-in check still fails, the message says why and reminds you that shell aliases do not apply; see [provider access](docs/configuration.md#provider-access). Such runs now show API billing with their costs instead of "Subscription".
- Vue and Svelte component files (`.vue`, `.svelte`) are now scanned. Before, scans skipped them, so outbound calls, unsafe HTML output and AI use in these files were missing from results. Current model names such as `gpt-5`, `gemini-2.5` and `o3-mini`, and settings such as `OPENAI_API_KEY`, now also count as AI use. Assessments of such code can make more model calls.
- `assess` no longer stops at the budget question when nobody answers for hours. The run waits until you answer, and that time no longer counts against its time limit. If the time limit does end a run, the message now says so and how to continue.
- `assess` no longer stops after the report is written with "redact_known_secrets.py failed with exit 2" and no further reason, as on Juice Shop: a sentence such as "accepts any #access_token= fragment" was taken for a secret, depending on where a line break fell in `threat-model.yaml`. If a secret-shaped value does remain, the stop now names the file and line.
- `assess` no longer stops at the end with "combined report composition failed … unresolved TOC/link anchor: #f-014" when the report mentions a finding that has no entry of its own, such as a duplicate of another finding. Such a mention now leads to the original finding or appears without a link.
- `assess` no longer stops in the controls phase with "Assessment packet exceeds its context limit" for an application that owns a whole source tree, as Ghost's core does. The control job and the evidence review listed every file of their component; beyond half the job's packet, its largest folders now appear as file counts per repository and folder in `folded_paths`, as in the trust-boundary phase, and each folded file can still be read by its path.
- `assess` no longer stops in the trust-boundary phase with "Assessment packet exceeds its context limit" when a crossing leads to an application that owns a whole source tree, as Ghost's core does. Such a component listed every one of its files to the boundary job; beyond the half of the packet a batch may fill, its largest folders now appear as file counts per repository and folder in `folded_paths`, as in the architecture phase, and each folded file can still be read by its path.
- `assess` over several repositories no longer stops in the architecture phase with "Local architecture cannot create a cross-repository connection" after three attempts. A repository's own architecture step can no longer mark its calls into another repository as such a connection, and a rejected result now names each flow to change.
- `assess` no longer stops in the architecture phase with "StopIteration in client_entry_evidence" when a client component covers its app's entry file through a folder or a glob instead of listing it, as on Ghost.
- `assess` no longer stops in the architecture phase when a repository assigns a credential the word `component` or the repository's own name, as Strapi's LikeC4 model does with `auth = component '…'`. Such a value was masked inside every component ID the model was shown, so it could name no component. Words Analyzer builds its own IDs from and the repository names are no longer treated as secrets, and a correction names each unknown component ID together with the IDs to use.
- A job whose drafts were rejected until its model calls ran out no longer stops with "Assessment source-read exchange limit reached without the required complete draft". The stop now says that the calls ran out after the rejected results and how many went to reading and to quotation or citation corrections; the attempts below it name each rejection.
- `assess` corrects boundary and control results that cite source outside their scope instead of stopping. A boundary candidate that cited a file of another crossing was told the file lay outside "this job's sources", although the job had served it, and the run stopped after the corrections ran out (seen on dvrestaurant). The correction now names every such citation with the crossings or components it must stay within and how to fix it, and the analyst instructions state the rule.
- `assess` no longer rejects a quotation that copies the source exactly as the model was shown it. A word such as `authenticate` in `token = authenticate("…")` was taken for a credential and masked in every file, so a faithful quote of `api/authenticate` no longer matched the stored source and the run stopped with an exchange-limit error (seen on jhipster-sample-app). A called function is no longer taken for a credential, and quotations, proposed fix lines and analyst excerpts are compared with the source as stored and as shown.
- `assess` no longer hangs in the first phase on large monorepos such as Strapi or Ghost. Such runs ended after about 17 minutes with exit code 139 and no message; a step that records no progress for 15 minutes now only notes where it was, and the run goes on.
- `assess` no longer stops when folder or file names contain brackets, such as Next.js routes like `app/api/[id]/route.ts` or Nuxt pages like `pages/users/[id].vue`. Runs stopped in the first phases with "Assessment architecture violates repository evidence or ownership rules", or in threat analysis with "names a missing or unsafe file". When a cited file is rejected, the message now says whether it does not exist, is not a single repository file, or belongs to another repository of the run.
- `assess` no longer stops before the first phase with "Model input still contained a known or detected secret value" when documentation shows a token placeholder such as `"umami_…"`, or when a test password is also a name in code, such as `internals.newPassword`.
- `assess` no longer stops in the first phase with "Component refers to uncaptured source" when a password in the repository is also part of its file paths, such as `petclinic` in Spring PetClinic.
- `assess` no longer stops in the architecture phase with "Assessment packet exceeds its context limit" on large repositories such as Wagtail, BookStack or Saleor.
- `assess` no longer rejects repositories with many images or fonts, such as WordPress or Ghost, with "Selected sources exceed the aggregate admission limit"; only the source the assessment reads counts toward the limit.
- `assess` no longer stops in the architecture phase with "needs a unique component owner" because of an identity configuration in a stub or benchmark folder.
- `assess` in the container image no longer rejects a repository that contains a symbolic link to itself, such as Kubernetes Goat, as one that "points outside the repository".
- `assess`, `scan-sources`, `audit-requirements`, and `authnz-review` no longer refuse a repository because it contains IDE configuration such as `.devcontainer/devcontainer.json` or `.vscode/tasks.json`. When the repository check still stops a run, it lists each path with its reason and names `--trust-mode trusted` only for commands that offer it.
- A new organization distribution no longer fails with "bundled organization profile is invalid". The example it is created from now accepts engine 0.2; in an existing distribution, update `compatibility.core` in `org-profile.yaml`.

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

- Standard and thorough assessments verify authentication, authorization, session management, input validation, and language model use alongside the survey; thorough also checks data protection. Verification adds model cost, shown in advance, and produces item-level results with linked findings and explicit contradictions; the Verification Items appendix starts with findings and partial protection. A finding that only verification reports and the evidence review refutes stays in the findings register but does not count toward the verdict, risk distribution, weaknesses, or fixes (REQ-040). Profiles choose the aspects of each depth with `depths.<depth>.verify` and can record scanner-linked items without model calls; see [verification configuration](docs/security-assessment.md#configure-verification).
- Verification items cover cross-site request forgery and session handling (`TC-SESSION-01`, `TC-SESSION-02`), repeated-attempt limits and second factors (`TC-AUTHN-05`), webhook signatures and replays (`TC-AUTHN-08`), certificate validation by clients (`TC-DATA-04`), Kubernetes and Helm (`TC-INFRA-02`), tenant isolation (`TC-AUTHZ-04`), and management, debug, and metrics routes without a detected guard, such as `/actuator/heapdump` (`TC-AUTHZ-02`). Session management adds an estimated USD 1 per Juice Shop run; no run has measured it yet.
- Business abuse cases: `standard` and `thorough` check up to 16, so all seven built-in business rules run, and prefer cases that verification does not already cover; `thorough` adds application-specific cases, and `assess --abuse-cases` adds technical and business cases at `quick`. Organization and scan profiles configure depths and abuse cases, repository cases live in `docs/security/abuse-cases/` (`.appsec/abuse-cases/` still works), and `appsec-analyzer abuse-cases` lists definitions and saved results without model calls.
- Experimental: `assess` accepts several `--repo` options to assess checkouts as one system, with cross-repository evidence and attribution; replacing a combined report requires `--rebuild`. Before the run, it checks without a model call that each repository links to the others, for example through a host, a route, a package dependency, or a queue name. An unlinked repository needs a `yes` in a terminal and otherwise causes a warning; `--skip-preflight`, `--resume`, and `--rebuild` skip the check.
- `assess`, `scan-sources`, `score`, and `audit-requirements` accept a local directory without Git. A `.gitignore` applies as in a checkout, nothing is written into the directory, the report shows no commit, and a directory that contains another selected checkout is rejected. See [Directories without Git](docs/security-assessment.md#directories-without-git).
- Assessments accept HTTPS and SSH Git URLs, including merge and pull request URLs, and remove the temporary checkout afterwards. Private HTTPS repositories can use a token from `GIT_TOKEN`, `GITLAB_TOKEN` (GitLab hosts only), or a variable named with `--git-token-env`. Access honors `HTTPS_PROXY` and `NO_PROXY`, retries a failed HTTPS URL once with `.git`, and names the cause of a failure, such as a rejected token or certificate.
- `--requirements` of `assess`, `audit-requirements`, `authnz-review`, and `analyze-threats` also reads OSCAL catalogs in JSON or YAML, gives every control the priority MUST, leaves out withdrawn controls, and records the format and checksum of the file. Profiles, XML, catalogs above a command's limit, and catalogs that need more than 32 context rows per component are refused before any model call; see [catalog formats](docs/security-requirements-audit-skill.md#catalog-formats).
- Source and configuration rules find code that turns off a framework's CSRF protection, management or profiling features that configuration or an import turns on (Spring Boot Actuator, the H2 console, Go's `net/http/pprof`), production debug modes with detailed error pages, clients that accept any TLS certificate, and Kubernetes Services or Helm values that expose a database, broker, or remote-administration port (IAC-098, IAC-099). Local development and test profiles are left out. A hit becomes a finding only after the evidence review, so hits add review calls.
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
- `thorough` examines every program file of each component in extra survey jobs that leave a share of the budget for later steps and name the files they do not reach (REQ-004). Client code gains its own security signals at every depth, such as raw HTML bindings, HTTP interceptors, route guards, and browser storage. Thorough runs send more source code to the model host and cost more; the run header says so.
- Findings that a request or other input reaches carry their runtime verification context (`verification_context`). The longer answers cost an estimated USD 0.35 to 0.50 per standard run at Sonnet 5.5 prices.
- A finding counts as confirmed exploitable only with source evidence of insecure code, attacker reachability, and no stopping control. Reports name unresolved checks and coverage gaps.
- More work runs side by side: `max_parallel` defaults to 4 (3 when the components divide by three, 2 for Codex and Copilot subscriptions), and trust-boundary review, abuse-case checks, evidence-review batches, and a component's survey jobs run in parallel up to that cap. Near the spending limit a call holds 1.5 times the largest call of its kind instead of a flat USD 2, so runs stay parallel longer; the limit stays hard. A run that cannot finish required work keeps an incomplete result marked as such.
- Trust-boundary classification lets the crossings of a large component share its context instead of one job per crossing. On a Juice Shop standard run, offline, 20 crossings need 4 jobs instead of 14; that phase cost USD 1.53 with 14 jobs. The effect on boundary results is not yet measured live.
- The PHP SQL and command injection rules (INJ-PHP-001/002) follow request input within one function or file, including Laravel and Symfony request objects, and count escaping, casts, allowlists, and anchored patterns as safeguards. On DVWA they find 22 instead of 7 vulnerable calls and no longer report 4 safe ones; on WordPress 6.4.3 the reports drop from 36 to none. The score of a PHP repository can change.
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
- Finding ratings follow the evidence: a finding settled by a confirmed abuse-case step counts as confirmed; a finding whose evidence the review left open or refuted is no longer raised to Critical by its weakness type; and a configuration rule hit counts as insecure practice, marked "Development only" without raising the verdict when its file serves only local development, such as `compose.dev.yaml` (REQ-009).
- Applications that sign in through SSO or OIDC show their browser users as a legitimate role and no longer get missing User Registration or Password Reset controls: a `GET` login that redirects to an identity provider, SAML and OIDC callbacks, OAuth client registration such as `/connect/register`, and unrelated controls such as a registry credential helper no longer count as password sign-in or open self-registration. A route behind a detected guard is no longer listed as public by design because of its name, and a finding in a route file takes its attack vector from the route registered just before it.
- Route and flow detection finds more: Express and Koa routers mounted with `use`, with the guard at the mount; route paths from constants or configuration, such as an OIDC callback; each method of a route chain; admin guards such as `requireAdmin()`; `req.session` as cookie authentication; TypeScript imports written with `.js`; REST calls across lines, URL constants, and HTTP-client instances; and outbound calls to URLs from settings, such as webhooks. `attack_surface` notes name the handler code, for example `registered: server.ts:311; handler: routes/profileImageUrlUpload.ts:16`.
- Trust-boundary detection covers separate deployments, build channels, and outbound calls, including request-chosen URLs, and architecture diagrams distinguish network and build boundaries, unauthenticated requests, and client-to-route calls.
- Scanner fixes: the configuration scan also runs for repositories whose only infrastructure files are Kubernetes, Helm, Terraform, `compose.yaml`, or `Dockerfile.<name>`; the npm missing-lockfile check applies only with a `package.json`; weak-random checks find names such as `session_token` or `API_KEY`; PHP checks no longer match `require` inside a longer name and report `php_source`; and source analysis excludes archived reports as code evidence, avoids wildcard-CORS findings without credentials, detects OAuth implicit-flow tokens read from `location.hash`, and follows more JavaScript middleware and imported handlers.
- Report content: Remediation Priorities names a first measure when no measure has priority P1 or P2; fixes for findings that the ranking raises move to the matching priority band; the Management Summary shows the findings register's counts beside the risk distribution when they differ and names cited findings the review left open; findings publish only route IDs the assessment contains; AI / LLM Exposure files verification findings under their OWASP LLM categories; and reports handle empty registers and broken links.
- Titles and weaknesses read correctly: finding titles keep clauses such as "using a withdrawn right" and words such as `secret/token` and lose leftovers such as "in and"; mitigations for CWE-668 and CWE-1357 are named after their fix; CWE-693 findings no longer appear as outdated dependencies; a shared CWE takes the narrative of the mechanism the finding describes; and `.trim()` calls no longer count as deny-list validation.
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
