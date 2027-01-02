# Changelog

Earlier releases use the original AppSec Advisor command names. See the [README](README.md#commands) for current Analyzer commands.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

<!-- Add entries here as work lands; promote them into a dated heading at release. -->

### Added

- `appsec-analyzer verify` [tests the findings](docs/security-assessment.md#test-the-findings-in-the-running-application) of an assessment in the running application with AppSec Verifier, which is now part of this repository and installed separately. At the end, `assess` offers to start it, or shows the command when nobody is at the terminal or with `--skip-verify`. At the start it says what the Verifier still needs, such as Playwright for XSS tests.
- Attack steps and checks in the report show full URLs with the [address of the application](docs/security-assessment.md#application-address): your `--base-url`, or else the address the source declares. Reports can therefore contain internal host names.
- A directory or Git URL is enough to start an assessment: `appsec-analyzer /path/to/project` is short for `assess --repo`.
- `--pentest-guide` on `assess` and `export` writes a [guide for penetration testers](docs/security-assessment.md#guide-for-penetration-testers), as HTML and YAML: what the code could not settle, the most severe points first, with the goal and the steps of each test. It needs no model calls.

### Changed

- The console of `assess` calls its checks of the code `Code checks` instead of `Verify` and `Verification`, because `verify` now tests the running application. Scripts that read these console rows need the new name.
- The verdict shows a Threat Overview: the most important dangers with what an attacker can do, the weaknesses and findings behind it, and the fix to start with. The Top Threats table with Figure 2 moved from the Management Summary to the start of Attack Walkthroughs, and Figure 1, or Figures 1a and 1b, to the start of Architecture Diagrams. Authentication is a type of threat of its own in the Top Threats table, separate from hardcoded secrets and weak cryptography.
- A measure for a single finding has the concrete fix of that finding as its title instead of a general one.

### Fixed

- The HTML and PDF export no longer stops when a report quotes code or an attack example that names an image or a script, nor when a large application has an architecture diagram with several views.

## 0.2.6 (2027-01-02)

### Added

- Assessments [check](docs/security-assessment.md#what-each-depth-verifies) MCP servers, more agent frameworks, and vector stores with the AI questions, not only code that calls a known model library. This can add model calls for applications with such parts.
- Scanner rules report tools of AI agents and MCP servers that pass an argument unchecked to code, a command, SQL, a request, or a file path, in Python, JavaScript, and TypeScript. Finding counts and scores of such applications can change.
- Assessments and scanners read GraphQL queries, mutations, and subscriptions from [JavaScript, TypeScript, and Python code](docs/security-assessment.md#which-routes-are-read), not only from schema files, and name the endpoint and arguments. Findings, scores, and the cost of a run can change for applications with a GraphQL API.
- Assessments and scanners read [more routes](docs/security-assessment.md#which-routes-are-read) and their access checks: ASP.NET Core controllers and Razor Pages, Django REST Framework, Next.js, Spring in Kotlin, on interfaces, as functional routes and with Spring Data REST, and NestJS and Fastify with their prefixes, guards, and hooks. Findings, scores, and the cost of a run can change for such applications.
- `standard` and `thorough` assessments check OAuth and OpenID Connect for [insecure use](docs/security-assessment.md#sign-in-through-an-identity-provider): in more libraries and hand-written flows, in APIs that accept a provider's tokens, in an authorization server of the application's own, and in Keycloak exports and Terraform. This adds model calls for applications that use OAuth.
- `thorough` assessments [check how secrets are managed](docs/security-assessment.md#secrets): how they reach the application, what happens when one is missing, separation, access rights, replacement, expiry, and leaks through logs and images. This adds model calls. A profile that selects `DataProt` needs `SecretMgmt` too to keep checking for embedded secrets.
- Assessments report [passwords, keys, and tokens stored in the source](docs/security-assessment.md#secrets), including in `.env` files, with file and line but without the value. Finding totals and SARIF results can rise by one. Validators with a saved copy of the output schema need the current one.
- Assessments of MCP servers check whether text that other people wrote, such as a ticket or a message, reaches the client's model through a tool and can trigger the server's privileged tools. Servers with many tools can need more model calls.

### Changed

- More findings name the [entry point](docs/security-assessment.md#data-for-further-tests) that reaches them, in the report and in `route_ids`, so that they can be tested in the running application. In Express applications this includes controllers that export an object or a class, and routes registered with `router.route(...)`; the analysis then also reads that code with the route, which can change findings and cost. When such a finding names a route the source resolves to a handler but records no request, the route's method and path are added as a request marked as derived from the route inventory.
- A finding whose request takes a raw body, such as XML, SOAP, or XML-RPC, records it as that body with its content type and a template, not as form fields, so that a test reaches it with the right body.
- Findings that the evidence review [contradicts](docs/security-assessment.md#follow-up-on-open-findings) no longer appear among the open findings of the report, whichever method found them. They stand with location and reason under "Dismissed by the code check" at the end of the findings register and count nowhere. Finding totals of a report can fall; YAML and SARIF are unchanged.
- The report is easier to read: one count of findings instead of findings and risks, one line for code check and reliability on each finding, and notes about the analysis itself at the end of the findings register. The section "Critical Findings by Root Cause" is gone, because Remediation Priorities shows the same root causes. In a wide window the HTML report shows its contents only beside the text.

### Fixed

- A finished assessment no longer stops because of a flaw in the report's navigation or layout, such as a dead link or sections out of order. Analyzer corrects dead links or shows them as plain text, and names such flaws at the end of the run. Missing or empty sections and exposed secrets still stop it.
- An assessment no longer stops at the final report check when a heading ends in code in braces, such as `{@html}` or `/users/{id}`. The report kept a link to the heading but removed the braces from it.
- Continuing an interrupted assessment after an Analyzer update or with a higher limit no longer repeats and charges most finished steps when the repository was given as a GitHub or GitLab URL, or a business context file was supplied.
- Express and Koa routes have their full path, such as `/api/users`, when the application passes its router to a function that adds the routes, or loads the router inside `use` with `require`. Before, the prefix was missing in findings and in requests for further tests.
- ASP.NET Core actions with the same name, such as a form page and the request that submits it, are all listed as entry points, not only the first. This can add model calls for such applications.
- Hard-coded fallbacks such as `process.env.KEY || '...'` and keys passed directly to a call are masked before source reaches a model.
- Express routes behind a check named like `validateToken` or `authenticateJwt` no longer count as routes without a sign-in check.
- A weakness that verification reports at another line than the survey, for example at an agent's tool instead of the function it calls, or at the same line under another weakness type, appears once in the report if a review of possible duplicates confirms that both are the same. This usually adds one model call; finding totals can fall.
- Hidden instructions in a tool are no longer reported under the title of npm install scripts.
- An assessment no longer stops because of an unusual `package.json`, `composer.json`, `pyproject.toml` or `Cargo.toml` in the project, for example a Poetry table of dependencies or a file that is not UTF-8. Values it cannot use are left out.

## 0.2.5 (2026-12-30)

### Changed

- The container image holds Claude CLI 2.1.352 instead of 2.1.311.

### Fixed

- An assessment no longer stops because a finding at several places has a very short name such as “DOM XSS”, or because the model asks for a file as `./app.py` instead of `app.py`.
- An injection weakness that the survey or a scanner and verification both found at the same place appears once in the report, also when one of them recorded no data flow or another input line. Finding totals can fall.
- Passwords and keys in more spellings are masked before source reaches a model and before a report is published: typed TypeScript constants, PHP `define` and `=>`, Go `:=`, Kubernetes `name`/`value` pairs, XML attributes and `passphrase`.
- When the [follow-up](docs/security-assessment.md#follow-up-on-open-findings) of several findings contains one answer with a wrong citation, only that answer is dropped.

## 0.2.4 (2026-12-28)

### Added

- Each finding shows the result of [checking it in the code](docs/security-assessment.md#does-a-confirmed-finding-still-need-a-runtime-test): verified, verified with a named condition, weakness only, not decided, or contradicted. More findings can be verified and have a CVSS score than before; the YAML holds the result as `code_check`.
- At `standard` and `thorough` depth, the assessment [looks again](docs/security-assessment.md#follow-up-on-open-findings) at findings its evidence review could not decide or whose attack path has a gap. This adds model calls and can change finding counts and ratings; findings it contradicts stay in the report without a score.
- `assess --sca` [checks dependencies](docs/security-assessment.md#check-dependencies-for-known-problems) for known vulnerabilities and malware without model calls and writes an SBOM as `sbom.cdx.json`. It adds at most two findings and downloads OSV-Scanner and its database on first use.
- `assess` and `scan-sources` look for [signs of a compromised repository](docs/security-assessment.md#signs-of-a-compromised-repository), such as hidden characters, encoded code that is executed, or lockfile entries that load another package. A hit adds one finding that asks you to check the locations, so finding totals and SARIF results can rise by one.
- Route checks cover [more frameworks](docs/security-assessment.md#which-routes-are-read): Laravel, Symfony, Slim and plain pages in PHP, Rails and Sinatra in Ruby, and Connexion in Python. Findings, scores and the cost of a run can change for these repositories; if no routes are found for a recognized web framework, the report says so.
- When an assessment completes, the terminal names up to five [key security concerns](docs/security-assessment.md#read-the-closing-summary) with their finding IDs. CI logs that record the output then contain them too.
- `score` shows the [tech stack](docs/security-score.md#tech-stack) the repository declares and which languages and frameworks its checks cover. Scores do not change.

### Changed

- `assess --base-url` reports missing browser and HTTPS protections of the deployment as [one finding](docs/security-assessment.md#check-the-deployments-https-settings), so finding totals and SARIF results can rise by one. The Management Summary shows the check together with the platform settings in one table; links to the former section `HTTPS Check of the Deployment` no longer work.
- The Mitigation Register shows one table per priority with the fix, the findings it resolves and its effort, most severe findings first. Tools that read the former list from the Markdown report must read the tables.
- `export --svg` draws a [data flow](docs/security-assessment.md#export-individual-svg-diagrams) for every injection finding and marks steps the review could not establish as gaps. Abuse-case file names also list the findings, such as `abuse-case-AC-T-002_F-005_F-013.svg`; tools that read the case ID from the name must cut at the first underscore.
- The Trust Boundaries section shows only boundaries with a proven violation. All others are in a collapsed list with what is still open.
- The HTML report opens with all finding cards expanded, so links and the browser's page search reach their text, and it is readable on a phone.
- If you validate results of `assess`, `scan-sources` or `score` against a saved copy of a schema, update it.

### Fixed

- An assessment no longer stops midway with “Model input still contained a known or detected secret value” because of a false alarm. If the input of an optional check cannot be masked safely, only that check is skipped and reported as a coverage gap.
- Terraform load balancers that serve an application over plain HTTP next to HTTPS are reported. A listener that redirects HTTP to HTTPS no longer counts as unencrypted.
- Remediation Priorities and the Weakness Register no longer rate a root cause below a confirmed finding that belongs to it, such as Low for a confirmed Critical mass assignment.
- Attack walkthroughs no longer call a finding exploitable when its card shows no verified attack. They mark the attack as assumed.
- An injection weakness that is one location of a grouped finding no longer appears a second time as a finding of its own, unless it is proven or rated higher than the group.
- When a scanner or Analyzer itself crashes, the [debug file](docs/security-assessment.md#find-out-why-a-run-stopped) holds the full error. A crashed scanner was reported as an invalid input before.
- Finding cards no longer list internal notes for later runtime tests, such as code that was “not served”. The YAML keeps these [test details](docs/security-assessment.md#data-for-further-tests).

## 0.2.3 (2026-12-20)

### Added

- Each assessment includes a [`README.md`](docs/security-assessment.md#output-and-continuation) that lists files, summarizes results and explains how findings, mitigations and abuse cases relate. Analyzer keeps any README you wrote.
- `export --svg` saves traced data flows and recorded abuse cases as [standalone SVG diagrams](docs/security-assessment.md#export-individual-svg-diagrams) in the `diagrams` folder.
- The overview counts findings with and without [runtime test plans](docs/security-assessment.md#run-an-assessment), and cards list open questions. Each YAML finding includes test details or explains why they’re missing, even after merging.

### Changed

- [`export`](docs/security-assessment.md#exports-and-compatibility) now writes HTML and YAML by default. Add `--pdf` for a PDF or use `--formats markdown yaml` for the previous output.
- [Injection reviews](docs/security-assessment.md#how-injection-findings-are-rated) trace assignments, callers and stored values in more languages and check safeguards on each path. Broader SQL coverage and deeper reviews can increase model costs.
- Java verification adds checks for expression evaluation, template processing and unsafe deserialization. These checks can add findings and model calls.
- The overview flags unconfirmed exploitation and manual checks, including injections with unknown sources rated Medium or below. “Confirmed by static analysis” means the code shows an exploitable weakness without a live test.
- Finding cards show the HTTP route, its login requirements, request parameters and whether the [data flow](docs/security-assessment.md#how-injection-findings-are-rated) was checked in code. SARIF cites each reviewed input path.
- The [deployment HTTPS check](docs/security-assessment.md#check-the-deployments-https-settings) shows masked headers and explains certificate renewal, browser policies, cookie attributes and JSON caching. Only representative responses add notes elsewhere in the report.

### Fixed

- Deployment reports hide unnamed cookie values and query values in headers and server descriptions.
- Injection reviews no longer mistake protected inputs for exploitable ones or let constants hide other inputs. Reports count locations with only fixed inputs separately.
- Duplicate injection findings now merge when verification and the survey or scanner identify the same input and line. The finding lists both methods.
- `assess` stops immediately when a LiteLLM gateway budget runs out. Stop messages explain errors and timeouts, show available HTTP and exit codes and list retries, replaced checks and fallback responses.
- Resumed deployment checks detect changes to query parameters and long paths, and timeouts cover DNS lookups. Failed checks warn even with `--quiet` while the assessment continues.
- `scan-sources` correctly labels Go, C#, Ruby, Dart and Kotlin findings.
- Reports no longer understate survey costs for components with multiple jobs. Total spending and budget limits were unaffected.
- The severity summary shows the Low count instead of `n/a`.

## 0.2.2 (2026-12-14)

### Changed

- [Codex CLI assessments](docs/model-selection.md#codex-cli-profile) now run four jobs in parallel by default. If you hit plan limits, use `--max-parallel 2`.
- [HTML reports](README.md#reports-and-exports) no longer need Pandoc. If WeasyPrint is missing, `assess --pdf` stops before any model call.

### Fixed

- `assess` no longer stops in the Architecture phase with "Outbound call has ambiguous component ownership".
- Findings based only on a matching code pattern or route registration no longer skip [evidence review](docs/security-assessment.md#survey-and-verification).
- Route checks find more Express, Spring Boot and FastAPI routes. With no routes, `score` no longer awards 100/100 for Authentication & Session and Access Control.
- Permission, Docker and GitHub Actions checks give more accurate results.

## 0.2.1 (2026-12-10)

### Added

- Findings without a traced data flow explain [how someone could exploit them](docs/security-assessment.md#how-a-finding-could-be-exploited) and which control should stop them. This makes runs slightly longer.
- Scans cover Vue and Svelte files and recognize more AI models and providers. This can add findings and model calls.
- Use [`assess --pause-after controls`](docs/security-assessment.md#stop-after-a-phase) to check the early phases at low cost, then `--resume` to continue with the survey.

### Changed

- `assess` accepts [Git URLs](docs/security-assessment.md#git-urls) without `--output` and uses the same results directory as a local clone.
- For repositories on one host, `assess` reuses `--git-token-env` for [platform settings](docs/platform-security-settings.md#in-a-scan). A separate `--platform-token-env` is optional.
- `review` shows the command and launches Claude Code like `assess`. All commands search only absolute PATH directories for `claude` unless you set [`APPSEC_CLAUDE_EXECUTABLE`](docs/configuration.md#provider-access).

### Fixed

- `assess` handles large repositories and monorepos without spurious context limits, source limits or crashes with exit code 139.
- Model-backed commands work again with [Claude gateways](docs/configuration.md#provider-access) such as LiteLLM and show API billing.
- `assess` no longer stops when placeholders, code names or paths resemble secrets.
- The architecture phase handles bracketed routes, client entry files covered by a directory, identity settings in stub folders and calls across repositories.
- `assess` corrects more rejected model results and explains the rejections if a job runs out of calls.
- Waiting for a budget decision no longer counts against the time limit.
- References to findings without their own entry no longer prevent report generation.
- Repository checks accept IDE settings and, in containers, links to the repository itself. Rejections list each path and reason.
- New organization distributions no longer fail with “bundled organization profile is invalid”. In existing distributions, update `compatibility.core` in `org-profile.yaml`.

## 0.2.0 (2026-12-06)

### Added

- [`check-https --base-url URL`](README.md#check-https-https-settings-of-a-deployment) checks TLS, certificates, headers, CORS and exposed server versions with one anonymous request and no model calls. `assess --base-url URL` adds the result to the report without sharing it with a model.
- Repeat `--requirements` to check [up to eight catalogs together](docs/security-requirements-audit-skill.md#several-catalogs) with `assess` or `audit-requirements`.
- [`--claude-token-env NAME`](docs/configuration.md#provider-access) selects the variable holding a Claude API key or OAuth token. All commands that start Claude now accept a launcher with arguments in `APPSEC_CLAUDE_EXECUTABLE`.

### Changed

- Finding cards show the affected code, the fix and, where possible, a proposed edit. The extra model cost is unmeasured.
- `assess` adds a self-contained HTML report by default, with `--no-html` and `--no-markdown` to skip either format. HTML reports and exports draw diagrams without the Mermaid CLI.
- Report headings show the run date, depth and absence of runtime tests. Run history remains in `appsec-assessment.yaml`.

### Fixed

- Minified JavaScript no longer stalls assessments after reconnaissance.
- Short or empty passwords and redaction markers no longer stop `assess`, `score` or `scan-sources`. Models can cite files with partly masked names.
- Analyzer explains recognized model policy refusals and skips retries. Codex CLI and Copilot CLI refusals remain unrecognized.
- Claude CLI runs stop within seconds on HTTP 401 or 403 and flag a possibly expired `ANTHROPIC_AUTH_TOKEN`.
- `stop`, Ctrl-C and `docker stop` pause assessments promptly, even during scans, without leaving a partial threat model.
- `progress` works while a run writes an event.

## 0.1.0 (2026-11-28)

First standalone release of AppSec Analyzer. Changes are relative to AppSec Advisor 0.6.0-beta.4.

### Added

- `standard` and `thorough` add [verification](docs/security-assessment.md#configure-verification) of authentication, authorization, sessions, input validation and model use. `thorough` also checks data protection.
- `standard` and `thorough` check up to 16 abuse cases, including all seven built-in business rules. `thorough` adds application-specific cases and `assess --abuse-cases` enables checks at `quick`.
- `appsec-analyzer abuse-cases` lists definitions and saved results without model calls. Analyzer finds [custom cases](docs/security-assessment.md#custom-abuse-cases) in `docs/security/abuse-cases/` and still reads `.appsec/abuse-cases/`.
- Repeat `--repo` to assess several repositories as one system (experimental). Analyzer checks for connections before the run without model calls and requires `--rebuild` to replace a combined report.
- `assess` accepts HTTPS and SSH Git URLs, including merge and pull request URLs. It supports [tokens for private repositories](docs/configuration.md#git-repository-access) and removes the temporary checkout after the run.
- `assess`, `scan-sources`, `score` and `audit-requirements` accept [directories without Git](docs/security-assessment.md#directories-without-git), respect `.gitignore` and leave the source untouched.
- `--requirements` reads [OSCAL catalogs](docs/security-requirements-audit-skill.md#catalog-formats) in JSON or YAML, skips withdrawn controls and treats the rest as mandatory. Unsupported or oversized catalogs fail before any model call.
- New checks cover CSRF, webhook signatures and replay, tenant isolation, debug features, TLS validation and exposed service ports. Analyzer estimates verification costs up front, and reviewing scanner matches adds model calls.
- Finding cards explain confidence separately from severity. Figure 1 traces OAuth 2.0 and OpenID Connect sign-ins step by step.
- The [container image](docs/container.md) runs without root privileges in Docker or OpenShift and takes credentials at startup. It includes Claude CLI and HTML export but lacks PDF export.
- `platform-settings` checks GitHub and GitLab settings with read-only requests, and `repo-profile` lists repository size, languages and build manifests. Both run without model calls.
- `distribution init` creates an organization’s Analyzer command and `distribution update-engine` updates its engine version without model calls.
- `appsec-analyzer update` asks before updating a pipx installation and shows both versions. Use `--version` to identify a build or `python -m appsec_analyzer` when the command is missing from PATH.
- [`assess --console-log`](docs/security-assessment.md#progress-and-diagnostics) saves a private plain text, color or HTML log.
- Threat Analyst accepts code hypotheses, selected abuse cases, questions about changes and read-only design reviews. It respects organization limits on Opus and uses existing threat models unless you pass `--isolated`.

### Changed

- Analyzer requires Python 3.12 or later. To switch Python versions, run `pipx uninstall appsec-analyzer` and [reinstall](README.md#install) with `--python python3.12`.
- Releases now ship on `main`. Append `@main` to the Git URL or installs and updates will follow `dev`.
- `assess` replaces `scan`. Non-interactive runs require `--repo` and an explicit `--profile` or legacy `--host`.
- Analyzer no longer reads `security-assessment.*`, including in `review`. Reassessing in the same directory replaces those files with `appsec-assessment.*` and starts a new history.
- `assess` imports older assessments from `docs/security` only with `--migrate-legacy`. You can omit `--ignore-legacy`.
- Default limits are USD 12 for `quick`, 20 for `standard` and 40 for `thorough` unless overridden by `--budget` or a profile. Claude subscription usage counts at API prices.
- The survey covers more application code, server templates and imported workspace packages. Sending more code to the model increases cost and runtime.
- `thorough` adds survey jobs to cover every program file, reserves funds for later phases and lists missed files. All depths check client-side controls and exclude vendored libraries.
- Confirming exploitability requires evidence that an attacker can reach a weakness without an effective safeguard. Plans for runtime checks add an estimated USD 0.35–0.50 per standard run.
- More jobs run in parallel within the spending limit, and grouping trust-boundary checks reduces costs. Runs that cannot finish required checks are marked incomplete.
- PHP SQL and command injection checks trace request inputs and recognize common safeguards, including in Laravel and Symfony. PHP scores can change.
- Reports group fixes by root cause and keep Critical and High findings visible. Threat numbers may change, and diagrams group roles with the same name.
- The console shows providers, phase models, findings by method and budget use. Run Statistics show model time, code examined, calls and tokens, with costs for API billing or `--show-costs`.
- `assess --resume` keeps the saved depth by default and reuses matching work after source, configuration or limit changes. Updates recheck saved answers without model calls, but older runs may repeat steps.
- Claude reconnaissance now defaults to Sonnet at every depth, and Opus roles use `claude-opus-5-5`. The cost and quality impact of switching to Sonnet is unmeasured.
- `assess` skips the test prompt, so login and quota errors surface on the first model call. Billing detection includes `ANTHROPIC_AUTH_TOKEN` and Claude CLI credentials.

### Fixed

- Analyzer masks camelCase credentials and `SECRET_KEY` before model calls and redacts hardcoded secrets in reports. Publication checks cover all text exports, including `pentest-tasks.yaml`.
- Reports display unsupported HTML as text and replace remote images with links to avoid external requests when opened.
- `--fail-on` and the reassessment changelog compare captured source even without a readable commit. Previously the gate could miss new findings.
- Assessments work again with OpenAI API, LiteLLM, Amazon Bedrock and GitHub Copilot CLI. API calls no longer time out after ten seconds.
- Rejected API requests and subscription rate limits no longer consume the budget. If a call would exceed the limit, Analyzer asks for a higher budget or saves an incomplete result.
- Analyzer handles more invalid model replies and citations without stopping. Optional jobs record gaps and use a fallback, while Claude stops after three consecutive schema failures.
- Interruptions and failed writes preserve earlier results. `status` identifies interrupted runs, and stale stop requests or partial files no longer block the next run.
- `assess`, `scan-sources` and `score` name files they cannot read or parse. Errors identify failed checks, rejected fields, provider limits and Claude allowance reset times.
- A verified abuse-case step can confirm a finding. Unresolved or refuted findings no longer rise to Critical automatically, and development-only settings no longer raise the verdict.
- SSO and OIDC sign-ins no longer trigger false warnings about missing registration or password reset. Guarded routes no longer appear public based on their names.
- Route detection follows mounted Express and Koa routers, middleware, imported handlers and configured paths. Architecture diagrams distinguish network and build boundaries and show more outbound calls.
- Configuration checks also run in repositories containing only Kubernetes, Helm, Terraform or Compose files.
- Abuse cases exclude unrelated findings and documentation as source evidence. Invalid case files no longer suppress valid ones.
- Report totals, priorities and mitigation names match the findings, even with empty registers or broken links.
- Progress counts completed calls and gives steadier time estimates on resume. Warnings no longer freeze the status line.
- Helpers use Analyzer’s Python interpreter. Startup shows how to upgrade `jsonschema` if it is older than 4.20.

## 0.6.0-beta.4 (2026-10-06)

This and earlier releases belong to AppSec Advisor.

### Added

- Experimental [Threat Analyst](docs/threat-analyst.md) reviews planned features and selected changes through `/appsec-advisor:analyze-threats` and `scripts/appsec-analyst-cli`.
- Figure 1b maps build inputs, release artifacts, attacks and controls for GitHub Actions and GitLab CI. Report figures support dark mode.
- `scripts/analyzers/repo_scan.py` lists findings, endpoints and technologies without a threat model. The script and Security Score accept GitHub and GitLab HTTPS URLs and produce YAML or JSON.
- `.appsec/actors.yaml` accepts `legitimate_roles` with external login.
- `export-threat-model` and `authnz-review` accept `--slug` for named exports.

### Changed

- Malicious insiders and attackers with a user’s device require explicit opt-in. Reports otherwise mark them as unassessed.
- Interactive runs confirm purpose and worst plausible business impact and save both in `docs/security/business-context.md`.
- Quick assessments and `--stride-cap` retain all Critical and High findings. Thorough assessments include more evidence within the same token budget.
- `create-threat-model` uses `auto` and `bypassPermissions` without a separate `Bash(*)` allow-list and reports unreadable settings.
- Management summaries distinguish confirmed from unverified findings and avoid claims of exploitability or release readiness. Completion summaries group fixes and highlight open decisions.
- Reports link attack routes to prerequisites and impact, and Figure 1 adds technology and authentication labels. Older models need reassessment for authentication evidence.
- Configuration scans cover secrets and exposed data ports in Kubernetes, Helm, Terraform and Compose. Supply-chain controls require repository or CI evidence.
- LLM and agent assessments show coverage for each applicable OWASP Top-10 item.
- Architect review checks ratings and mitigations, removes refuted and below-threshold findings and preserves corrections across rebuilds. Run Issues flag duplicates, missing evidence, incomplete reviews and sharp drops in severe findings.
- `/appsec-advisor:report-error` prepares anonymized issue drafts for explicit publication approval. Use `--bundle-only` to keep diagnostics local.
- The bundled `aiscb-0.1.19` baseline loads verified modules on demand. Signed updates preserve installation scope and mode.
- `/appsec-advisor:help` opens a quick guide. Use `--all` for the full reference.

### Fixed

- Private keys are fully redacted, and pentest exports are checked for leaked secrets.
- Authorization checks detect object-level gaps and mass assignment without flagging read-only fields. Route guards apply only to the handlers they protect.
- `authnz-review` retains scanner findings, checks unresolved permissions and disabled JWT validation and fails its gate on incomplete analysis.
- Security Score withholds ratings when required scanners fail or return invalid output.
- Configuration findings reach the right categories and components. Scans respect Git ignores, tracked agent settings and valid workflow permissions.
- Internal HTTP handlers stay in scope. Large components retain source coverage and prioritize severe scanner findings.
- Merged findings retain risk, evidence and scenario references while distinct JWT failures stay separate. Ratings reflect policy limits and verified attack chains.
- Confirmed business impact reaches all runtime components. Earlier findings count as verified only with explicit references.
- LLM reports retain component-specific evidence and limit AI / LLM Exposure to relevant OWASP findings.
- Supply-chain findings list searched files and account for repository-wide controls.
- Diagrams distinguish host controls from endpoint controls and local calls from separate services. Reports retain assessed controls and accept free-text domains.
- Large inventories and invalid evidence lines no longer abort runs. Missing context and exhausted budgets appear as coverage gaps.
- Retries reuse saved work without duplicate attempts. Interrupted runs release their locks, and rerendering preserves other runs’ locks.
- Logs retain earlier events and run plans flag unavailable exports. Cost totals flag missing measurements and count each agent’s usage once.
- Plugin updates list only released versions, and error prompts exclude known defects.

## 0.6.0-beta.3 (2026-09-14)

### Added

- Summaries suggest up to three concrete questions for manual threat modeling, linked to findings.
- `--soft-budget` and organization profiles provide cost budgets, spending warnings, and per-phase headless totals.
- `/appsec-advisor:repo-profile` shows repository size, languages, and build manifests without model calls or network access.

### Changed

- Figure 1 groups scenarios, data flows, actors and severe findings. Actor groups reflect public access, self-registration and privileges, and scenario tables show verification status.
- `fix-run-issues` requires a diagnosis and gives manual remediation guidance.
- Examples move to `appsec-advisor-examples`.
- Baseline installations and updates verify release signatures and checksums.

### Fixed

- Headless runs handle asynchronous agents, interruptions and lock conflicts. Progress and tracing follow the active run.
- Cost reports use actual model rates, retain stopped-agent usage, and flag missing measurements.
- Unattended runs no longer prompt for context. Discarding completed analysis with `--full` or `--rebuild` requires confirmation or `--force`.
- Deeper scans reuse unchanged reconnaissance, and rebuilds preserve model details.
- Injection checks cover more NoSQL, code, and template sinks and distinguish stored, reflected, and DOM-based XSS.
- Reports preserve controls, edits and masking, merge duplicates and drop refuted chains from open questions. Completion summaries list all requested exports.

## 0.6.0-beta.2 (2026-09-04)

### Added

- Findings and mitigations link to requirements and blueprints. Summaries list failed requirements, and audits identify the catalog and its age.
- `catalog_file` selects a separate blueprint catalog. YAML and Threat Dragon exports retain requirement sources and assessment traces.
- `/appsec-advisor:status` lists versions, skills and profiles and checks for updates with `--check-updates`. `/appsec-advisor:update-baseline` supports organization-defined sources.
- `/appsec-advisor:security-score` rates repositories from scanner results without a threat model.
- Scanners flag unchecked LLM output reaching rendering, interpreters, or privileged actions.
- Headless runs accept an environment-configured Claude Code wrapper.
- `authnz-review` supports pentest-task exports and organization defaults.
- Run Issues flag inconsistent agent counts, missing source context, and requirements results absent from YAML.

### Changed

- Enforcing baseline checks distinguish outdated installations from foreign ones and reject both.
- Final editing polishes prose while preserving findings, ratings, evidence, links, and numbers.
- Missing lockfiles, image digests, workflow permissions and action pins drop from High to Medium.
- `--context` records its source and stops on unreadable input.
- Help and completion guidance remove unsupported options and clarify next steps.

### Fixed

- Hooks use the run’s output directory. Stale locks and asynchronous agents no longer block later work.
- Plain HTTP URLs in comments no longer cause transport findings for bundled third-party files.
- Skipped abuse-case verification appears as a coverage gap. Release gates write the failed chains and ranking before stopping.
- Disabled requirements checks ignore empty catalogs and stale counts. Harvesting preserves complete sections, IDs and formats without duplicates.
- Runs honor `--skip-context`, keep business context separate and withhold saved context containing credentials. Unmatched context raises a run issue.
- Reports keep full code references, and `--slug` also names PDF and HTML exports. Run statistics and diagnostics reflect the outcome.

## 0.6.0-beta.1 (2026-08-23)

`-beta.N` now marks a numbered prerelease. In 0.4 and 0.5, `-beta` named the release line.

### Added

- Scans assess committed coding-agent permissions, approvals, hooks, and tool trust for Claude Code, Codex, Copilot, Gemini CLI, and Kiro.
- Requirements harvesting exports selected functional requirements as OpenSpec and SpecDD files.
- Business context from prompts or `--context` guides scope and impact. Use `--skip-context` to omit it.
- LLM analysis checks prompt-only restrictions, action auditability, data permissions, and approval gates, with organization policy through `llm_policy`.
- Alpha OWASP Threat Dragon v2 export supports Threat Dragon and ThreatAtlas.
- Stable trust-boundary IDs link declarations and findings across Markdown, YAML, query, and SARIF output.
- Baseline install, verification, and removal skills include `verify-baseline --enforce` for CI. Organization profiles can ship skills, baselines, and banners or disable shipped skills.
- Help shows active configuration.
- `/appsec-advisor:report-error` creates a local anonymised diagnostic bundle without sending it.

### Changed

- Reference runs cost 39.8% less at quick depth and 26.8% less at thorough depth.
- Progress shows active steps and components. Summaries explain assessment limits and reporting thresholds.
- Attack walkthroughs cover more threat categories. Verified findings at confirmed internet entry points may rise one severity level, up to High.
- Findings remain separate across trust boundaries and show STRIDE categories. `show-threat-model` includes the saved verdict, worst-case scenarios, severity counts, and stale-model warnings.

### Removed

- Only full, rebuild and rerender remain. Use `--full` to reassess without losing report history.
- Removed incremental and PR modes, resume, dry runs, baseline restore, `--qa-scan-repo`, `--max-wall-time`, `--max-cost` and `APPSEC_LIVE_PHASE=1`.

### Fixed

- Narrowing scope preserves cited evidence. Large repositories retain required sections and flag partial coverage.
- Diagrams honor component tiers and counts, include LLM endpoints, and avoid treating browser code as a trust zone.
- Finding tables preserve references, categories, locations, and consistent severity without duplicate workflow findings.
- Interrupted runs preserve completed work and offer recovery for lock conflicts. Cost summaries flag incomplete accounting.
- Abuse-case selection works at every depth, and verification cannot be silently skipped before rendering.
- Prompt text alone no longer counts as an injection control. Other repositories and earlier reports cannot stand in for target-source evidence.
- Supply-chain checks assess tools actually run and retain PHP dependencies. Reconnaissance detects predictable OAuth-derived and bundled client credentials.
- Requested exports are written and listed, and invalid YAML cannot replace the last valid file. Report checks and rendering accept the same output.

## 0.5.1-beta (2026-07-26)

### Added

- Authentication scans detect security-question resets and password policies allowing fewer than eight characters.
- `ask-threat-model` filters by severity, component, and evidence state.
- Headless runs report Claude Code token usage and cost by model.
- Quick and standard runs use lower-cost screening for internal components by default. Change it with `--cheap-stride` or `--no-cheap-stride`.
- Agentic assessments check Claude Code permissions and hooks.

### Changed

- Large assessments use resumable batches, and evidence checks and report review cost less and finish sooner. Preflight shows STRIDE depth and screening.
- Supply-chain scoring recognizes more Python and npm safeguards.
- Attack walkthroughs clarify step order and technical details.

### Fixed

- Long runs preserve evidence and completed work on resume. Concurrent runs stay separate and component analysis runs in parallel again.
- Findings retain locations, sources and consistent severity. Stored XSS requires evidence of persistence and unsafe HTML output.
- Control assessments use verifier evidence, and attack chains count as viable only when every step is confirmed.
- Report diagrams and control sections handle large models without broken links. Secret masking preserves unsigned-token and SQL-injection reproduction payloads.
- Packaged plugins support custom namespaces in headless mode.

## 0.5.0-beta (2026-07-18)

### Added

- `/appsec-advisor:ask-threat-model` answers questions with finding references. `/appsec-advisor:review-threat-model` supports bulk triage, saves a remediation plan and retains decisions across reassessments.
- A Weakness Register groups systemic and design weaknesses by evidence and control implementation, including supply-chain risks and committed secrets.
- Access-control, cryptography, and mass-assignment scanners extend beyond JavaScript/TypeScript to Java, Python, Go, PHP, C#/.NET, Ruby/Rails, and mobile.
- Headless runs accept Claude subscription authentication through `CLAUDE_CODE_OAUTH_TOKEN`.
- Abuse cases can be selected from repository signals, paths, or source probes and gated on verified chains.
- Organization profiles can package MCP servers, requirements and severity gates, remote-fetch allowlists, Security Coach rules, and event hooks. Per-run gate options remain available.
- Agentic applications gain OWASP Agentic Top-10 coverage and linked finding tags.
- Architecture diagrams show missing tiers as placeholders.

### Changed

- OWASP Top-10 mappings and coverage checks target the 2025 edition.
- Reports use plain-language summaries and shorter tables, with Security Architecture before the Weakness Register.

### Fixed

- Reports drop refuted findings, preserve locations and scenarios when merging, and include remediation guidance for scanner findings.
- Abuse-case verification avoids weak matches and marks incomplete chains provisional.
- npm install-script checks exclude non-JavaScript images.
- Interrupted runs explain failures and retain context across retries and compaction.
- `--slug` names pentest-task exports to prevent overwrites.

## 0.4.0-beta (2026-07-07)

First public release for guided use. Unattended CI was outside its scope.

### Added

- `/appsec-advisor:create-threat-model` generates STRIDE models with architecture diagrams, trust boundaries, ranked findings and fixes at quick, standard or thorough depth.
- Findings link to reachable threat actors, and abuse cases combine findings into attack scenarios.
- Incremental scans reuse unchanged analysis. Business context, related repositories and organization profiles guide assessments.
- Exports include Markdown, YAML, PDF, HTML, SARIF and pentest tasks. Git ignores generated reports by default.
- Teams can audit security requirements separately and publish reviewed reports.

### Known limitations

- Run `/appsec-advisor:check-permissions --update` after installation.
- Large repositories (roughly 8–10 or more components) are slower and not yet parallelized.
- Use a dedicated dependency scanner for known CVEs. The supply-chain assessment covers safeguards only.
