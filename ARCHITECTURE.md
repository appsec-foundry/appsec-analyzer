# Architecture

AppSec Analyzer is a Python command-line application. Its analysis engine was extracted from AppSec Advisor. This guide explains which modules own each workflow and how they may depend on one another. For usage, see the [README](README.md) and [user guides](docs/README.md). Detailed execution and data rules live in the [technical contracts](docs/internal/contracts/).

## Analyzer and Verifier

The repository holds two programs. [AppSec Verifier](verifier/README.md) in `verifier/` is a package of its own, with its own dependencies, tests, and [instructions](verifier/AGENTS.md); this guide covers Analyzer. They meet in two places: the Verifier reads the published `appsec-assessment.yaml`, and [verify.py](appsec_analyzer/verify.py) starts the installed `appsec-verifier` command as its own process. Neither imports the other, which [test_verifier_separation.py](tests/test_verifier_separation.py) checks. The Analyzer's package contains no Verifier files.

## Application and engine

The public command is `appsec-analyzer`. [cli.py](appsec_analyzer/cli.py) parses its arguments; [__main__.py](appsec_analyzer/__main__.py) starts the same command through `python -m appsec_analyzer`.

The `appsec_analyzer/` package owns command handling, scoring, focused analysis, assessment requests, terminal output, and shared services. The engine under `scripts/` runs assessments, admits source files, manages state and model calls, validates results, and creates reports. The [script layout](scripts/README.md) describes its modules.

The main workflows are:

```mermaid
flowchart TD
    CLI[appsec-analyzer CLI] --> Score[score: collect and calculate]
    CLI --> Analyst[analyze-threats: select scope and ask questions]
    CLI --> Request[assess: validate request]
    CLI --> Scanners[scan-sources: run fixed checks]
    CLI --> Export[export: convert saved results]
    CLI --> Review[review: open assessment in an assistant]
    CLI --> Verify[verify: start the installed AppSec Verifier]
    Score --> Collection[Scanner collection and score calculation]
    Analyst --> AnalystController[Analyst controller]
    Request --> AssessmentController[Assessment controller]
    AssessmentController --> Console[Assessment console]
```

The diagram shows who owns each workflow, rather than every import. `scan-sources` and `score` make no model calls. `assess` runs the model-backed assessment pipeline. Focused analysis uses a separate controller and job state.

## Workflow ownership

Keep workflow coordination, calculation, and presentation separate. Reusable modules must work without importing the public command parser.

| Area | Responsibility |
| --- | --- |
| Local source scan | [scanners/service.py](appsec_analyzer/scanners/service.py) admits local checkouts and validates the scan result. The CLI handles remote checkouts, output files and terminal display. |
| Score workflow | [score/service.py](appsec_analyzer/score/service.py) checks source admission, runs collection, checks evidence, and validates the result. |
| Score collection | [score/collection.py](appsec_analyzer/score/collection.py) selects scanners, runs them, and collects their results. |
| Score technology overview | [tech_stack.py](scripts/analyzers/tech_stack.py) names declared technologies and scanner coverage from the private snapshot. It never affects the score. |
| Score calculation | [score/calculation.py](appsec_analyzer/score/calculation.py) calculates scores from rules, findings, and a `ScoringPolicy`. Pass a loaded policy to calculate without file access or process execution. |
| Score presentation | [score/render.py](appsec_analyzer/score/render.py) formats results. [score/progress.py](appsec_analyzer/score/progress.py) displays `ScoreEvent` progress and adapts older text callbacks. |
| Focused analysis | [analyze_threats/cli.py](appsec_analyzer/analyze_threats/cli.py) handles terminal interaction. [preparation.py](appsec_analyzer/analyze_threats/preparation.py) selects scope and prepares project documents. |
| Model input | [model_secrets.py](scripts/runtime/model_secrets.py) checks model-readable data before dispatch. The focused analyst also uses it when preparing the read-only exploration copy. |
| Analyst jobs | [analyst_controller.py](scripts/orchestrator/analyst_controller.py) owns job state and the `waiting_job`, `run`, `answer`, and `cancel` interfaces. The terminal reads pending questions through this interface, not checkpoint files. Analyst state has its own directory. |
| Host assessment preparation | [assessment_entry.py](appsec_analyzer/assessment_entry.py) provides launch, dialogue, active-run tracking, and stale-state cleanup to installed hosts. Hosts do not need to parse private state. |
| Assessment requests | [assessment/request.py](appsec_analyzer/assessment/request.py) passes validated CLI options to the controller as an `AssessmentRequest`. It preserves original configuration arguments and argument-list support for direct script callers. |
| Assessment execution | [orchestration_controller.py](scripts/orchestrator/orchestration_controller.py) runs the pipeline. [assessment/console.py](appsec_analyzer/assessment/console.py) displays progress. [events.py](appsec_analyzer/assessment/events.py) carries component progress and review counts and adapts them for text callbacks. |
| Platform security settings | [platform_settings/](appsec_analyzer/platform_settings/) reads GitHub and GitLab settings. `service.py` runs checks, `phase.py` stores results, and `projection.py` prepares fixed-value summaries for models and reports. This phase runs after context capture and before architecture analysis. |
| Dependency check | [dependency_check/](appsec_analyzer/dependency_check/) runs with `assess --sca`. `scanner.py` downloads the OSV-Scanner release pinned in [dependency-scanner.yaml](data/dependency-scanner.yaml), verifies it and runs it on a private copy of the dependency files, `evaluate.py` decides which matches count, finds unmaintained packages with the support periods in [end-of-life.yaml](data/end-of-life.yaml) and builds the SBOM, and `phase.py` stores the result. After all model work, [dependency_finding.py](scripts/model/dependency_finding.py) turns it into at most two findings and lets malware lead the verdict. [dependency_check.py](scripts/renderers/dependency_check.py) renders the packages and the line under Scope. |
| Signs of a compromise | [compromise_check.py](appsec_analyzer/compromise_check.py) matches fixed patterns in the admitted source for `assess` and `scan-sources`, and [lockfile_check.py](appsec_analyzer/lockfile_check.py) compares the entries of dependency files. After all model work, [compromise_finding.py](scripts/model/compromise_finding.py) turns them into at most one finding, and [compromise_check.py](scripts/renderers/compromise_check.py) renders its locations and the Scope line. |
| Stored secrets | [secret_check.py](appsec_analyzer/secret_check.py) finds credentials with fixed patterns in the admitted source and in files left out because of their name, and masks what it finds in model input through [multi_repo_scope.py](scripts/runtime/multi_repo_scope.py). Values stay in memory. After all model work, [secret_finding.py](scripts/model/secret_finding.py) links credentials other findings report and adds at most one finding, and [secret_check.py](scripts/renderers/secret_check.py) renders its locations and the Scope line. |
| Declared addresses | [declared_addresses.py](appsec_analyzer/declared_addresses.py) finds the application's own addresses and entry points with fixed rules and uses the readers of [deployment_inventory.py](scripts/analyzers/deployment_inventory.py) for deployment files. It contacts nothing. The controller adds the result to the model after all model work, and [declared_addresses.py](scripts/renderers/declared_addresses.py) writes the address into the attack steps and checks of the report. |
| Deployment HTTPS check | [https_check/](appsec_analyzer/https_check/) checks one HTTPS address. `target.py` validates the URL and options before network access, `transport.py` connects only to checked addresses and sends one GET, `evaluate.py` classifies the response and rates applicable headers and cookie attributes, `evidence.py` keeps the masked response excerpt, `service.py` builds the result, and `phase.py` stores it for `assess` and prepares the report block. The controller adds that block to the model only after all model work. [deployment_check_links.py](scripts/renderers/deployment_check_links.py) links open protections from representative responses to findings, strengths, control categories and the summary through a fixed topic table. The links change no rating. [platform_deployment_checks.py](scripts/renderers/platform_deployment_checks.py) renders the appendix with these results and the platform settings, and their lines under Scope. |
| Organization distributions | [distribution.py](appsec_analyzer/distribution.py) creates an organization distribution from the packaged example and sets its engine versions. It reads and writes only the named directory. [organization.py](appsec_analyzer/organization.py) loads installed distributions at runtime. |
| Saved-result export | [exports.py](appsec_analyzer/exports.py) checks completed state and file hashes, runs external converters with time limits, and writes only to a new private directory. [export_svg.py](scripts/exporters/export_svg.py) draws individual finding and abuse case diagrams from the validated model. [input_paths.py](scripts/exporters/input_paths.py) aligns ordered review citations and keeps each caller's steps and edges separate. The SVG exporter shares [entry points, parameters and review status](scripts/renderers/finding_flow.py) with the report. [export_assets.py](appsec_analyzer/export_assets.py) restricts document resources and rejects active markup. Export creates no model host. |
| Assessment review | [review.py](appsec_analyzer/review.py) starts an interactive assistant with the bundled review skill and saved report paths. [review_context.py](appsec_analyzer/review_context.py) provides validated, read-only queries through the engine facts builder. The assistant uses its own dialogue, permissions, account, and usage; it does not resume an Analyzer model job. |
| Copilot CLI connection | [copilot_cli.py](appsec_analyzer/copilot_cli.py) runs exchanges in private temporary directories with tools disabled and execution limits. It validates JSON before the controller accepts a result. |

### Survey and verification

Each worker returns its component document, review, verification context and pending work to the controller. The controller collects results in component order and retries deferred work in the order it became available. The console receives counters directly. Saved checkpoints retain their existing text format for review coverage.

[analysis_contributions.py](scripts/model/analysis_contributions.py) compares receipted source anchors, evidence-review decisions, and before/after abuse-check results without model calls. The controller records the before-abuse snapshot and adds the optional comparison to the published YAML after report authoring; the composer renders it in the run-statistics appendix. Source-location counts do not establish semantic novelty. Abuse-case jobs receive bounded current source preloads and scoped prior claims; explicit finding reviews preserve the original claim identity and unresolved conditions before the promotion consumer changes a finding.

The survey analyzes threats per component using STRIDE. Verification checks selected security aspects after the survey and before findings are merged.

The controller assigns route IDs across all selected repositories before analysis. Verification planning appends evidenced resource-generator routes after the static inventory IDs. `assessment_workspace.project_routes` qualifies their admitted source locations and carries the analyzed inventory into reporting; reporting scans only when no inventory was handed over. Finding and instance references survive merging, and publication retains only references that resolve in the attack surface. Generated routes retain unknown authentication and authorization unless separately evidenced.

Survey, investigation and open-review normalizers record omitted runtime context as an empty variant list with an explicit unresolved reason. They preserve supplied context for the existing schema and source checks. After the final survey correction, a rejected context can become an explicit gap while valid findings survive. These steps add no model calls and infer no requests; deterministic scanner findings still depend on their existing evidence and route links.

Verification uses a model-facing contract that permits omitted job identity fields and citation hashes. The existing normalizer restores them from the job and admitted source bytes, then the canonical investigation contract and source retrieval checks validate the complete artifact. Saved results retain their existing format.

Verification groups candidate locations by priority, source file and shared model or handler sources before splitting them into jobs. It compares this layout with the original location order and keeps the original packing when locality would add jobs, scheduling jobs containing scanner leads and flagged routes first. Every candidate and whole location remains in the plan, and the first job retains applicable items without pre-check candidates. Overlapping preload windows are coalesced without adding unread lines. Guards of routes that reach a candidate receive the same preload priority as guards of a candidate anchored at a route registration. Inventory routes that also pass through a REST resource generator retain their anchors and receive the generator's model and preceding middleware context.

Route candidates retain their method and route ID even at shared registrations. The client authorization item uses existing same-repository flow evidence to select receiving routes. A job sees client call locations only within its readable sources. Registration and code-site checks establish location only. Automatic confirmation requires a successful guard check for every linked weakness candidate.

Before evidence review, identical verification findings are combined only when their component, location, CWE family, route set, mechanism trace and automatic confirmation status agree. Their item and finding links remain intact. The highest-risk unconfirmed member is reviewed. Automatically confirmed findings stay separate from unconfirmed ones. Injection findings require an independent source review even after automatic confirmation. For injections, both grouping and review reuse require the same component, primary location, normalized CWE, routes, parameter, control scope and mechanism trace. Without a trace, compare the claim itself.

[source_usage.py](scripts/analyzers/source_usage.py) classifies observed file use before route extraction and verification planning. It recognizes bounded, module-relative text reads into plain JSON responses in inline Express handlers and Flask handlers. JavaScript function helpers without arguments can also supply those responses through direct named imports, private caches and flat directory reads when every observed use is accounted for. The classifier passes their evidence explicitly to local read analysis; it changes no shared functions or state. Such text files do not contribute server registrations, router mounts or generated routes; they remain available to scanners, code signals and source review. Imports and declared program entries take precedence. Dynamic paths or loaders, other uses, unsupported source languages, unreadable files and exceeded limits leave the classification unknown and retain route candidates. Unresolved launch commands still prevent text-only classification across the selected sources. Directory names never establish a text role. A TypeScript file the build leaves out of the program that production starts counts as `not-built`, on the evidence of the root `tsconfig.json` and `package.json`. It contributes no routes, code sites or signals to verification, and it stays available to scanners, component ownership and the survey. This is a limited static analysis, not a general execution or data-flow proof.

For JavaScript and TypeScript helpers with literal arguments, the classifier follows private module-level helpers with a single return expression through at most three calls. Supported helpers synchronously read UTF-8 text with standard `fs.readFileSync`. Literal string arguments can form module-relative paths by concatenation, simple template interpolation or `path.join(__dirname, ...)`. Every observed use of a participating helper must belong to the traced calls ending in JSON output. Exports of these helpers, escaped function values, unknown arguments and other consumers retain route candidates. The analysis caps helper declarations and calls at 32 per file, parameters at four, and bodies and string expressions at 4,096 characters; it never runs JavaScript.

Markdown, plain text, JSON, YAML and TOML contribute file-reference evidence without counting as unsupported program languages. Their presence alone does not invalidate a recognized text use. Module imports, program entries, shebangs and uncertain configured execution retain route candidates. References include unquoted configuration paths. All metadata stays admitted to the other analyses.

The route inventory includes this metadata in use classification under the same repository exclusions and bounded reads, while route extraction still visits program files only. Unreadable or oversized evidence retains route candidates. Absolute JavaScript module paths, URL specifiers other than `node:` built-ins, encoded paths, URL queries or fragments, and `#` package-import aliases remain unresolved and prevent text-only classification. Relative module references must resolve within the selected sources too.

| Part | Responsibility |
| --- | --- |
| Verification catalog | [data/test-cases.yaml](data/test-cases.yaml) defines the checks. [schemas/test-cases.schema.yaml](schemas/test-cases.schema.yaml) validates the catalog. |
| Depth question | [depth_prompt.py](appsec_analyzer/depth_prompt.py) asks a person at a terminal for the assessment depth when no option or profile chose one. [cli.py](appsec_analyzer/cli.py) decides when to ask and resolves the chosen profile. |
| Depth settings | [data/assessment-depths.yaml](data/assessment-depths.yaml) defines the work at each depth. [depth_settings.py](appsec_analyzer/depth_settings.py) applies organization and team defaults. [profiles.py](appsec_analyzer/profiles.py) resolves scan-profile values and `test_cases`; the configuration resolver then applies the organization's settings. The controller adds the organization's required aspects. |
| Results and finding links | [case_outcomes.py](scripts/model/case_outcomes.py) links scanner findings to verification items and derives `rules` outcomes from scanner results. It groups a verification finding under a survey finding when their CWE and location match. A verified control at that location marks the survey finding as contradicted. |
| Model input and validation | [case_candidates.py](scripts/model/case_candidates.py) prepares starting candidates and shares them across jobs. [case_postchecks.py](scripts/model/case_postchecks.py) holds fixed post-checks. [case_analysis.py](scripts/contexts/case_analysis.py) validates replies from `test_case_investigator` and `open_reviewer`. |
| Verification jobs | [assessment_test_cases.py](scripts/orchestrator/assessment_test_cases.py) runs the selected aspects, reports budget coverage before the first job, and saves component results, findings, and incomplete aspects in the working directory. |
| Injection evidence | [Source selection](scripts/contexts/multi_repo_analysis.py) uses [language-specific clues](scripts/analyzers/injection_flow.py) to locate likely callers, assignments and writes in admitted files and to check fixed inputs against served source. [Assessment jobs](scripts/runtime/assessment_jobs.py) bind the depth limits to the request. The [host](scripts/runtime/assessment_host.py) enforces them within the assessment budget. |
| Open review | `AssessmentBudget.hold` in [assessment_jobs.py](scripts/runtime/assessment_jobs.py) reserves its budget. The open review does not run yet. |
| Report and export | The composer renders the appendix, verification findings, and finding links. [compact_tables.py](scripts/renderers/compact_tables.py) holds the shared rules for short tables, such as what may fold. [report_markup.py](scripts/renderers/report_markup.py) keeps only allowed HTML in report text. [mermaid_svg.py](scripts/renderers/mermaid_svg.py) draws the report's Mermaid diagrams as plain SVG for the HTML report when the Mermaid CLI does not. [threat_overview.py](scripts/renderers/threat_overview.py) selects and draws the Threat Overview in the Verdict. The SARIF exporter names linked findings by verification item. |

## Shared services and dependency direction

Command handlers call application workflows. Workflows use shared services and engine modules. Shared services must not import the public CLI or an application controller.

Workflows share the code that executes scanners. Each workflow still decides which scanners to run, their order, when they apply, and how to handle partial results.

| Shared service | Module |
| --- | --- |
| Size-limited artifact reads and writing new output files | [artifacts.py](appsec_analyzer/artifacts.py) |
| Validating completed assessments for export and review | [saved_assessment.py](appsec_analyzer/saved_assessment.py) |
| Version shown by `--version`: a release tag, else commit and date, from the build stamp written by `setup.py` or from Git in a checkout | [version_info.py](appsec_analyzer/version_info.py) |
| Requirements catalog checks | [catalogs.py](appsec_analyzer/catalogs.py) |
| Safe terminal fields and export targets | [terminal.py](appsec_analyzer/terminal.py), [targets.py](appsec_analyzer/targets.py) |
| Source and configuration scans on frozen snapshots for `scan-sources` and `assess` | [scanners/snapshot.py](appsec_analyzer/scanners/snapshot.py) |
| Scanner execution and result validation | [scanners/execution.py](appsec_analyzer/scanners/execution.py) |
| Codex structured output | [codex_schema.py](appsec_analyzer/codex_schema.py) converts analysis contracts to CLI output schemas and decodes JSON. The controller still validates the canonical result and authorizes actions. |
| Repository checks before analysis | [runtime/source_preflight.py](scripts/runtime/source_preflight.py) |
| Finding infrastructure configuration | [analyzers/iac_surface.py](scripts/analyzers/iac_surface.py) |

Runtime and controller code enforce source access, model permissions, budgets, and output publication. Agent Markdown, repository text, and model replies are inputs; they cannot grant permission to execute actions. See [SECURITY.md](SECURITY.md), the [orchestration contract](docs/internal/contracts/orchestration-actions.md), and the [context-routing contract](docs/internal/contracts/context-routing.md).

[assessment_checkpoint.py](scripts/orchestrator/assessment_checkpoint.py) saves the controller's prepared report after Security Architecture, before Management Summary. The lifecycle state records the snapshot manifest hash. Only the same run, sources, captured context, platform context, settings and runtime may restore it; artifacts and accepted job hashes are checked before skipping analysis and report preparation. The controller still owns model admission, quality gates and publication. Missing snapshots fall back to normal replay.

Active architecture and STRIDE jobs use [architecture-analysis-policy.md](data/architecture-analysis-policy.md) and [stride-analysis-policy.md](data/stride-analysis-policy.md), selected by [model_roles.py](appsec_analyzer/model_roles.py). Architecture receives finalized components and returns flows, external entities, and assets. Its policy does not allow discovery, shell tools, file writes, or publication. The model host reserves correction exchanges within each job's fixed limit. Retained agent files describe earlier procedures and must not replace these active policies.

[connexion_routes.py](scripts/analyzers/connexion_routes.py) adds the routes a Connexion application registers from an OpenAPI file. It resolves which file the code loads and which function serves each operation; [openapi_spec.py](scripts/analyzers/openapi_spec.py) reads the file and knows nothing about the framework, so readers for other frameworks can use it.

[php_routes.py](scripts/analyzers/php_routes.py), [php_pages.py](scripts/analyzers/php_pages.py) and [ruby_routes.py](scripts/analyzers/ruby_routes.py) read PHP and Ruby routes from parsed source without executing it and name the controller method that handles each route. [source_handlers.py](scripts/analyzers/source_handlers.py) gives the lines of that code to the case candidates. [finding_routes.py](scripts/model/finding_routes.py) uses those lines to name the entry point of finished findings that name none. Their middleware and callbacks are signals, not proof of a sign-in or permission check. [graphql_operations.py](scripts/analyzers/graphql_operations.py) joins the GraphQL operations of schema files, JavaScript, TypeScript and Python code with their handlers and the endpoint.

[rest_generators.py](scripts/analyzers/rest_generators.py) reads the routes that `finale-rest` and `epilogue` `resource()` calls register, from literal endpoint paths and simple `for ... of` loops in the same file. The route inventory lists them at the call with the guards earlier `use` calls attach, and [case_candidates.py](scripts/model/case_candidates.py) adds their registration chains and data models. Case candidates still find such routes in an inventory saved before it listed them.

[spring_security.py](scripts/analyzers/spring_security.py) resolves bounded literal Spring mappings and configured request or method security without executing Java. [spring_flows.py](scripts/analyzers/spring_flows.py) retains omitted, source-evidenced credential alternatives before the existing architecture validation. Control jobs receive only the exact admitted shared enforcement files their routes cite; component ownership, source hashes and retrieval checks still apply. Analysis version 6 preserves unresolved route authentication as null through model, report and query consumers.

[egress_clients.py](scripts/analyzers/egress_clients.py) records outbound call destinations with bounded lexical parsing. After model architecture and identity-provider reconciliation, [egress_flows.py](scripts/analyzers/egress_flows.py) retains omitted observed destinations and their qualified call-site evidence from the complete inventory. Model context truncation cannot remove them. Existing authored flows and reviewed internal connections take precedence; authentication, deployment activation and payload sensitivity remain unverified when the source observation does not establish them.

## Compatibility and migration limits

[engine.py](appsec_analyzer/engine.py) locates engine modules in checkouts and installed wheels without importing the CLI. The engine stays under `scripts/` and uses imports such as `runtime`, `model`, and `orchestrator`.

[scoring.py](appsec_analyzer/scoring.py), [score_progress.py](appsec_analyzer/score_progress.py), and [threat_analysis.py](appsec_analyzer/threat_analysis.py) preserve older Python interfaces. The retained [security_score.py](scripts/analyzers/security_score.py) script still supports its direct command and original output. An old name alone is no reason to delete a module.

Runtime fingerprints include application Python files and engine resources. An implementation change prevents resume with incompatible earlier state. Moving engine code requires checking imports, file and subprocess dispatch, resource lookup, prompts, packaging, and tests together.

The [module-boundary change record](specs/changes/application-module-boundaries/proposal.md) explains the earlier refactoring and its compatibility decisions.

## Verification and maintenance

[test_module_boundaries.py](tests/test_module_boundaries.py) checks independent workflow imports, calculation with a loaded policy, structured progress, assessment options, analyst job isolation, and runtime identity. [test_analyzer_distribution.py](tests/test_analyzer_distribution.py) checks packaging. These tests do not qualify the whole distribution or live model connections. Choose further tests using the [requirement bindings](data/requirement-bindings.yaml) and [contributor guide](CONTRIBUTING.md).

Update this guide when module ownership, dependencies, or compatibility adapters change. Keep detailed execution rules in the contracts, engine-module descriptions in the script layout, and user outcomes in [requirements.md](requirements.md).
