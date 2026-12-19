# Requirements for AppSec Analyzer

AppSec Analyzer helps developers, architects, and security reviewers find security problems and decide what to fix. It examines code, configuration, and the context supplied by the team. That can reveal weaknesses in both implementation and design, but it cannot establish how a system behaves in production or approve a release.

The requirements below describe what people should be able to do with Analyzer and what they should be able to rely on. Some capabilities are still incomplete. See the [README](README.md) for what is available today.

The [acceptance contract](docs/internal/contracts/requirement-acceptance.md) gives the detailed rules behind these requirements. The [requirement bindings](data/requirement-bindings.yaml) point to the relevant code and tests. A listed test does not establish that the whole requirement is met.

Each requirement keeps its `REQ-NNN` ID when it moves or is reworded. Retired IDs are never reused. Earlier IDs are listed in the [migration table](specs/changes/plain-requirement-ids/proposal.md).

## Understand the system

- **REQ-001:** **Scan without an AI account.** A source scan runs without an AI account or any model calls. Its output explains what the scanners checked, marks observations as unverified, and makes clear that a full assessment has not been run.

- **REQ-036:** **Get a quick security indication.** A repository can receive a deterministic security score without model calls. The result explains its coverage and limits, still shows its findings when it cannot compute a score, and identifies when scores can be compared across commits of the same repository.

- **REQ-038:** **Check platform security settings.** Analyzer checks security settings of a repository on GitHub, GitLab, or a self-hosted GitLab instance the user has named, such as branch protection and secret scanning, without model calls. The check runs on its own or as part of an assessment, which uses the results. Each setting is reported as set, not set, or not checkable, with the reason. A setting Analyzer cannot read never counts as set, and the analysis treats it as unknown. The check uses a token the user supplied for it, or else the Git token the user explicitly named for the run when all checked repositories are on one host. Without such a token, only public data is checked.

- **REQ-053:** **Check a deployment’s HTTPS settings.** Users can check one deployment URL on its own or during a source assessment to see how it protects the connection and the browser, what needs fixing and what a single anonymous request cannot establish. For an HTTP URL, users can see whether it redirects to HTTPS. Users can see the received status line and the values of the checked response headers as evidence for each result. Users can also see whether cookies the response sets are protected. In an assessment, the report links each open check result to findings, controls, and strengths on the same topic, and its summary names the open check results.

- **REQ-042:** **Find leaked secrets.** A secret scan finds credentials in the selected source without model calls, and users can add their own detection rules. On request, a model reviews each hit in its code context: whether it is likely real or a test or example value, what it could give access to, and what to fix. The model also points out credentials the scanner missed. Analyzer proposes rules for them, which apply only after the user adds them to their own rules. Secret values never appear in results or reach a model, and a review never removes a hit.

- **REQ-002:** **Choose what to assess.** An assessment can cover one repository or several that belong to the same system, supplied as local Git repositories, local directories without Git, or supported Git URLs. When several repositories are selected and Analyzer finds no link between them before the first model call, it names the unlinked repositories and, in an interactive terminal, asks whether to continue. If an HTTPS Git URL without `.git` fails, Analyzer tries it once more with `.git` on the same host and says which URL it used. The user chooses the depth and result directory. If no depth is given in an interactive terminal, Analyzer asks for one. If Analyzer cannot honor a restriction to specific components or directories, it rejects the request instead of analyzing a different scope.

- **REQ-003:** **Know what was examined.** The report names the source versions and context used, along with anything excluded or left unchecked. Its conclusions apply to that examined source, not to later changes.

- **REQ-004:** **Find relevant security risks.** The survey reviews every component for weaknesses in how it is built and in the design it relies on. At quick and standard depth, the survey examines program code that a route, scanner lead, or security signal points to, and the report names how many files of each component it did not examine. At thorough depth, it examines every program file and server-side template at least once, including client code, within the authorized budget; files the budget did not reach are named as unexamined. It uses the six STRIDE threat categories as its checklist and labels each finding with one of them. The report shows which kinds of threats were considered and where the analysis is incomplete. Deterministic scanner rules also look for known weakness patterns, such as permissive cross-origin settings or cleartext transport. A rule hit becomes a finding only after the same evidence review as a survey finding.

- **REQ-040:** **Verify security aspects item by item.** Verification checks selected security aspects, such as authorization, against a fixed catalog of verification items. Each item states what must hold, for example that every request that returns a user's data checks that the data belongs to the caller. After the items, verification looks for weaknesses that no item covers, such as insecure business logic. The report shows the outcome of each item. Findings of the survey, the scanners, and verification appear together in the findings register; a weakness that several methods found appears there once and names each method. A weakness that only verification found passes the same evidence review as a survey finding, unless an automatic check already confirms it. For injection findings, an automatic check confirms only the checked property. An independent review still checks where the inserted values come from. When that review contradicts such a weakness, the findings register keeps it with the review's reason, but it does not count toward the verdict, the severity summary, weaknesses, or recommended fixes. Teams can disable individual items with a recorded reason; a disabled item never counts as a confirmed control and never hides a finding.

- **REQ-005:** **Understand the architecture.** The report explains what needs protecting, who uses the system, and how its components and external services exchange data. It shows where those exchanges cross access or trust boundaries. When users sign in or services get access through an identity provider, the report shows the steps of that OAuth or OpenID Connect flow and which component receives which token.

- **REQ-006:** **Understand security controls.** For each relevant control, the report explains whether the evidence supports it, shows a problem, or leaves its effectiveness uncertain. Missing and inapplicable controls are identified separately. A claim in documentation or an absence of findings does not prove that a control works.

- **REQ-007:** **Keep repository origins clear.** In a combined assessment, findings and connections can be traced back to their repositories and evidence. Imported reference models are clearly labelled so readers can tell them apart from source examined during this assessment.

## Decide what to fix

- **REQ-008:** **Show the evidence behind each finding.** Every finding explains the problem and points to the affected code and supporting evidence. Grouping similar problems must preserve each affected location. Unproven claims are labelled and left unscored. Each finding states whether its exploitation is confirmed or only the insecure practice is shown. The overview shows whether exploitation is confirmed and flags findings that need manual checking before the reader opens them.

- **REQ-047:** **Show how reliable a finding is.** Every finding states how sure the report is that the weakness is real and not a false positive, as high, medium, or low, and why. This is separate from its severity.

- **REQ-054:** **See how a finding could be exploited.** For each finding without a traced data flow, the report states the exploitation path the evidence review could establish: which attacker can reach it and how, the concrete unauthorized effect, and the controls that should stop it and why they do not. Each part cites the reviewed source or names what the review could not establish. Recording the path never changes a finding's verdict. For each finding with a traced data flow, the report shows where the input enters, how it reaches the affected code, and why the control there fails, each with its location. For injection findings, the report shows input sources, reachability, safeguards and exploitation separately. Each reported step cites evidence or identifies a gap. The report summarizes injection findings and excluded sites and shows the path and protection of each reviewed value together.

- **REQ-009:** **Explain severity.** A finding's severity is justified by evidence of the harm it could cause. A configuration rule hit or a code pattern rule hit is an insecure practice, not a confirmed exploitable weakness, unless evidence shows how it can be exploited where the system runs. An injection finding counts as confirmed exploitable only when its evidence shows where input from outside the system enters and how it reaches the affected code. An injection finding is rated by where its inserted values come from. A value from outside the system keeps its rating. When the source is unknown, the finding is rated at most Medium and marked for manual checking. When the evidence shows that every inserted value comes only from constants in the code or from configuration that users of the system cannot change, such as a property file or environment variables, it is not a weakness: the report lists it as an insecure practice without a finding. An independent evidence review checks the source of every injection finding that stays a finding. Configuration that serves only local development is labelled as such and does not raise the verdict. The report states what is uncertain or unknown. Business context can inform the assessment, and an explicit absence of business harm can lower business impact. It cannot change priority tiers, hide technical findings, or override the severity rules. For every detected injection candidate, the assessment investigates where each inserted value comes from, how it reaches the affected operation, and whether effective safeguards protect its use. It identifies what the available evidence establishes and what remains unknown. The assessment follows each inserted value through its callers and checks safeguards on each path. It investigates unresolved paths further when the selected depth and remaining budget allow. The same evidence and severity rules apply at every depth. Analyzer uses language-specific clues to follow injection inputs through assignments, calls and stored values, and documents which languages and patterns it covers.

- **REQ-010:** **Include business context.** Teams can supply information about their business and organization, or ask Analyzer to skip stored business context. The report explains how that information affected the analysis and what relevant facts are still missing.

- **REQ-011:** **Look for misuse of business features.** Teams can choose abuse cases for the analysis to examine. The results show which cases are confirmed, unproven, mitigated, unresolved, inapplicable, or unchecked. Abuse-case checks reuse valid evidence from the same assessment and examine attack prerequisites that remain open.

- **REQ-048:** **Understand the contribution of each analysis step.** The assessment shows which steps added distinct problems, additional affected locations, stronger evidence, or contradictions, together with their recorded model cost and any uncertainty in the comparison.

- **REQ-012:** **Explain what to fix.** Findings describe how an attack could work and what damage it could do, mark the vulnerable code, and show the fix as a change to that code, built from what the project already uses and, when a requirements catalog is configured, from its requirements. Recommendations address this system and show what to tackle first. The report's threat overview lists the most severe threats first. When any threat has a Critical or High finding, the threat overview shows only those threats and names the others below it. Without such findings, it shows all threats. Urgent fixes include concrete steps and a way to check the result.

- **REQ-013:** **Make the report easy to follow.** Architecture diagrams are readable, and finding references stay consistent throughout the report. Supporting detail is easy to find, and the most important open decisions are highlighted without hiding the rest. The report does not leave finding verification to the reader.

- **REQ-049:** **Prepare targeted runtime checks.** For findings that can be tested, users receive the evidenced input processing, existing controls, prerequisites, and expected observations so they can plan a suitable runtime test.

- **REQ-014:** **Use results in other tools.** Results come as an HTML report for reading, in Markdown, and in structured YAML, with optional PDF, SARIF, Threat Dragon, and penetration-test task exports. Users can leave out the Markdown file for a run when the HTML report is written. By default, exporting a saved assessment produces HTML and YAML. Users can add SVG diagrams or a PDF, or choose exactly which formats to export. Exports retain the relevant evidence references and conclusions. Analyzer explains any format limitations. If a tool needed for a report the run will write is missing, the assessment stops before any model call and says how to install the tool or leave that report out. SARIF includes the recorded sequence of source locations for each traced injection input. Users can also export each finding’s traced data flow and each recorded abuse case as separate SVG diagrams from a saved assessment for use in other tools, kept in their own folder of the export. Each exported diagram can be understood without the report: a data flow shows from top to bottom the entry route and parameter, the functions and code lines the input passes, the vulnerable code with the attacker-controlled value marked, and the proposed fix; an abuse case shows its steps as actions between the attacker and the parts of the system involved, with each step's result and the fix that breaks the chain. Users can follow each recorded input path through its intermediate steps, including where paths branch or meet.

- **REQ-015:** **Export without running the analysis again.** A saved, validated assessment can be exported without repeating the analysis or paying for new model calls.

- **REQ-037:** **Work with an assessment using AI.** Users can open a saved assessment in a coding assistant with the context and guidance needed to discuss findings and prepare remediation. Analyzer offers this next step after completion and defaults to the assistant used for the assessment when available. Starting a review does not repeat the analysis or authorize changes.

- **REQ-055:** **Find your way in a result.** Each assessment result includes a short guide that lists its files, summarizes what was found and checked, and shows how findings, fixes, and abuse cases relate, so people and coding assistants can use the result without reading the whole YAML file.

## Run and maintain assessments

- **REQ-016:** **Follow, stop, and resume a run.** Progress is visible while an assessment runs. A run can be stopped and later resumed in its result directory. Before a run starts, users can choose a phase after which it stops; the run then ends as paused at that phase, in a way automation can tell apart from a failure, a budget stop, or an interruption, and it can be resumed later. Time while a run is stopped does not count against its time limit. Resuming reuses accepted steps that are still valid and says what changed since the stop. If something fails, Analyzer explains the cause and how to recover. When a model provider or gateway rejects a call and the run stops, the stop message also shows the provider's short error message, marked as provider text. Interrupted or unfinished work is never reported as complete.

- **REQ-050:** **Find the cause of a failed run.** When model work fails, Analyzer writes one private debug file that lets a person or a model find the root cause and test a fix.

- **REQ-017:** **Reassess without losing work.** Running another assessment preserves the history of earlier results and protects edits made since the last run. Starting over is an explicit choice, with a clear explanation that rebuilding can reset results and history.

- **REQ-018:** **Use team settings.** Analyzer accepts documented settings and organization profiles, and reports conflicting or unsupported options. Repository content cannot choose provider credentials, weaken required analysis, or suppress findings supported by evidence. The selected assessment depth determines how far the assessment follows injection inputs. Quick checks nearby callers, standard follows calls across files and investigates where stored values were written, and thorough also examines alternative callers, transformations and write paths.

- **REQ-019:** **Handle version changes clearly.** Public interfaces carry a version, and incompatible changes to saved results or organization profiles are versioned too. When saved work is incompatible, Analyzer provides an explicit migration or explains why it cannot use it.

- **REQ-043:** **Update Analyzer.** When a saved assessment cannot be opened because a newer Analyzer created it, an interactive terminal offers to update the installed Analyzer. A separate update command offers the same update on request. Nothing is installed without your confirmation.

- **REQ-039:** **Build your own command on Analyzer.** An organization can create the files for its own Analyzer distribution, with its profiles and without copying engine code, and update the engine version it depends on when it adopts a new one. Both steps use local files only: no model calls, no network, no build or publication, and nothing existing is overwritten. Building, testing, and releasing stay the organization's own steps.

- **REQ-020:** **Show which providers have been tested.** Analyzer distinguishes available model connections from provider configurations that have passed real assessment tests. Being able to connect to a provider is not proof that its results are reliable.

- **REQ-041:** **Use GitHub Copilot CLI for assessments.** Users can select GitHub Copilot CLI as an experimental provider for full security assessments.

- **REQ-021:** **Check results before publishing them.** Required inputs, analysis, and output must pass validation before an assessment is marked complete. Analyzer publishes only the selected report files and detects later changes to them.

- **REQ-022:** **Run unattended.** Assessments can run without waiting for answers from a person. Automation can tell a completed run from an interruption, an operational error, or a failed policy gate. Advisory results do not become blocking failures unless a gate was explicitly selected.

- **REQ-023:** **Control time and spending.** When using a ChatGPT subscription, users can run up to four assessment jobs in parallel by default. At standard depth, selected tasks use less reasoning while architecture, threat analysis and test case investigation retain their usual reasoning effort. Model calls run within documented spending or subscription-use limits and execution limits. The user can set the applicable spending or call limit, which Analyzer shows before a full assessment or separate audit starts. If the limits prevent completion, it keeps validated progress and clearly reports what remains unfinished.

## Ask focused security questions

- **REQ-024:** **Ask a focused security question.** Users can ask a security question directly and clarify its scope and missing facts in a dialogue. A focused analysis can use existing threat models, requirements and specifications without requiring a full assessment. It leaves existing threat models and other running assessments alone, and it does not certify compliance or authorize further actions.

- **REQ-044:** **Review authentication and authorization.** A separate review checks the routes, login checks, and permission checks of one repository without a full assessment. Findings from its deterministic scanners stay in the result even if the model leaves them out, and an incomplete review never passes as clean.

- **REQ-025:** **Understand what a code change affects.** Users can select local changes, a commit comparison, or a merge or pull request. The review shows which problems the change introduces, makes worse, or mitigates. It distinguishes requirements that already apply from changes to them that the reviewed change proposes. It also identifies problems that were already present and says when their relationship to the change is unclear.

- **REQ-026:** **Check a suspected security problem.** A hypothesis check examines a specific concern within the chosen source paths and revision. A selected abuse case can be previewed before the check runs. The answer explains whether the evidence supports the concern, does not confirm it within that scope, or leaves it unresolved. Not confirming a problem does not prove safety.

- **REQ-027:** **Review a design before writing code.** A design review works from a supplied design without requiring implementation evidence. It describes possible attacks, assumptions, recommendations, and open questions, and names any code or earlier assessment used as context.

- **REQ-028:** **Choose which answers to save.** Answers are saved only when requested, and the user can remove them later. Analyzer checks them again before reuse. It never automatically commits answers or copies them into a threat model or stored business context.

## Check security requirements

- **REQ-029:** **Check a supplied set of requirements.** A requirements audit can run on its own using a local catalog. It records where the catalog came from, which code was examined, and the evidence behind each verdict. Requirements are reported as pass, partial, fail, unverifiable, or not applicable.

- **REQ-030:** **Decide whether an audit should block CI.** Requirements results are advisory unless the user explicitly chooses a blocking CI gate based on verdicts and requirement priorities. An unfinished audit is reported separately from a failed policy check. Unverifiable requirements never count as passing.

- **REQ-046:** **Use requirements in standard formats.** Commands that accept a requirements catalog also read OSCAL catalogs without prior conversion. Analyzer reports the format it read and what it left out. It refuses a catalog that does not fit the command before any model call. `assess` and `audit-requirements` accept several catalogs in one run, such as guidelines and blueprints in separate files, and map them as one set.

## Protect sources and results

- **REQ-031:** **Treat repository content as data.** Files in a repository cannot activate their own instructions, hooks, or tools, or send the analysis outside the selected sources. Analyzer rejects paths and links that escape the permitted source boundary.

- **REQ-032:** **Keep secrets out of results.** Analyzer blocks publication of generated files containing unmasked secrets. Reports and diagnostics avoid exposing credentials or sensitive code details. The private debug file of a failed run may contain requests, model answers, and cited source lines. Intermediate data kept during analysis stays private.

- **REQ-051:** **Protect secrets before model use.** Analyzer prevents known and detectable secret values from reaching a model in any Analyzer-managed model call.

- **REQ-033:** **Explain what leaves the machine.** Before using a model, Analyzer explains what code, context, and answers it will send and which selected host receives them. It distinguishes this from fetching a Git repository and does not claim provider retention guarantees it cannot verify.

- **REQ-034:** **Do only what was authorized.** Analysis stays within the agreed task, resources, and permissions. Asking for an analysis does not authorize code changes, commits, publication, or acceptance of a risk. Sharing diagnostics requires approval of the actual content to be shared.

- **REQ-035:** **Protect local results.** Assessment results are kept outside the analyzed repositories. Results and working data are readable only by the current user. Concurrent runs and untrusted paths cannot overwrite another run's work or unrelated files.

- **REQ-045:** **Authenticate Git access.** Users can give Analyzer an HTTPS token for private Git URLs and merge or pull request URLs through an environment variable, either one they name or a documented default. The token is never placed in a URL or command argument, and a token meant for one host is not sent to unrelated hosts. When access fails, the message names the cause and, for a login problem, the variables Analyzer looked for.

- **REQ-052:** **Choose the variable that holds the Claude token.** For model-backed commands on the Claude CLI host, users can name the environment variable that holds their Claude token instead of using the documented default names.
