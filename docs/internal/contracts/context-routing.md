# Context Routing Contract

The focused analyst receives size-limited document context through `scripts/contexts/analyst_documents.py`. This does not change assessment-role routing. Documents remain untrusted input and carry their path, hash, role, revision, and baseline/proposed identity. Explicit files take priority over automatically discovered threat models, requirements, and specifications.

Document citations must match exact delivered lines and are checked separately from implementation evidence. A specification cannot satisfy a code-evidence requirement. Resume uses saved context rather than discovering documents again.

`data/context-routing-catalog.yaml` shows which context each analysis role receives. Reviewers can use it to answer four questions without reading controller code:

1. What kind of context is this?
2. Which named agent receives or must not receive it?
3. Does the assignment cover the whole run, one component, or one candidate?
4. Why is the assignment required, optional, or forbidden?

## Human configuration surface

The catalog uses ten task-oriented categories:

- Target and run
- Business context and requirements
- Repository discovery
- Architecture, assets, and data flows
- Actors and abuse cases
- Trust boundaries
- Security controls and evidence
- Threat analysis
- Verification and risk
- Prior runs and identity

An agent has a stable ID, display name, purpose, scope, and stage. A context has
a stable ID, display name, category, description, and scope. An assignment has
the context, receiving agents, delivery policy, importance, target, and a
plain-language reason.

`delivery` has only three meanings:

- `required`: the agent cannot run safely without this context;
- `optional`: absence is recorded and the agent continues under its existing
  fallback; and
- `forbidden`: the context must not enter that focused agent's input.

`importance` declares the admission priority of optional context. `essential`
is reserved for required or forbidden core policy. Optional context is
`supporting` or `background`. Shadow mode records this value; source migrations
enforce it when their bounded projections become active.

`applies_to` names the threat-modeling unit directly: `whole_run`,
`current_component`, or `current_candidate`. Component and candidate context
cannot be assigned to a broader unit. Component-type and capability selectors
are intentionally absent until a resolver can validate and enforce them.

Run `python3 scripts/contexts/context_routing.py validate` after editing the catalog.
The command checks its schema and every context, agent, target, dependency, and
internal binding against the current runtime registries.

## Threat-modeling and context-economy rationale

The categories follow the analysis decisions a reviewer recognizes: business
purpose and requirements; repository facts; architecture, assets, and flows;
actors and abuse cases; trust boundaries; controls and evidence; threats; and
risk decisions. Actors and abuse cases share a category because an abuse-case
candidate is indexed by an actor and goal. Trust boundaries remain separate
because they use a dedicated bounded handoff and must not inherit the complete
business or architecture context.

The assessment controller groups trust-crossing signals into bounded batches as described in the [controller contract](orchestration-actions.md#agent-call-lifecycle-and-budget-telemetry). Each batch receives only the selected crossings' endpoint and relay components, associated flows and scoped source context. Batching does not admit unrelated component sources.

Categories organize review but never grant access. `scope` limits the natural
unit of a context, `delivery` decides whether an agent needs it, and
`applies_to` prevents a component or candidate projection from becoming
run-wide. `importance` distinguishes useful optional evidence from broad
background discovery. `reason` makes each inclusion, omission, or prohibition
reviewable without reading the controller.

Every independently selectable intermediate result has its own bounded
artifact and component-plan row. It is physically absent from the agent input
when omitted; grouping it inside a required artifact does not count as context
selection. The effective plan records both the delivered and omitted decision,
and exact-byte receipts bind every delivered projection.

The component business-impact projection uses five content attributes:
business purpose, compromise impact, sensitive assets, security obligations,
and declared security assumptions. They are facts a product or security
reviewer can write and assess. Source selection remains a separate routing
decision. Security architecture, analytically derived assumptions, actors,
abuse cases, trust boundaries, existing controls and mitigations, threats, and
proposed mitigations remain separate contexts owned by their analysis stages.

The component security-architecture projection is separate from business
impact. It contains only security role, exposed interfaces, security
dependencies, deployment constraints, and analytical architecture assumptions.
The complete architecture model remains forbidden to focused STRIDE agents;
assumptions express uncertainty and never prove a boundary, control, or threat.

Known threats, prior findings, actors, canonical trust boundaries, requirement
violations, and existing controls each use a separate component projection.
Every projection carries its source fingerprint, bounded normalized records,
truncation counts, size, and exact-byte receipt. The required evidence bundle
contains source and deterministic evidence but does not duplicate these
independently selectable categories.

After merge, evidence verification receives only the controller-selected
sample and embedded 11-line source windows. The controller reconstructs that
selection, re-hashes every source, and owns the canonical annotation. Root-
cause synthesis receives separate generated-threat and proposed-mitigation
projections. Neither focused role receives the complete merged-threat artifact
or triage flags.

The abuse-case stage projects one matched abuse-case candidate into its own bounded
artifact. The candidate definition, probe patterns, and matched finding hints
are exact-source-bound and receipted. Targeted repository reads remain a
separate optional route and cannot expose another candidate or the complete
match set.

The verifier also receives up to 16 KiB of prior claims bound to that candidate's finding IDs, together with current source slices. Claims remain untrusted evidence and cannot authorize reads or establish an entire chain. Source support includes only admitted direct helpers and the matched handler's registration and guards; the existing source-window and byte limits still apply. An optional structured finding review names the exact bound claim and cites lines served to that job. The controller adds the reviewed claim snapshot, and the promotion consumer applies a decision only while that snapshot still matches. Confirming an unresolved claim requires an explanation of the resolved condition and supporting source beyond its original anchor. A step verdict alone cannot clear an existing unresolved or contradicted finding, and a review of one location cannot settle a multi-location finding.

Recon patterns are capped across the run and per category while retaining
pre-cap counts and deterministic omission metadata. Actor, triage, and
architecture roles receive a 200-line recon projection, and architecture
receives at most 96 risk-shaped, framework-diverse routes. The authoritative
recon summary and route inventory remain available only to their deterministic
consumers.

Migration state, paths, schemas, models, commands, projectors, trust labels,
and limits are not human routing choices. They stay in internal contracts or
the implementation plan. Effective-plan receipts report what the runtime
actually delivered.

## Internal bindings are not human parameters

`data/context-routing-bindings.json` owns schemas, artifact paths, semantic
roles, model-setting keys, producers, projectors, trust and sensitivity
classes, and byte, token, item, line, and aggregate limits. These values
are implementation and security contracts. A catalog editor does not repeat or
override them.

Routing `max_lines` counts physical lines in the serialized delivery. A
structured contract's retained source lines, embedded evidence windows, and
other semantic line units are enforced by that artifact's schema; they must
not be reused as serialized-file limits because JSON object and array framing
adds lines without adding admitted evidence.

Path-bearing arrays and records are bounded by their artifact schemas. The
bindings contract does not advertise a generic path limit because a serialized
document has no schema-independent definition of which strings are paths.

Verification (REQ-040) adds two agents of one component each. The
`test_case_investigator` receives the plugin-owned verification catalog as
instructions and its component's starting candidates as untrusted context; the
planned `open_reviewer` receives the component's verification results and
business context. Their catalog IDs keep the earlier "test case" wording.
The whole-run `finding_combiner` receives only the parts of findings that
several methods found, their texts and locations, and no source or
architecture. The `fix_proposer` of one component receives its register
findings with their locations, steps, and violated catalog requirements, the
component without its paths, its readable sources by owner, and its existing
controls; it reads only windows of those sources.

Repository declarations remain data inputs. They cannot edit the core catalog,
assign agents, choose paths or schemas, change models or tools, relax limits,
or remove required or forbidden context. A trusted packaged extension that
introduces a new context needs a separately reviewed internal binding.

## Enforcement behavior

`scripts/contexts/context_routing.py validate` rejects a catalog or binding
that does not match the runtime registries. Context builders read their byte,
line, and item limits from the bindings through `limit_profile_for_artifact`;
the architecture topology context, for example, drops whole workloads from
its end until the written file fits, and records how many it omitted.
