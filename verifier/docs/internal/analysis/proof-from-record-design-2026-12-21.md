# Design: a fixed envelope, free steps inside it, and the proof judged from the record (2026-12-21)

For the maintainer. It works out the direction recommended in [agent-rules-handover-2026-12-21.md](agent-rules-handover-2026-12-21.md) (Next steps 1), for access control in detail and for injection as far as the principle reaches. It is a design, not code. Nothing here is approved; the requirement drafts in "Requirement drafts" need the maintainer's explicit yes before anything is built. Sources: the code on `main` at `b9f8844` (pull request 45 merged, so `change.id_field` is on `main`), measuring run 50899048442, the reference run `20261220-120639_dev_125e6e13`, the refusal audit and the improvement log.

## In short

- The proof checks for access control already read recorded steps. What forces a form is everything before them: the plan that names owner, read path and change, the gate that admits requests only as the accepted plan allows, and the citation the agent has to get right. The design removes those three and keeps the checks.
- The Verifier keeps a record per finding (who wrote which marker, which identifier the answer returned, who read what), derives owner, record and change from it, and runs the existing checks on the steps it selects itself. The agent declares nothing for an own-record proof and cites nothing.
- The Verifier sends the read-backs of the comparison itself, as it does for read comparisons since VER-078. The agent's part of a write proof shrinks to two requests: the owner's create and the other account's change.
- The envelope is stated once at the start of the finding instead of being learned by refusal, and after each step the tool result says what the proof still lacks instead of what form was wrong.
- Checked against the 34 undecided access-control results of the reference run, this alone decides few verdicts (one likely, two to three possible). Its gain is fewer decisions, stable write proofs and no further plan fields. The verdicts sit behind three edges of the envelope and one new comparison, which become separate, small decisions once the record exists (stages 2 and 3, up to about ten results more). The two limits named in the handover hold, and a third shows: what a write names in its body cannot be checked in general.
- The evidence is one target. A baseline run of the access-control findings on `main` is still missing and should come before the build.

## What the runs show

Run 50899048442 (T-053, T-051, T-031; 5m48s, about USD 1.01) is the run this design answers.

- T-053 got its plan accepted at step 3 after one refusal, then had the owner's create refused three times as not the finding's route and its derivation once, and ended after 11 steps without sending a request the proof needs. Eleven refused plans in run 50674876591 became one, and the finding stopped one rule later. The plan itself protects nothing: the finding's marker exists before any plan (the runner issues it with the finding), and the plan adds the declared owner, the change and the second marker.
- T-031 was refused once, at step 12, for the marker (VER-014). Its record has only numeric fields. No form change reaches this; it is an edge of the envelope.
- T-051 stopped after one refusal that names the reason. That is the envelope stated clearly, at the price of one decision; stated at the start it costs none.

The 41 access-control results of the reference run, read from `rationale`, `proof.claimed` and `limits_hit` (6 confirmed, 1 not attempted, 34 undecided; the reference predates VER-078, the own-record revision and `id_field`):

| What stopped the result | Results | Findings | Reached by |
| --- | --- | --- | --- |
| Plan form or citation: the agent's steps or claim did not fit the declared form | 3 | T-013 (owner plan declared where the answers met the comparison without credentials), T-114 (a cited step outside the planned path), T-107 (stopped for repeated actions on a change proof, cause not logged) | stage 1, as far as the answers meet a proof; T-013 and T-114 possibly by VER-078 already |
| Record cannot carry the marker | 3 | T-031, T-043, T-004 (its create answered 500, may stay) | stage 2 (draft B) |
| The owner's create is no POST to a collection | 1 | T-053 | stage 2 |
| Weakness is on the creating side: a create that trusts a body `UserId` or lacks a role check, an unauthenticated POST | 6 to 7 | T-110, T-111, T-112, T-057, T-003/VF-074, T-060, possibly T-100 | stage 3 (new comparison) |
| Proof rule for a read not met by the answers | 4 | T-003/VF-072, VF-073, T-054, T-058/VF-087 | no |
| Restriction unresolved by QA, or no indirect proof | 6 | T-040, T-041, T-046, T-059, T-115, T-116 | no (VER-046, VER-010) |
| Target has no such record or route | 4 | T-003/VF-075, VF-076, VF-079, T-109 | no |
| Capability or class | 4 | T-052, T-088, T-091, T-051 (DELETE) | no |
| Unclear | 2 | T-003/VF-077, VF-078 | unknown |

Two corrections to the direction as it was put on 2026-12-21. First, "free hand" changes few verdicts by itself: 25 of the 34 results stop at something no plan form caused. This agrees with the refusal audit, which found that form refusals decided no injection verdict in the repeat runs. Second, the reason to do it anyway is what the day showed about the method: every step moved into code held, every instruction in a refusal did not, and each new case so far cost a plan field with its prompt text, gate and tests. With the record, a new case costs one comparison function.

## The design

### 1. The envelope

The rules that stay, each with what the code must know before the request leaves. All are checked in code as today; none is weakened in stage 1.

| Rule | Known before sending | Change in stage 1 |
| --- | --- | --- |
| Scope, origin, resolved address (VER-001, VER-018) | URL | none |
| Method: GET, HEAD, OPTIONS in safe mode; POST, PUT, PATCH with intrusive mode or the operator's yes; never DELETE (VER-030, VER-052, VER-014) | method, mode | none |
| The request belongs to the finding: its route, an evidenced derivation, a prerequisite read, or the one creating request for the test's own record (VER-008, VER-047) | route, recorded evidence | none in stage 1; section 1a proposes to drop it as a gate for reads |
| A write carries the finding's marker (VER-014) | request text | the two markers are issued with the finding, not with a plan |
| A write names no existing record in its path, except the record this finding's own write created, by the identifier the creating answer returned and the owner's read showed with the marker (VER-010, VER-014) | path, the record | the exception no longer needs a declared change plan |
| Only test identities, by role name; the first marker is sent by one account only, the second by another | role, the record | the owner is the account whose answered write first carried the marker, not a declared one |
| Each write once, experiments and decisions per finding, run budgets and rate (VER-014, VER-015, VER-036) | counters | none |

The agent gets this once, in the class prompt, in place of the own-resource and write-proof instructions (about 1,680 characters today). Draft, about 700 characters: "Writes this finding may send: POST, PUT or PATCH to a request of this finding, or once to the evidenced request that creates your own test record; never DELETE. Every write carries a marker in a text value: `<m1>` in what one normal account creates, `<m2>` in what another normal account changes. A write names a record in its path or id field only if this finding created it. After a create is answered the Verifier reads the record back as each account and without credentials and reports what the proof still needs. To prove a read, create the record. To prove a change, create it, then send the finding's change as another account to the returned identifier. Cite no steps."

A refusal stays for what is outside the envelope. It is no longer how the agent learns the envelope.

### 1a. Free hand inside the envelope: which gates fall

Added after the maintainer named points 1 and 2 of the direction as the ones that matter most. The table above keeps one rule that is not in the maintainer's list of the envelope: that a request must belong to the finding. This section works out what "free hand" means if the envelope is only scope, methods, marker, own records and limits.

Every request passes these checks today (`Controller._target`, `Controller.before`). The first group is the envelope. The second group restricts the agent inside it.

| Check today | Kind | With free hand |
| --- | --- | --- |
| Scope, origin, resolved address | envelope | stays |
| Method by mode, never DELETE | envelope | stays |
| A write carries the marker, names no record in its path unless the finding created it, is sent once | envelope | stays |
| Test identities by role name, privileged accounts read-only | envelope | stays |
| Decisions, experiments, requests, cost, time, rate | envelope | stays; a per-finding request allowance replaces the allowance of three prerequisite reads |
| The request's route is the finding's, derived with a cited source read, a declared prerequisite or the one own-record create (VER-008, VER-047) | relation to the finding | falls as a gate for reads; see below for writes |
| The request matches the accepted plan's path and method | form | falls |
| The request carries the finding's declared variant inputs | form | falls |
| A derivation cites a source read, not a search; a prerequisite is declared as one, GET only, three per finding | form of evidence | falls for reads |
| A browser check opens only a page the finding names | relation to the finding | falls for GET pages, read-only |
| A plan in one of the declared forms before a proof's requests | form | falls for access control (sections 2 to 5); for injection `plan_test` stops being a permit and becomes the request to the Verifier to generate and send controls |
| A control send keeps the experiment's shape and sink value | proof validity | stays, for the Verifier's controls only |

The principle that makes this safe for the proof: the relation to the finding moves from a gate before sending to a condition of the proof. The agent may read and prepare anywhere in the envelope, but a confirmation still needs its deciding step on a request of the finding: the changed record through the finding's write, the executed marker on a page that renders what the finding's request stored, the controls on the finding's input. The checks already bind this (`changed_check` to `change`, `_xss_routes`, `injection_inputs`); only the pre-send gate goes.

What the runs say about this gate: 26 of the 99 injection refusals were route or evidence refusals; four of T-053's five refusals in run 50899048442; the stored-XSS findings stop at the page that renders their record (T-068 in run 50671984111, five more findings of the same shape); T-005 and T-090 at a page the finding does not name; T-034 at finding a record to anchor on. This is the one group of refusals that did end findings, and it is larger than the plan forms.

Reads and writes differ, so the proposal has two parts.

- Reads: any GET, HEAD or OPTIONS in scope, as a test identity or without credentials, without declaration, derivation or plan. The cost is real and must be decided, since it reverses the decision of 2026-12-20 ("No undeclared read of a route the finding does not name"): the agent can read an export or a user list as a test identity, so more target data reaches the model, and a GET that changes state (a logout, an unsubscribe link) is no longer kept out by the route. Bounds that stay in the envelope: the per-finding request allowance, redaction of secrets as today, and the existing refusal of probes known to change state (VER-030).
- Writes: free hand cannot mean any route. A marked POST to an arbitrary route can change a password, place an order, send mail or name another account's record in its body, and the marker does not prevent any of that; the route is what contains a write today. Proposed: a write goes to a request of the finding, or creates a record of the test's own on a route the source declares, found by the Verifier's own registration lookup without a cited read, not once but up to three records per finding, never a field the sign-in uses. That removes the derivation ritual and the one-create limit and keeps the containment. A wider variant, any marked write that names no record, is possible only with further envelope rules (no credential or account fields, no route the source shows sending mail or payment), which is where the envelope stops being narrow; not recommended.

What this does not reach: T-053's create still names a parent record in its path (stage 2 b), T-031's record still cannot carry the marker (stage 2 a). Free hand removes the gates; those two are the envelope itself.

### 2. The record

Per finding, written in code when a request is answered, never by the model. Most of it exists as scattered state today (`ctx.written` always, `ctx.created` and `ctx.owned` only under a change plan, `responses[n].identity`); the change is that it is kept for every access-control finding from its first step.

- For each answered write: step, role, the session it used, method, route and path, status, which marker it carried, the identifiers its answer returned (`id` in the answer or its `data` wrapper, `Location`), the identifiers its path or body named.
- For each answered read: step, role or none, session, request shape (path and inputs), status, whether the answer is complete, which markers it shows, and which returned identifiers it shows inside a record that holds a marker.
- Derived: the owner (the role of the first answered write with the first marker), the test's own records (returned by the owner's create and shown with the marker in the owner's read, the rule `id_field` introduced), and the change (a write of another normal account that carries the second marker and names an own record).

### 3. The judge

After every answered step and at the verdict, the Verifier evaluates each comparison of VER-010 on the record. It builds the plan the existing checks read (`owner`, `path`, `change`, the second marker, as `resolve_comparison` already does for VER-078) and passes the steps it selected to `owned_check`, `changed_check` and the read checks. The conditions of each proof stay word for word: an independent second session, the read without credentials that does not show the marker, the owner's read before and after the change, 403 or 404 with the first marker kept for blocked-by-control, the established restriction and the QA review of it (VER-046).

Selection must not become a way to pick convenient steps. Three rules fix it: only reads after the owner's create count; all reads of one comparison have the same request shape; and for each identity the latest read of that shape decides, never an earlier one that happens to fit.

The tool result of each step carries the state, in the manner of `proof_ready` for XSS and SSRF: which comparison is closest, which parts hold with their steps, and the one request that is missing, for example "own-record change: create step 4, owner's read step 5 shows the marker, other account's change missing: send the finding's PATCH as account-2 with `<m2>`, naming 17". When a comparison holds, the result says so and names the verdict it supports. The agent submits the verdict; the Verifier fills in the steps. The Verifier does not conclude an access-control finding itself, because the restriction needs the review of VER-046.

### 4. Completing instead of refusing

- Read-backs. When the owner's create is answered with success, the Verifier sends the reads of the comparison itself: as the owner, without credentials and as each other normal account. It tries, in this order, the finding's GET with the returned identifier, the creating path with the identifier appended, and the creating path's collection, and keeps the first on which the owner's answer shows the marker; at most three request shapes. After another account's change is answered it sends the owner's read again. This is VER-078 extended from reads the plan names to the reads of a record the test created.
- The identifier field. Where the change's path names no record, the Verifier takes the body field whose value is an own record's identifier, instead of a declared `id_field`. A change that names an identifier in a path that is not an own record is refused as today.
- The owner's route. The evidenced preparation route and the one own-record create are admitted for the account that sends the first marker, without a plan that names it as owner.
- The markers. Both are issued with the finding. Nothing is declared to obtain them.

### 5. What the agent still declares

- For access control: nothing for the own-record read and change proofs. `plan_test` stays for what the Verifier sends on the agent's word: a read comparison (`compare`, `records`, VER-078) and an operator-declared resource. The fields `owner`, `change` and `id_field` leave the schema; `existing`, `reference` and `signed_in` can follow once VER-078 is measured, since the Verifier already decides in code which of them the answers meet.
- For injection: the input, the form and, where needed, the observation, because the Verifier generates the controls from them (below).

### 6. Worked through

- T-058/VF-088 (PUT `/api/Products/:id`, confirmed in the reference with an owner and change plan): today plan, create, read, change, read, verdict with five citations. With the design: create as account-1, change as account-2, verdict. The checks that confirmed it are the same.
- T-107 (address update without ownership check): the same shape, an address has text fields. The reference stopped it for repeated actions; with two requests and no citation there is less to repeat. Likely, not certain: its cause is not in the published files.
- T-053: the plan loop disappears, as it already did with `id_field`. The create `PUT /rest/products/:id/reviews` stays refused in stage 1, now with the reason stated at the start. It needs stage 2.
- T-031: the marker refusal stays in stage 1. It needs stage 2.
- T-110 (complaint creation trusts a body `UserId`): no own-record comparison describes it. It needs stage 3.

## Stages

Each stage is one decision with its own requirement text and measurement. Stage 1 loosens no safety rule; stages 2 and 3 each move one edge or add one comparison.

1. Record, judge, read-backs in code, envelope in the prompt, markers with the finding. Changes VER-010 and VER-043 (drafts below). Reach on the reference: T-107 likely; T-013 and T-114 if VER-078 has not reached them; the confirmed write proofs become independent of the agent's plan and citation, which is the cause of "Write proofs still flip between runs" in the improvement log.
2. Two edges of the envelope, separately decidable. (a) A record without a text field is identified by the identifier its creating answer returned, and the proof compares that record's answers instead of a marker (draft B of the agent-latitude handover; T-031, T-043, possibly T-004). With the record this is checkable, since the record is the test's own by construction; the cost is a record on the target that only the log identifies. (b) The own-record create may be a POST or PUT whose path names a parent record and ends in a collection (T-053). The Verifier cannot tell before sending whether such a PUT adds to the collection or replaces it, so this is the riskier of the two; a safer variant admits only POST below a parent, which does not reach T-053.
3. A creating-side comparison (draft A): another normal account creates a record with its marker, naming the first account where the request takes an owner; the first account's read shows the marker, the creator's own same read and the read without credentials do not. From the record this needs no plan form. It adds an assumed restriction to VER-010 (an account must not create a record as another account), which QA must be able to object to, since sending something to another user is a feature in some applications, and it writes a record attributed to the second test account. T-110, T-111, T-112, T-003/VF-074, possibly T-100; T-057 and T-060 need the privileged or anonymous variant of it and are a further step.

Not part of any stage: DELETE (decided 2026-12-21), the restriction and QA results, read proof rules, findings the target or the Verifier's capabilities exclude.

## Injection under the same principle

The limit of the handover holds: the controls are the Verifier's, so input, form and observation are declared before sending. Inside that, the same three moves apply, and each is smaller than for access control.

- Envelope at the start. The marker rule is still met about three times per full run. The injection prompt can state it with the write rules as above; the Verifier already places the marker where it generates a plain value.
- Completing. The open form rules of the audit are declarations the Verifier could complete: a missing baseline for the automatic probe, the spelling of a path placeholder, the `&&` joining. The closing prefix needs a look at why it is limited before it is widened. One further candidate: where no observation is declared, compare whole answers (status and body) and ask for a pointer only when equal controls answer differently; that removes the most frequent incomplete declaration (5 of 18) without letting anyone choose a field after the fact.
- Judging from the record is already the rule there (`injection_ready`, the held proof that concludes a finding).

The audit's caution stands: in the repeat runs no injection verdict was lost to a form refusal, so this saves decisions and cost, not verdicts. For injection the second target stays the more useful next step.

## Cost

- Prompt: the access-control prompt in intrusive mode loses about 1,680 characters of proof instructions and gains about 700 for the envelope, and the action schema loses three fields. Per call it gets shorter by roughly 1,000 characters; the bound of 15,500 in `tests/test_hosts.py` is not raised. Tool results grow by the proof state, about 200 to 300 characters per answered step of an own-record finding, paid on every later step of that finding.
- Model calls: an own-record write proof needs about 3 decisions instead of 6, a read proof 2 instead of 5, before refusals. T-053 ended after 11 steps and five refusals without sending a proof request.
- Requests: the read-backs are GETs the agent sends today, now sent by the Verifier: up to three request shapes times the identities of the run after a create, one read after a change. They count against the request budget and rate like any request and send no write.

## Risks and what stays

- Requests the agent did not ask for. The read-backs are GETs of a record the test created, as its own identities and without credentials. That is VER-078's behaviour on a new occasion and must be in the requirement. A read without credentials of a path derived by appending an identifier may hit an unrelated route; it stays in scope and read-only, and proves nothing unless the owner's answer shows the marker there.
- A judge that selects steps could confirm what a careful citation would not. The three selection rules above and the unchanged checks are the answer; the tests must cover the refused cases on the record: the marker sent by two accounts, a change naming a record no read showed with the marker, an earlier fitting read followed by a later one that does not fit, the same session behind two role names, an incomplete read where absence is claimed.
- What a write names in its body stays unknown to the code, as today: `_write_allowed` checks the path, and only the prompt says that a body must not name another account's record. The design does not widen this and does not close it. It is the third limit next to the two of the handover.
- Saved results and reports: `planning` no longer shows an owner or change plan; the report's line on who accessed or changed what (VER-010) is written from the record. A run resumed across the change keeps its earlier results unchanged.
- Tests: the plan-form tests of `tests/test_own_access.py` and the schema test in `tests/test_hosts.py` change, since the behaviour is meant to change; their refused cases move to the envelope and the judge and none is dropped.
- Not changed: scope, methods, DELETE, the marker on every write, one send per write, independent identities, the restriction and its sources, QA, confidence, safe mode. In safe mode none of the write proofs exists, as today.

## Requirement drafts

For stage 1 only. Changed sentences, as they would read in `requirements.md`.

**VER-010**, after "…then test the other account's read.": "The Verifier decides from the finding's recorded requests which account created the resource and which request changed it, and sends the reads of this comparison itself once the creating request is answered; the agent declares neither and cites no steps." The sentence on the write proof keeps its wording.

**VER-043**, replacing "The operator receives the test overview of VER-008, and each proof method still requires its technical declarations before execution.": "The operator receives the test overview of VER-008. A proof method requires a declaration before execution only where the Verifier generates controls from it (VER-011) or sends a comparison on the agent's word (VER-078). At the start of a finding the agent is told which requests the run sends for it and which markers its writes carry (VER-008, VER-014, VER-030)." And replacing "The Verifier tells the agent when the recorded steps already meet the proof.": "After each request the Verifier tells the agent which part of the proof the recorded steps meet and which request is missing."

Risks and side effects: target contact rises by read-only requests the Verifier sends without the agent asking (bounded as above, no state change); model cost falls per call and per finding as estimated, not measured; no change to data sent to models beyond the proof state, which names steps, roles and markers and no response content; no credential use changes; existing commands keep their flags; saved results change as described. Simpler variant: only the envelope in the prompt and the proof state in tool results, with the plan forms kept. It needs no change to VER-010 and little code, but it is advice again, the kind that held in no run, so it is not recommended as the end state; it could be the first commit of stage 1.

**VER-008 and VER-047**, for section 1a, drafted at the maintainer's request on 2026-12-21; not approved.

VER-008, replacing "Each derived request must have recorded supporting evidence and pass checks outside the model for its relationship to the finding and the authorised scope.": "Within the authorised scope the agent may send any read request it judges useful for the finding, as a normal test identity of the run or without credentials, and open such a page in the proof browser, without declaring it or citing evidence; a privileged identity sends only requests the finding names. A write request goes only to a request the finding names or to a creating or own-account request described below, checked outside the model. A confirmation rests only on steps whose relation to the finding is checked outside the model (VER-009 to VER-012); what a read shows beyond the finding remains an unverified observation."

VER-008, in the sentence on the test's own record, replacing "is sent at most once per finding": "creates at most three records per finding".

VER-008, replacing "Where a plan names a write the finding has not derived yet, and the source checkout registers it as the creating or own-account request described above, the Verifier derives it from that registration itself instead of refusing the plan; the plan shows where it came from.": "Where the agent sends or names such a write and the source checkout registers it, the Verifier takes it from that registration itself; the result shows where it came from. Without a source checkout the agent evidences it from a recorded application link or form."

VER-047, the whole entry: "**Bound reads beyond the finding's requests.** A read the agent sends under VER-008 that is no request of the finding is never the operation under test and never a proof (VER-009 to VER-013). It stays read-only in any mode (VER-030), is marked and logged (VER-014), and counts against the run's budgets with a finite per-finding allowance (VER-036). A finding whose prerequisite cannot be obtained is reported as untested, not failed. The plan names a prerequisite request where the finding implies one."

Not requirement text but specification: the allowance (proposed: 20 different reads beyond the finding's requests per finding, in place of three prerequisite reads), and the removal of the plan-match and declared-input gates, which VER-043 already permits.

Risks and side effects. Target contact: reads on routes the finding does not name, including pages; a GET that changes state is no longer excluded by its route, only by the refusal of probes known to change state (VER-030). Data sent to models: responses of any in-scope route a normal test identity can read, redacted as today; this reverses the decision of 2026-12-20 on undeclared reads, and three tests protect that refusal today (`test_a_hint_allows_no_request_the_run_would_refuse`, `test_qa_cannot_authorize_an_unrelated_follow_up`, `test_the_plan_allows_a_get_of_the_collection_and_nothing_else_there`), which would change with it. State change: up to three own records per finding stay on the target instead of one. Model cost: the read and derivation instructions leave the prompt; more read results per finding are possible, bounded by the allowance and the decisions. Credentials and existing commands: unchanged. Saved results: prerequisite reads are no longer marked as declared.

Not included, and needed for the stored-XSS findings to gain: whether an executed marker on a page that renders the test's own stored record counts as XSS proof (VER-009). With this draft the page can be opened; the proof still requires the finding's route.

Simpler variant: the first replacement and VER-047 only, writes and the own record as today.

Stages 2 and 3 get their drafts when stage 1 is measured. Their starting texts are drafts A and B in the [agent-latitude handover](agent-latitude-2026-12-20.md).

## Open decisions

1. Whether to approve the two drafts above, as worded or changed.
2. Whether to measure a baseline first (recommended): the access-control changes of 2026-12-20 and `id_field` are unmeasured on `main`, so without it a stage 1 run cannot be told apart from them. Selection from the reference assessment: T-107, T-058 and T-004 (own-record writes), T-013 and T-114 (form and citation, VER-078), T-053 (state after `id_field`); six findings, about 12 minutes and USD 2 by the average of the selective runs. It needs the maintainer's go and a time limit and is not started.
3. Whether stage 2 (b) may include PUT, or POST only.
4. Whether `existing`, `reference` and `signed_in` leave the schema with stage 1 or after the baseline shows what VER-078 covers.

## Baseline run 50902453743 (`main` at `b9f8844`, T-107, T-058, T-004, T-013, T-114, T-053)

Started with the maintainer's go on 2026-12-21. 13m29s, about USD 2.41 at API prices, 89 model calls; published under `verify-20261221-212422/`. 7 results, all undecided; T-058/variant-001 was confirmed in the reference. 14 refused steps: 8 for the route or its evidence, 2 for a write to the test's own record, 1 for the marker, 3 for a form.

| Finding | What happened | What would reach it |
| --- | --- | --- |
| T-114 | needs a complaint of its own; `POST /api/Complaints` refused twice as no route of the finding and its derivation twice (a search cited, then the body field `message` not evidenced) | section 1a, writes: the Verifier finds the creating route itself and the body's fields need no evidence |
| T-053 | plan accepted at step 4; the creating PUT refused as plan and as request, its derivation twice (a search cited, then the declaring file is not the finding's evidence) | section 1a removes the derivation refusals; the PUT below a parent record stays (stage 2 b) |
| T-058/variant-001 (PUT `/api/Products/:id`) | account-1 created product 57, account-2's change went through; QA objected that the finding claims access without credentials; the PUT without credentials to the test's own product was refused twice (VER-014, only a change plan's other account), and once the change for the missing declared input `price` | the own-record rule keyed on the record, not on who sends: a change of the record this finding created may also be sent without credentials; the declared-input gate falls with section 1a |
| T-058/variant-002 (GET `/api/BasketItems/:id`) | both accounts get the same list, so neither way of VER-067 shows whose record it is; `GET /rest/user/whoami` refused as no route; the agent's confirmation refused by the proof check | free reads let the agent learn the owner, but the code still cannot check it; a record the test created is the owner's by construction (stage 2 a, the record has no text field) |
| T-004 | every create of a BasketItem failed at the target's stock and quantity rules; one refusal for `id_field` beside a path identifier, one for the marker in `quantity` | the target, then stage 2 a |
| T-107 | plan, owner's create, a change, then the owner's read-back repeated until the stop for repeated actions; the hypothesis says the change reassigns the address to the other account | not clear from the published files; if the record leaves the owner's view after the change, no comparison of VER-010 describes it and the record design does not reach it without a further comparison |
| T-013 | the finding is a create that trusts a body `UserId` on a multipart upload, not a read as assumed above; the upload could not be sent, and the agent's not-reproducible claim from the source was refused by the proof check | neither; multipart upload is a missing capability |

Reading, which corrects three statements above. T-013 was misread from the reference and belongs to the capability row. T-107 is not a likely gain of stage 1. And the write part of section 1a is no by-product: T-114 and half of T-053's refusals hang on the creating request, more than on free reads, which this run needed once (T-058's `whoami`). What the run supports, in the order of evidence: (1) the Verifier takes the own-record create from the source itself, with free body fields, for access control as it already does for an injection plan; (2) a change of the test's own record is admitted for any sender, the other account or none, since the record and not the sender is what the rule protects; (3) free reads; (4) the record and judge of stage 1, whose reach on these six findings is the confirmed T-058/variant-001 becoming stable, not a new verdict. One run, one target; verdicts flip between runs.

## Measuring stage 1

The same six findings on the branch, compared finding by finding with the baseline: first whether the read-backs were sent and the proof state was reported, then decisions and refusals per finding, then the verdict. Expected if it works: T-058 and T-107 confirmed with three to four decisions, T-053 and T-004 unchanged with fewer refused steps, no confirmed finding lost. One run shows whether the mechanism works, not a rate; the target is still the only one.

## Measuring run of the free reads 50909924756 (`claude/youthful-lamport-056za0` at `e6d157b`, T-005, T-090, T-034, T-068, T-058)

Section 1a's read part only, built as the [handover](free-reads-handover-2026-12-21.md) describes. 9m42s, USD 1.80 at API prices, 60 model calls; published under `verify-20261221-220356/`. 2 confirmed, 3 undecided, 1 not attempted; 6 refused steps, none for a read.

| Finding | What happened | What it says about free reads |
| --- | --- | --- |
| T-034 | read `GET /rest/order-history`, took an order id as the baseline, confirmed after one refused plan (`\|\|`) | the read supplied the anchor record; the finding confirmed in 3 of 9 earlier runs, so no proof of a gain |
| T-058/variant-002 | read `/rest/basket/1` and `/rest/basket/2`, then both accounts' identical answers on the finding's GET; undecided | the agent learns the owner, the proof check cannot use it (stage 2 a) |
| T-058/variant-001 | plan refused once for a test resource; product created, the PUT without credentials refused twice | unchanged from the baseline; the own-record rule by sender |
| T-068 | derivation of `POST /api/Products` refused once, then sent and the payload stored; decisions ran out before the page | not reached; VER-009 would not count the page |
| T-005 | confirmed on `/#/search`, as in the reference | not used |
| T-090 | not attempted, no proof method for CWE-798 | a wrong selection |

Three unnamed reads in 44 agent calls: the agent does not read for its own sake on these findings. The order of what the baseline supports stands: the two write items first, then the proof rules for the owner and the stored page; free reads remove a class of refusals at no measured cost.

Second run 50913386612 (T-034, T-081, T-062, T-050, T-035; 11m34s, about USD 2.76; `verify-20261221-222227/`): 4 confirmed, T-081 undecided. Four unnamed reads in 43 agent calls; T-050 and T-035, the findings expected to read more, sent none. T-034 confirmed again from the order history. Pull request 46.
