# Analysis: why so many findings end inconclusive, and a different approach (2026-12-08)

Prompted by the maintainer: Juice Shop runs still end `inconclusive` for many findings that should be provable. The latest run was not available to this session; the analysis rests on the code at 6fd8bbd, the example run in `examples/juice-shop/result` (2026-11-12) and the measurements in `unverified-findings-juice-std3-2026-11-21.md` and `access-control-proofs-handover-2026-11-22.md`. No target or model was contacted.

## Where an inconclusive result comes from

| Exit | Code | Evidence |
| --- | --- | --- |
| Step bound (`max_attempts: 12`, every model decision counts) | `agent/loop.py`, end of `run` | 65 of 243 recorded variants ended at the bound, 33 of them before any accepted plan (handover 2026-11-22) |
| Stagnation: the same failure three times, six failures, or a repetition allowance | `agent/controller.py` `check`, `before` | example run T-039: stopped after five steps (below) |
| Proof not accepted after two repair rounds | `agent/loop.py` (`repairs < 2`) | T-010 runs 151–153, 160 |
| Per-finding cost share (25 % of the ceiling for all variants of a finding) | `data/limits.yaml`, `limits.py` | T-002 and T-042 variants in runs 146–150 |
| Run time, model refusal | `limits.py`, `agent/hosts.py` | run 143 hit 1800 s at finding 10 of 30 |

The common shape behind these exits: one agent gets one attempt of twelve steps for a variant. Orientation (context and source reads), refused steps and the proof itself share those steps, and every gate refuses with a rule, often without the form it would accept. A refusal costs a step and counts toward stagnation, so an agent that has to find the accepted form by trial runs out before it reaches the proof. An inconclusive result is final; nothing uses what the attempt learned.

The example run's T-039 (key files served without authorisation) shows it. The route it tested was `/encryptionkeys/:file`, from a list that declared no input at the placeholder:

1. `plan_test` with `/encryptionkeys/jwt.pub`: refused by the controller, "request may only use the finding's declared variant inputs: no inputs declared", because the segment at the placeholder counted as a path input.
2. `http_request` of the file: refused, an exposure finding only reads through the comparison plan.
3. `plan_test` with `/encryptionkeys/:file`: refused by the tool, "the comparison sends one concrete GET … every placeholder filled in".

No form of the plan could be accepted.

Checked offline on 6fd8bbd, the dead end depends on where the route comes from:

- A route the Verifier finds in a source registration now lists its placeholders as path inputs, so T-039 as it would run today with `--source` is already accepted on main. The November run predates that; this fix is not what helps T-039 there.
- A route whose `inputs` list leaves its placeholder out is still refused in both forms on main: an assessment variant that names only body or query inputs on such a route, and a `derive_request` result whose inputs omit the placeholder. In the example assessments that is 3 of 52 Juice Shop variants (T-002 `PUT /rest/basket/{id}/coupon/{coupon}`, T-026 `PUT /api/Products/:id`, T-051 `PUT /rest/products/:id/reviews`) and 1 of 23 DVWA variants (T-035 `PUT /vulnerabilities/api/v2/user/{id}`), all writes, so they matter in intrusive runs. How often agents derive requests without the placeholder is not measured.

## Done: refusals that lead to an accepted form (fix, no new requirement)

These restore what VER-036 and VER-043 already promise, that a refusal names its reason so one revision can fix it. No prompt text changed. A tool result grows only when a step is refused (one line).

| Change | Where | Test |
| --- | --- | --- |
| A test plan's concrete segment at a placeholder of its route fills the route and adds no input; it counts against the declared inputs only in `path_inputs`. Removes the dead end for every plan form on such a route (comparison, existing record, injection plans whose sink is elsewhere); see above for which routes still had it. A request still has to carry every declared input, and an undeclared query input stays refused. | `Controller._target` | `test_a_variant_route_with_a_placeholder_takes_a_concrete_comparison_path`, `test_a_plan_fills_its_route_placeholder_but_adds_no_undeclared_input` |
| "request does not match the accepted test plan" names the plan's request and the way out: send it, or declare a new plan for another request (T-010 step 10 in run 143). | `Controller._target` | `test_a_request_outside_the_accepted_plan_names_the_plan_and_the_way_out` |
| "invalid experiment declaration" names up to four conditions the plan misses: a field its kind requires, the one form an access-control plan takes and which it named, a field that is not allowed. Before, the agent got the bare refusal and could only guess. | `AgentTools.plan_test`, `_declaration_problems` | `test_an_invalid_declaration_names_what_to_change`, `test_a_plan_without_any_access_form_names_the_forms` |

Not covered: refusals whose accepted form the code cannot compute (a route the finding does not name, a write in safe mode) keep their current text, which already lists the allowed routes or the mode. Whether the fix moves results in a live run is not measured; an intrusive Juice Shop run with T-026, T-051 and T-010 will show it. The fix is small against the number of inconclusive results: the larger levers are the proposals below.

## Proposed next steps (need a requirement first)

Ranked by the findings they are expected to help. Each changes what a VER entry promises, so each waits for the maintainer's approval of its wording.

1. **A second attempt with a debrief.** When a variant ends inconclusive at the step bound, by stagnation or with a rejected proof (not at a run limit, in safe mode, for a missing marker file, after a model refusal or with a checked negative verdict), a fresh agent tests it once more with a smaller step bound of its own. Instead of the history it gets a summary the code builds from it, without a model call: what is established (routes that answered, identifiers seen, the accepted plan), what was refused and why (each reason once), and what the proof still misses (`missing`, `needs`). Optionally the second attempt uses a stronger model. Cost only for the variants concerned, estimated at +40 to 70 % each (not measured). Touches VER-015, VER-024 and VER-036. Draft:
   > **VER-0xx: Test an undecided variant once more.** When a variant ends inconclusive because its steps ran out, its agent was stopped without progress, or its proof was not accepted, a new agent tests it once more with a smaller step bound of its own. Instead of the earlier steps it receives a summary the Verifier builds from them: what was established, what was refused and why, and what the proof still lacks. Every run limit still applies. The report names the second attempt.
2. **Orientation outside the proof's steps.** `read_context`, `read_source`, `find_source`, `search_source` and `derive_request` draw on a small allowance of their own (for example six) instead of the step bound, with the instruction to plan first and read source only where the proof needs it (handover task 4). Changes VER-015.
3. **Code-run tests before the agent.** For the forms whose requests the Verifier already generates (the comparison without credentials, injection controls, a reflected XSS payload on a declared GET input), the Verifier runs them from the assessment's concrete requests first and starts the agent only when that does not decide the finding. Several Juice Shop findings (key and log files without a login, the user list for any account) would be decided without a model call. Changes what is sent to the target and when.
4. **A cost share by variant count** (handover task 11); more important once item 1 exists.

To rank these by measurement rather than estimate, classify every inconclusive variant of a current run by its exit (step bound with or without an accepted plan, stagnation by refusal reason, rejected proof, cost, time, model refusal) from `agent-log.jsonl` and `verification.yaml`. That needs the run directory of the latest Juice Shop run.
