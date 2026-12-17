---
reason: The data flow on a finding card named the same code line up to three times and gave no entry point or request parameter, so readers could not see how an attacker reaches the weakness. The card did not say how far the flow was checked.
affected_ids: [REQ-054]
compatibility: No command, option, or saved-result format changes. Reports, including re-rendered earlier results, word the data flow differently and can show entry points and parameters that saved results already hold. No model call is added and no new data goes to models or other hosts.
verification: Intended and negative cases for an entry point with a shared location, each login requirement, more than three routes, a missing route, a named parameter, each evidence review status, markup in entry points and parameter names, and entry points after the access part of an exploitation path. Ran the reviewed test route for the renderer and make check-specs.
---

# Entry points and parameters in the data flow

The user asked whether the data flow on a finding card can be shown better, as checked, with the concrete parameters, and with the path from the internet when one can be shown. The user approved the plan in the conversation and asked for its implementation on a feature branch. The REQ-054 outcome in requirements.md stays unchanged; this change adds display rules to its acceptance section.

## Findings that led to the change

In the recorded Juice Shop run (`tests/fixtures/full-run/juice-shop-20261209`), the SQL injection T-007 showed `routes/login.ts:34` as input, sink, and control location. The run already held the route `POST /rest/user/login` with its registration at `server.ts:633` and the JSON field `email` from the verification plan.

Only 10 of 123 findings had a traced data flow; 49 had routes and 43 a verification plan with a request. The run predates the exploitation path, so its effect on findings without a trace could not be checked offline.

## Decisions

- The card says whether the evidence review checked the flow in the code. It does not say "confirmed" alone: the Exploitation line already states that, and Analyzer never tests the running system. In the recorded run, AppSec Verifier did not test T-007 either.
- The entry point comes from the deterministic route inventory, not from model text.
- Reachability from the internet is stated only as a condition. The repository does not show whether the application is exposed, and the per-finding attacker class is partly a file-path heuristic, so it is not used as evidence.
- Parameter names come from the finding and its verification plan. They are model text and stay plain text.
- A separate card for findings without a trace was dropped. The access part of the exploitation path already covers it, so that card shows the same entry points and parameters instead.
- The model-written query text in the verification plan is not shown; the source snippet on the card shows the real code.

## Risks raised

- A route inventory that matches the wrong route would show a wrong entry point. The card shows at most three routes and counts the rest.
- Parameter names from the verification plan are not checked against the code.
