# Handover: model cost/refusals and two Verifier genericity questions (T-028, T-131) (2026-12-12)

For a fresh session. Self-contained. It records (1) the current state on model refusals and cost after the
2026-12-12 runs, and (2) a code-level analysis of the two inconclusive Juice Shop findings worth following up,
with the recommendation. No code was changed for this handover. Branch: `claude/serene-pascal-f6s3qp`.

Guardrails (unchanged, AGENTS.md): no real `verify` run from a cloud session (no credential; the no-real-runs rule
applies); the operator runs Juice Shop and the Verifier locally and is authorised to test it; never loosen a
code-checked proof, scope, budget or write lock; new behaviour needs VER wording and the maintainer's approval
first; never commit run directories or credentials; no target routes/fields/findings go into code.

## 1. Model refusals and cost — current state

Measured, not estimated. Detail and method in `model-pinning-poc-handover-2026-12-12.md` (same branch); summary here.

The primary model `claude-sonnet-5-5` refuses most intrusive planning prompts as `refusal_category: cyber`, and the
Claude CLI's own fallback `claude-sonnet-5` answers. The Verifier only records this (VER-017); it does not choose
the fallback. A refusal is near-free; the cost is that the fallback then does the work with a cold prompt cache.

Three runs, operator's machine (run dirs stay local, not in the repo):

| Run | Findings | Model calls | Fallbacks | Cost | Confirmed |
| --- | --- | --- | --- | --- | --- |
| 06:22 intrusive rerun (`run-intrusive-20261212-072131`) | 30 | 326 | 293 (90 %) | ~$40.66 | 0 |
| A/B run A, default `sonnet-5-5` (`model-ab-20261212-103019/A-default`) | 5 | 60 | 42 (70 %) | $5.07 | 1 (T-137) |
| A/B run B, `--model claude-sonnet-5` (`.../B-sonnet-5`) | 5 | 63 | 0 | $3.63 | 0 |

Per call in run A: a call `sonnet-5-5` answered itself cost $0.036 (7k cache-creation tokens); a fallback call
$0.105 (15k cache-creation). In run B every call cost $0.058 (7k cache-creation) but wrote 2.8× the output.

**Conclusions (settled):**

- **Do not pin `claude-sonnet-5` as the default.** Pinning removes all fallbacks and saves ~28 % of cost (not the
  3× once projected: as primary `sonnet-5` writes far more output), but is ~2.3× slower and shows no quality gain.
  Use `--model claude-sonnet-5` only for a run bounded by cost, not time, and raise `--max-duration` then.
- **Refusals cause few aborts.** Of 293 fallbacks in the 06:22 run, 292 were answered by the fallback and the test
  continued; exactly one finding aborted because no model answered (T-072, in run A it completed via fallback).
- **The real bottleneck is not the model.** It is (a) the run's time limit (one finding at a time when writes are
  possible; the 06:22 run hit its time limit) and (b) the Verifier's own scope/proof guards refusing requests the
  finding does not evidence. VER-070 makes the fallback share visible on the console and in the report.

Update (later on 2026-12-12): model probes showed that the slowdown and extra output of `claude-sonnet-5` as main model came from the Claude CLI's default reasoning effort; with `--effort low` it wrote 77 % less and was 73 % faster per call. `verify --effort` was added (VER-023). Results and the PoC plan per weakness class: `effort-poc-handover-2026-12-12.md`.

## 2. The 13 Verifier-refused findings, categorised

From the 06:22 run (30 findings, intrusive). Most inconclusive results are configuration or target-environment
matters, not model matters. `test_resources`, `access_rules`, `injection_inputs`, `marker_file` are the generic,
per-target mechanism by which the operator supplies ground truth the Verifier must not guess; declaring them is by
design, not a Juice Shop hack. The agreed principle (`genericity-review-handoff-2026-11-12.md`): *latitude in
finding, strictness in proof.*

**A. Correct behaviour — leave as is; declare to confirm.**
- Stored XSS where the write (input) route differs from the sink route: T-026 (`POST /api/Users`), T-027
  (`POST /api/Feedbacks`), T-089 (`POST /api/Products`). Letting the agent write to a self-guessed input route is
  what the write lock prevents. Operator declares a `test_resources` entry to confirm.
- Access control over another account's data: T-126, T-127, T-132. Without declared ground truth the Verifier
  cannot know the intended ownership policy. Declare `test_resources` or `access_rules`.
- The marker/write invariants (marker required, no DELETE, no existing-record path) protect every target.

**B. Target-environment gated — not confirmable in this deployment regardless of config.**
- T-033, T-039 (code injection in `userProfile`), T-031 (zip traversal), T-090 (reflected XSS on track): each gated
  by a Juice Shop challenge flag (`usernameXssChallenge`, `fileWriteChallenge`, `reflectedXssChallenge`) that is
  off on Docker/Heroku (`disabledEnv`). **First check which flags are on in the operator's Docker instance**
  (`GET /api/Challenges/`); if off, these do not fire.

**C. Possible genericity gaps — see section 3** (T-028). T-131 turned out not to be a gap (section 3).

**D. Tool-expression limits (known open items, own safety decision each):** T-091 (custom `true-client-ip`
header), T-104 (`%00` in path), T-042 (`..%2f` in path). Encoded separators are refused on purpose.

## 3. T-028 and T-131 — code-level findings (verified)

### T-028 — real, generic gap. Worth a VER proposal.

Finding: DOM XSS whose sink is in an Angular component; the route that reaches it is registered in a central
routing file (`app.routing.ts`), not in the finding's file. Every attempt to load the route was refused
("no matching route in this finding" / "not the finding's evidence or a recorded local import from it").

Cause, in code:
- `_ROUTE` / `_DECLARATION` (`appsec_verifier/agent/derivation.py:41-61`) match only registrations that name an
  HTTP verb or a routing function (`router.get`, `@GetMapping`, `path(...)`, `HandleFunc`, ...). Angular's
  declarative `{ path: 'search', component: SearchResultComponent }` has neither and is never matched.
- `_source_candidates` (`derivation.py:611-629`, decisive check :615-617) refuses `app.routing.ts`: not a source
  root, no matching registration, not an included page.
- `_source_roots` (`derivation.py:167-184`) follows only the module-import graph outward from the finding file
  (server-side). The routing file imports the component, not the reverse; it is never reached.
- Client-side resolution (`appsec_verifier/agent/client_routes.py`) is a bounded `fetch`/`XMLHttpRequest` literal
  recognizer only; it resolves relative URLs against a recorded HTML document, not a route table. No
  `RouterModule` / `Routes` / `loadChildren` handling anywhere (confirmed by ripgrep and by the absent test).
- Live-request guard that emits the "no matching route ... allowed: ..." refusal: `controller.py:107-214`.

This is exactly the open item in `genericity-review-handoff-2026-11-12.md`: "Routes in separate routing files
(Django `urls.py`, Laravel, Rails) are not reachable from the finding's file → design an evidence rule from the
routing file to the handler." Angular's `app.routing.ts` is the client-side instance of the same shape — so the
gap spans four+ frameworks, not just Juice Shop.

Proposed direction (needs VER wording + maintainer approval before any code): a declarative route table that maps
a path literal to a component/handler which appears in, or is imported by, the finding's file may supply the
finding's candidate route — using the same import + named-handler discipline already in `_registered`
(`derivation.py:321-351`). It supplies only a candidate route; the proof is unchanged (latitude in finding,
strictness in proof), and the request is a read-only GET. Judge it against the non-Juice assessments the
genericity review used (DVWA, VulnerableSpringApp, FastAPI/Django samples) before implementing.

Tests that pin the current behaviour (would need extending): `tests/test_request_derivation.py` (registration
block :639-865, incl. the Django `urls.py` test :837), `tests/test_client_routes.py`, `tests/test_controller.py`
(:99, :229, :236).

Correction: Django `urls.py` is already covered (`path(` in `_ROUTE`, test :837). What stays open of the genericity item is client-side route tables (Angular, Vue Router, React Router) and Laravel/Rails route files.

**Status: deferred by the maintainer (2026-12-12).** Draft wording, not in `requirements.md`, not approved:

> - **VER-071: Find the page of a browser-side component from its route table.** Where the assessment names no request for a finding in a browser-side component and the source registers no route for it (VER-008), a route table in another file can supply the finding's page: an entry that pairs a route literal with a component that file imports by name from the finding's file, where the name appears in the finding's file. The page is that route below the application's root, after `#/` when the same file selects hash-based routing, and is requested only with GET. Inputs the route does not show, such as query parameters, still need their own evidence. Nested routes, routes loaded lazily from another module, and component templates kept in separate files supply no page. The plan shows the file and line the route came from; scope, mode and proof rules apply unchanged (VER-009).

Simpler variant: no hash-routing detection; offer both the plain path and the `#/` form (one more GET per finding).

Why deferred: it affects one of 30 findings in the 06:22 run (T-028) and none in the non-Juice samples (DVWA, VulnerableSpringApp, FastAPI/Django have no client-side route table). Lazy and nested routes, common in real SPAs, stay excluded, so coverage beyond Juice Shop would be partial. The run's time limit and missing test data affect far more findings. The cleaner fix may be upstream: the Analyzer named no request for T-028 ("no runtime context"); with `/#/search?q=…` named, no new rule is needed (changing the Analyzer needs the maintainer's request). Revisit once SPA targets other than Juice Shop are tested regularly. Unchecked: whether Juice Shop's `app.routing.ts` sets `useHash: true` with `search` as a top-level entry, and whether `q` is accepted as an input from the component's `queryParams.q` read.

### T-131 — not a code gap. Correct strictness + missing test data.

Finding: order tracking (`GET /rest/track-order/:id`, CWE-639 IDOR) not bound to the caller. Refused with "every
cited request must be a GET of the planned path /rest/track-order/:id or of its collection /rest/track-order;
step N is not".

What happened, in code:
- `existing_check` (`appsec_verifier/agent/experiments.py:1490-1610`, gate :1518-1521) correctly rejected the
  cited step: it was `GET /rest/order-history`, neither the planned path nor its collection
  (`existing_collection`, :1447-1452). A different route cannot serve as the ownership anchor.
- The deeper blocker: both normal accounts had empty order histories, so there was no owned record to anchor the
  existing-record proof (VER-067). Same "no owner anchor" family as T-058 in `inconclusive-causes-juice-2026-12-09.md`.
- The agent did show unauthenticated read of a foreign order, but that is the comparison-without-credentials shape
  (VER-057), which is deliberately excluded for an IDOR (CWE-639). So the only proofs open to T-131 all need an
  owned record.
- Nuance for a follow-up: `existing_check` does not filter out prerequisite reads (unlike the privileged path,
  `reference_unavailable` at `experiments.py:1701`), so a prerequisite GET of the planned path or its collection
  *would* be citable. The mechanism was therefore not the blocker — the missing owned record was.

Remedy (operator-side, not code): before the run, create one order for `account-1` (and `account-2`) so the
existing-record proof has an anchor, or declare a `test_resources` entry. Open question for the assessment, not
the Verifier: is "read any order by id without a login" an IDOR (CWE-639) or missing authentication (CWE-862)? If
CWE-862, the comparison-without-credentials proof (`experiments.py` signed-in/no-credentials path) would apply.

Proof core for reference: `experiments.py:1447-1610` (`existing_collection`, `existing_check`), :1868-1883
(`access_check` dispatch); `proof.py:281-301` and :328-380; prerequisite handling `controller.py:160-174`. Tests:
`tests/test_existing_record.py` (esp. :419-431), `tests/test_controller.py` prerequisite set (:105-:155).

## 4. Where things live / next steps

- Branch `claude/serene-pascal-f6s3qp`; this handover and `model-pinning-poc-handover-2026-12-12.md` are on it.
- Parent context: `juice-intrusive-handover-2026-12-12.md`, `inconclusive-causes-juice-2026-12-09.md`,
  `run-144-access-control-proof-gap-2026-11-22.md`, `genericity-review-handoff-2026-11-12.md`.
- Run dirs (operator's machine, not in repo): `~/run-intrusive-20261212-072131`, `~/model-ab-20261212-103019`.
  Scope of the intrusive runs: `~/run-intrusive-20261212-072131-scope.yaml` (window to 2026-12-19).
- Quick operator levers tried/untried: `--max-attempts 16` (T-130 finished its cross-account read in its last
  allowed step); seed an order and a complaint for the two accounts (T-131, T-135: existing-record proof, VER-067).
- T-028's VER wording is drafted and deferred (section 3). Recommended next, operator-side: seed an order and a complaint for both test accounts (T-131, T-135), check the challenge flags in the Docker instance (`GET /api/Challenges/`, section 2 B), and give the next intrusive run a longer `--max-duration`. T-131 needs no code.
