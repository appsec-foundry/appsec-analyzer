# Handover: session cookie for token logins (2026-12-13)

For a fresh session. Self-contained. The effort PoC is closed and merged; this is the next task it pointed to: let a
token login also carry its token as a session cookie, so that routes that read the session from a cookie see the
signed-in account. Start from `main` (after appsec-foundry/appsec-verifier#16).

Guardrails (AGENTS.md, unchanged): no real `verify` run or model call from a cloud session; the operator runs Juice
Shop and the Verifier on their own machine and is authorised to test it; every live run has a cost limit; never
loosen a code-checked proof, scope, budget or write lock; credentials are secrets (VER-016): never in logs, evidence,
the report or commits. A change to how the Verifier signs in changes credential use for every target, so it needs VER
wording and the maintainer's approval **before code**. The maintainer opens or merges pull requests and wants none
without asking.

Communication: the operator works in German, wants one concrete step at a time with complete commands (no
placeholders), and asks "wozu dient das?" before a step: say what a step is for. Answer in German; write repository
docs in English.

## 1. Where the effort PoC left things

- Merged in #16: the `claude` profile uses `claude-sonnet-5` at `--effort low` by default (VER-023); `--effort high`
  is documented as the second try for findings that stay inconclusive.
- Write-up: `effort-poc-summary-2026-12-13.md` (summary, also a private Docs page of the operator's),
  `effort-poc-analysis.md` (all numbers and observations; section 5.5 is the background of this task, section 7 the
  other Verifier issues), `effort-poc-runner-handover-2026-12-12.md` (the PoC tooling and the operator's machine).
- PoC tooling stays in `e2e/` (`juice_effort_poc.sh`, `effort_poc.py`, `effort_compare.py`, `juice_seed.py`,
  `find_assessment.py`). Since #16 its level `default` means the profile default, now `low`.

## 2. The problem

Juice Shop's form login (`POST /rest/user/login`, JSON) answers `{"authentication": {"token": "…"}}` and sets no
cookie; its browser client stores the token as cookie `token` itself. Most routes read `Authorization: Bearer`, but
`GET /rest/user/whoami` (`routes/currentUser.ts`) reads only `req.cookies.token`. The Verifier's JSON login branch
(`auth/sessions.py` `_form_login`, the `form is None` branch, about line 641) builds
`Session({"Authorization": f"Bearer {token}"})` only, so `whoami` answers `{"user":{}}` for every account.

Consequence in the effort PoC (analysis 5.5): the access-control proof needs account-1's own-record anchor; without
`whoami` the agent finds none. T-130, T-131, T-135 ended inconclusive at every effort level in both rounds; T-058 was
confirmed only at `high`, by creating its own marked record. `e2e/juice_seed.py` sends the token as header and
cookie, which is why seeding works.

Known before: `access-control-proofs-handover-2026-11-22.md` task 8 (asks for "a generic rule for when a token login
should also send the token as a cookie, without target-specific names, and its risk for other targets");
`inconclusive-findings-2026-12-10.md` (rows on the own-record anchor and the unrecognised session; it notes that an
operator-side `session` identity sending both header and cookie needs no code change).

Note for the scope: the login response's own cookies are observed (`_observe_cookies`, VER-062) but not added to the
session in the JSON branch; the HTML-form branch keeps either the token or the cookies, not both.

## 3. Steps

1. **Measure first, without code (operator, cheap).** An identities file with `method: command` identities
   (`auth/program.py`) whose login program signs in at `/rest/user/login` and prints
   `{"headers": {"Authorization": "Bearer …"}, "cookies": {"token": "…"}}` (format per the `auth/program.py`
   docstring, VER-040; the identity must allow both headers, `headers: [Authorization, Cookie]`, or the cookies are
   refused). Write the program and the identities file here, test them offline (a
   throwaway Juice Shop container in the cloud is fine for the login itself, `dockerd` must be started by hand; never
   a verify run). The operator runs T-058, T-130, T-131, T-135 once at `low`, with the PoC's reset and seeding
   (`e2e/juice_effort_poc.sh reset` before), `--cost-limit 5`. Compare with the PoC's `low` runs
   (`e2e/effort_compare.py`). This shows what the cookie is worth before any Verifier change. Expect T-131 to stay
   blocked for another reason too: its verdict cites `/rest/order-history`, not the planned path
   `/rest/track-order` (analysis 5.5).
2. **If it helps: VER wording** (VER-028 form login and/or VER-041 accounts on the command line; VER-016 for the
   secret). Design questions to settle with the maintainer:
   - When to add a cookie: always for a token from a JSON login, or only when the login response sets one, or when
     the operator asks (an option or an identity field)?
   - Its name: no target-specific names. Candidates: the JSON field that held the token (`token` in Juice Shop, from
     `authentication.token`), a cookie the login response set, or a name the operator gives.
   - Risk for other targets: an unexpected cookie may change a server's session handling (CSRF checks, a second
     session); credentials go only to the target's origin; the cookie is a secret like the header (redaction in the
     action log, evidence, report).
   - Keep the login response's own cookies in the JSON branch too?
3. **Then code** in `auth/sessions.py` with offline tests (`tests/test_sessions*.py`, the form-login tests), the
   redaction checks, docs (`docs/cli.md` accounts section, `docs/how-verification-works.md` if it describes the
   session), `graphify update .`. Then the operator repeats the run of step 1 with plain `--account` options instead of
   the identities file.

## 4. Notes for the session

- Tests in the cloud container: `python3 -m venv` plus `pip install -r requirements-dev.lock` and
  `pip install --no-deps -e .` (system pip refuses the lock). The full suite passes except
  `tests/test_callback.py::test_a_local_target_without_a_callback_gets_one_on_a_free_loopback_port` (environment).
- `ruff check .` fails on `main` already; check changed files with `ruff check <files>`.
- graphify: `pip install graphifyy==0.9.110`, then `graphify update .`.
- The operator's machine: checkout `~/appsec-verifier` (switch to the session's branch when a change must be tested;
  a Verifier change needs `pipx install --force --python python3.12 ~/appsec-verifier`); Juice Shop in Docker on
  `http://localhost:3000`; passwords exported as `VERIFIER_JIM_PASS`, `VERIFIER_BENDER_PASS`, `VERIFIER_ADMIN_PASS`;
  runs use the operator's Claude subscription (a run near its usage limit fails). Their local `main` holds a stash
  `vor effort-poc` with a change to `e2e/model_probe.py` that they were told to inspect before `git stash pop`.
