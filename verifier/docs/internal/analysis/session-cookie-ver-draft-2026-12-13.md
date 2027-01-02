# Draft: the token of a JSON login also as a cookie (VER wording, 2026-12-13)

Step 2 of `session-cookie-handover-2026-12-13.md`, for the maintainer's decision **before code**. Background and
numbers: `session-cookie-measurement-2026-12-13.md`. Status: **approved by the maintainer on 2026-12-13, Q1 to Q4 as
recommended; implemented** (`auth/sessions.py` `token_session`, `tests/test_token_cookie.py`).

## Problem in one paragraph

A `form` login whose endpoint answers JSON (Juice Shop: `POST /rest/user/login` → `{"authentication": {"token": …}}`)
gives the Verifier a token it sends only as `Authorization: Bearer`. The target's own browser client also keeps the
token as a cookie, and some routes read only that cookie (Juice Shop: `GET /rest/user/whoami`). Those routes then
answer as if nobody were signed in, so the agent cannot tell which record is whose. Measured on Juice Shop with a
login program that sends both: `whoami` names the account, T-058 gets a complete cross-account contrast and T-130
can create its record; without the cookie neither happens. The login answer's own cookies (`Set-Cookie`) are also
dropped in this branch today.

## Design questions and recommendation

### Q1: When is the cookie added?

| option | for | against |
| --- | --- | --- |
| **A. Always, for a token from a JSON login answer** (recommended) | works with `--account` without the operator knowing the target reads a cookie, which they rarely know; no new option to learn | an extra cookie goes to every such target (risks below) |
| B. Only when the login answer itself sets a cookie | no cookie the target did not ask for | does not help: Juice Shop sets none; its client sets the cookie in JavaScript |
| C. Only when the operator asks (identity field, CLI option) | nothing changes for any target unasked | the operator must know which routes read a cookie; for Juice Shop they would have had to read `routes/currentUser.ts` |

Recommendation **A with an opt-out**: `token_cookie: false` in the identities file turns it off for an identity.
It applies only to the JSON branch of `form` (and to a token an HTML form login returns, Q4); `bearer`, `session`,
OIDC, `command` and the browser sign-in stay as they are, because there the operator or the browser already says
what the session is.

### Q2: The cookie's name

Recommendation: **the name of the JSON member that held the token**, as `_extract_token` finds it: `access_token`,
`token`, `id_token`, `jwt`, or `token` for `authentication.token`. No target-specific name in code. An identities
file can name another one, `token_cookie: NAME` (same pattern as a cookie name in `auth/program.py`). Where the
login answer also sets a cookie of that name, the target's own value wins and no second one is added. A token that
is not a valid cookie value (RFC 6265 cookie-octet) is sent as the header only.

Alternative: one fixed name (`token`). Simpler, but `access_token` targets would get a name their client never uses.

### Q3: Risks for other targets, and how they are bounded

- **A second way to authenticate.** A server that reads that cookie name now sees the same token twice, for the same
  account: no other account, no more rights. A server that reads neither still ignores it.
- **CSRF checks.** A framework that checks CSRF only for cookie-authenticated requests could refuse a write it
  accepted with the header alone. The owner's own write fails first, so this ends inconclusive, not in a false
  "blocked by a control"; the opt-out turns it off. To be watched in the first runs on other targets.
- **Where it goes.** Like the header: only to the identity's origin, dropped on a redirect to another origin
  (VER-018). The credential is the same value, so no new credential leaves the run.
- **Secret handling.** The value is the token, already masked as `[account-1 session]` in the action log, evidence,
  report and model input (VER-016); a `token=` cookie is masked like the header (checked in the measurement).
- **Transparency.** The run settings say it before the confirmation, e.g. `account-1, account-2 · sign in at POST
  /rest/user/login (from the assessment) · token sent as Authorization header and cookie token`.

### Q4: The login answer's own cookies

Recommendation: **keep them**, in both branches of `form`, beside the token: a browser would hold them after the
login. Today the JSON branch drops them and the HTML branch keeps either the token or the cookies. They are
observed already (VER-062); unknown cookie values are masked (VER-016). Same origin rule as above.

## Proposed wording

### requirements.md

**VER-028**, after "obtains a token or session, and attaches it to requests to the target.":

> Where a form login obtains a token, the Verifier sends it as a browser client of the target would: as an
> `Authorization: Bearer` header and also as a cookie named after the answer's member that held the token, unless
> the identity names another cookie or turns this off, together with the cookies the login answer set; a value
> that cannot be a cookie is sent as the header only. The run settings say so before the confirmation (VER-002).

**VER-041**, after "takes the token the login returns or else the cookies it sets as the session.", the end of that
sentence becomes:

> … and takes the token the login returns, sent as VER-028 describes, and the cookies it sets as the session.

**VER-016**: no change of wording; the cookie carries a session credential and is covered by "session cookies" and
"captured requests are redacted of Authorization headers, session cookies and token parameters". A test checks it.

### docs/specification.md

- Identities file, `form` row: "a login at `login_url`: an HTML login form, whose cookies become the session, or
  else a JSON POST that returns a token" → "… or else a JSON POST that returns a token; a token is sent as header
  and as cookie (`token_cookie`)".
- Identities file, the `form` paragraph, last sentence: add "The token is sent as `Authorization: Bearer` and as a
  cookie named after the JSON member that held it, e.g. `token`, as the target's browser client keeps it, together
  with the cookies the login answer set. `token_cookie: NAME` names another cookie, `token_cookie: false` sends the
  header only. A token that is not a valid cookie value is sent as the header only."
- Test accounts on the command line: the run settings example gains `· token sent as Authorization header and
  cookie token`.
- `docs/cli.md`, accounts section and `docs/how-verification-works.md` where they describe the session: the same
  sentence.

### schemas/identities.schema.yaml

`auth.token_cookie`: `oneOf: [{type: string, pattern: <cookie name>}, {const: false}]`, "method=form: the cookie
that carries the token besides the Authorization header; default the JSON member that held it; false: header only".

## Code and tests after approval

- `auth/sessions.py`: `_extract_token` also returns the member name; `_form_login` builds the session from header,
  token cookie and login cookies (JSON branch and HTML token branch); renewal replaces all three.
- `cli.py`: the run-settings line.
- Tests (`tests/test_sessions*.py`, form-login tests): Juice Shop-shaped answer → header and `token=` cookie;
  `access_token` → cookie `access_token`; `token_cookie: NAME` and `false`; invalid cookie value → header only;
  login `Set-Cookie` kept and its same-named value wins; redaction of the cookie in action log, evidence and model
  input; no cookie to another origin after a redirect; renewal after 401 refreshes header and cookie.
- Docs as above, `graphify update .`.
- Then the operator repeats the measurement with plain `--account` options (no identities file, `admin-1` back):
  `e2e/juice_effort_poc.sh test` style run of T-058, T-130, T-131, T-135 at `low`, `--cost-limit 5`; expected:
  `whoami` names the accounts as in the measurement.

## Not part of this change

The blockers the measurement found after the cookie (helper reads cited as proof in T-058/T-131, a marker in a
record without a text field in T-130, ownership by user id in T-135) are separate tasks; the last two change a
proof and need their own VER wording.
