# Handover: sign-in in a browser the Verifier opens (2026-12-06)

Design agreed with the maintainer in conversation; nothing is built yet. The facts below were checked against the code at 553ac33. Open items say what is not decided or not verified.

## Goal

Targets behind SSO (SAML, OIDC with the application's own client, MFA, logins in several steps, applications that set their own session cookie after the SSO sign-in) become testable with accounts through one option, without an identities file, a client registered at the identity provider, or knowledge of the login flow.

## Why the existing methods fall short

- `oidc-authorization-code` (`auth/interactive.py`: PKCE S256, loopback redirect per RFC 8252, `state` compared in constant time) is sound, but it needs a client at the identity provider that allows a redirect to `http://127.0.0.1` and whose tokens the API accepts (`aud`). Testers can rarely register one in Entra or Okta.
- Applications that keep their own session cookie after the SSO sign-in (server-side rendering, backend-for-frontend, SAML) cannot use the OIDC methods at all (docs/cli.md:269).
- The guided run's fallback is the pasted cURL session (`auth/paste.py`, docs/cli.md:29, docs/specification.md:42): it needs the developer tools, is not renewed, and ends the role's tests when it expires. A login program works but has to be written.

## Decided with the maintainer

1. The operator signs in by hand in a Chrome window the Verifier opens at the target URL. The code only opens the window, watches the requests the page sends to the target origin, and, after the operator presses Enter in the terminal, takes the target origin's cookies and the last `Authorization` header the page sent there. The model never drives or sees this browser and keeps addressing accounts by role label.
2. Trigger: (a) the guided run asks at the start, where it offers the pasted session today, e.g. `Sign in account-1 and account-2 in a browser? [Y/n]`; (b) a new option `--browser-login` without a value does the same in `verify`, and the guided run puts it into the equivalent `verify` command it shows (VER-031), so a repeated run needs no file.
3. No identities file is needed or written. `method: browser` is not added to `schemas/identities.schema.yaml` for now; build it internally as a session method, so exposing it later is a schema line.
4. Roles: those the paste offer picks today (docs/specification.md:42): the roles of the scope's `test_resources`, else `account-1` and, where a finding needs it, `account-2`.
5. The pasted cURL session stays as the fallback where Chrome, Playwright, a display or a terminal is missing.

## Rejected, with reasons

- **Free-text company context for the test agent** (for example SSO details): the agent never signs in; sessions come from code (VER-028), so login text in a prompt changes nothing. Side observation: the scope's `notes` field (schemas/scope.schema.yaml:210) is read nowhere and does not reach the agent (`_seed`, agent/prompts.py:713).
- **A login the model drives**: passwords would go into fields the model picks on target or identity-provider pages, which are untrusted, so a prompt injection could redirect them (VER-016, VER-028, VER-041 exclude this). MFA needs a person anyway; the result is not reproducible and costs model calls.
- **A separate helper that takes the SSO server URL and finds login variants**: the discovery document (already read from `issuer`, auth/sessions.py:708) names grants and endpoints, but not the client id, its allowed redirect URIs, the audience the API accepts, or whether the application uses its own cookie. Probing the company identity provider risks account lockouts and alerts and is outside the scope (`auth_hosts` are for authentication only); dynamic client registration would create a client nobody approved. Following the target's own login redirect reveals the application's client, but its `redirect_uri` points at the application, so the OIDC methods still cannot use it. The browser sign-in makes this detection unnecessary.

## Open decision (ask first, before any VER wording)

Which hosts may the sign-in browser load? The proof browser blocks everything outside the scope (tools/browser.py:742, :754) and runs Chrome without network access in a namespace (README.md:190). Entra and Okta login pages load scripts and assets from further hosts, so the same restriction breaks them.

- Recommended: the sign-in browser is the operator's own action, like the login program (VER-040): outside the run's scope, limits, rate and safe mode, listed in the settings before the confirmation; the session it yields goes only to the target origin (VER-018). Then the option alone suffices, and the sign-in browser needs no `unshare`, so it also works where the proof browser cannot.
- Alternative: restrict it to the target and `auth_hosts`. Then the operator has to list the identity provider and its CDN hosts in a scope file, and it is no longer "just the option".

The maintainer leaned towards the recommendation but did not confirm it explicitly. Ask as one yes/no question.

## Design

- New module `appsec_verifier/auth/browser_login.py`. It returns the same session structure as `auth/paste.py`; all I/O (launcher, prompt and Enter, clock) is injected as in `auth/interactive.py`, so it is testable without Chrome. Everything after obtaining the session stays as it is: origin binding, masking, the 401 handling, the pre-flight checks.
- When: after the confirmation (VER-002) and before the first finding, like the flows of VER-028 that need a person. With `--non-interactive`/`--ci` or without a terminal the run stops before anything is contacted and names the alternatives (login program, client credentials), as docs/cli.md:111 says for the other sign-ins that need a person.
- Per role a fresh, non-persistent, headful Chrome context (not the operator's profile) at the target URL. A fresh context makes the identity provider ask again, so the second account is really another one.
- Capture: the cookies of the target origin plus the last `Authorization` header of a request the page sent to the target origin. Neither found: treated like a failed login, the run stops and says why (VER-028, VER-032).
- Never record the sign-in context: no HAR, trace, video, screenshot or console capture, and never read form fields or input events. The operator types the password into a browser the Verifier controls; the separation is weaker than with the system browser of `oidc-authorization-code`, so the code must not touch it.
- Keep the browser state (storage state, identity-provider cookies included) in memory only: never written to disk, never sent to the target or anywhere else, dropped at the end of the run. Identity-provider session cookies open every SSO application of that account.
- Masking: captured cookie and header values join the run's known secrets and are masked as `[account-1 session]` (VER-016, docs/specification.md:646).
- Renewal (docs/specification.md:642): at a known expiry (cookie `Expires`, JWT `exp`) or after a 401, open the target URL headless in a new context with the stored state and capture again. If that lands on a login page or yields nothing, the role is unavailable for the rest of the run (VER-028: the run never asks later).
- `--browser-login` cannot be combined with `--identities` or `--account`, as `--account` cannot with `--identities` (docs/cli.md:286).
- An `--account` whose form login is redirected to another origin: the failure message points to `--browser-login` (message change, docs/cli.md only).
- Availability: Playwright is the optional `browser` extra (setup.py:72); Chrome as for the proof browser (`_launch_chrome`, tools/browser.py:562; check whether it can start a headful context with network access or needs a variant). Display on Linux: `DISPLAY` or `WAYLAND_DISPLAY` (WSLg works); the Docker image has no browser (Dockerfile:17). `preflight` reports availability in one check line.

Open details for the implementation:

- Same-account check: VER-032 compares only identities whose tokens name their account. A cookie session names none; the check line should say what it cannot prove.
- Session check without a `check_url`: for example request the target URL with the session and see that it does not lead to a login page, or repeat the last GET the page sent.

## Not in the first version

- An API on another host than the application (a session for several origins; today a session has one `target_origin`).
- Own authentication headers such as `X-Auth-Token`.
- An admin account by browser (`--admin-account` stays a form login).
- `method: browser` in the identities file (mixed setups, for example browser accounts plus a client-credentials service account).
- Sender-constrained tokens (DPoP, mTLS) cannot be lifted out of the browser.

## Requirements and documentation (show the wording before implementing)

- VER-028: one clause for a sign-in in a browser the Verifier opens at the target, where the operator signs in and the code takes only the target origin's session and never reads what the operator types.
- VER-031, Identities bullet: offers the browser sign-in, the pasted session only as fallback; the equivalent invocation carries the option.
- The host policy of the open decision, compact, near VER-040 or in VER-028, with details in docs/cli.md.
- docs/cli.md: guided paragraph (line 29), option list, CI paragraph (line 111), identities section; docs/specification.md:42 and the options table.

## Tests

- Unit, with fake launcher and terminal: only target-origin cookies and only an `Authorization` header sent to the target origin are taken; identity-provider cookies never reach the session; nothing captured stops the run; a renewal that lands on a login page makes the role unavailable; a non-interactive run is blocked before contact; option conflicts; masking of captured values; the sign-in context is never recorded.
- Live, outside the sandbox: Juice Shop signed in by browser; a local Keycloak (container on localhost) with one application that sets its own cookie and one that uses bearer tokens.

## Working notes

- Feature worktree via EnterWorktree, merge after ExitWorktree; other sessions share main.
- `python3 -m pytest`; browser tests outside the sandbox.
- Load the aiscb authentication module before coding; `graphify update .` after code changes.
