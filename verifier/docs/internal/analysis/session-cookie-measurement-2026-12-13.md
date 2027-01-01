# Session cookie for token logins: measurement (2026-12-13)

Step 1 of `session-cookie-handover-2026-12-13.md`: what sending a JSON login's token also as cookie `token` is
worth on Juice Shop, before any Verifier change. One run, `e2e/juice_effort_poc.sh cookie T-058,T-130,T-131,T-135`
(identities `e2e/juice-cookie-identities.yaml`, login program `e2e/juice_login.py`, effort `low`,
`--cost-limit 5`, reset and seeding as in the effort PoC), compared with the effort PoC's two `low` runs. All three
runs used the same installed Verifier, `9e3e80c9` (2026-12-12). Differences: the cookie, and no `admin-1` (an
identities file cannot mark an identity read-only, VER-030; none of the four findings uses it). Steps per finding
from `e2e/run_trace.py`.

## Result

No verdict changed: 4 of 4 inconclusive (PoC: 8 of 8). Cost $1.50 (PoC $1.59, $1.78), 12 steps per finding as
before. But the cookie removed the blocker it was meant to remove, and the findings now fail one step later, on
other rules.

| finding | without the cookie (PoC r1-low) | with the cookie |
| --- | --- | --- |
| T-058 | `whoami` → `{"user":{}}` (11 B); agent never learns which id is whose; no cross-account read; budget spent | `whoami` names both accounts (118/121 B): account-1 is id 2, account-2 id 3; full contrast done (own reads, cross read, anonymous 401). Refused: the verdict cites step 5 (`whoami`), not the planned path `/api/Users/:id` |
| T-130 | `whoami` empty; agent guesses basket 1 (not account-1's); every `POST /api/BasketItems` 401 "Invalid BasketId" | `whoami` gives account-1's basket; item 9 created; account-2 reads it identically, anonymous 401. Refused: "the owner's read does not show the marker" (a basket item has only numeric fields) |
| T-131 | refused for the missing own-record anchor | refused for citing `/rest/order-history` (step 3), not the planned path `/rest/track-order/:id` (as in analysis 5.5) |
| T-135 | refused for the missing own-record anchor; `whoami` empty | unchanged; `whoami` not called; a complaint names `UserId`, not the user name, and there is no single-record route |

## What blocks now

1. **Helper reads cited as proof (T-058, T-131).** The agent cites the read that told it whose record is whose
   (`/rest/user/whoami`, `/rest/order-history`), and the proof accepts only the planned path and its collection.
   In T-058 the proof was reachable without it: account-1's `GET /api/Users/2` names its own user name. Candidate:
   proof feedback or prompt that says which cited step to drop; the rule itself stays.
2. **Marker in a record without a text field (T-130).** The own-resource proof needs the owner's read to show the
   marker; a basket item cannot hold one. Candidate: the existing-record proof (VER-067) for records the owner
   creates without a marker. A proof change; needs VER wording.
3. **Ownership by user id, not user name (T-135).** The anchor wants the user name in the answer; complaints carry
   `UserId`, which `whoami` now maps to the account. Candidate: an anchor by the account's id as an identity read
   of the target reports it. A proof change; needs VER wording.

## Conclusion

The cookie is worth adding: without it `whoami` is empty for every account, and with it two of four findings get
their ownership facts and a complete cross-account contrast. It does not flip a verdict on its own; 1 to 3 above
do. Next per the handover: VER wording for the cookie (step 2), with the design questions there, for the
maintainer. Items 1 to 3 are separate tasks.
