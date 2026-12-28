---
reason: In a Juice Shop run of 2026-12-22 the deployment sent no Content Security Policy, but no finding said so. Readers of the finding list or SARIF saw nothing, and the source check for browser protections runs at no depth by default.
affected_ids: [REQ-053]
compatibility: Assessments with --base-url can contain one more finding and fix, so totals, SARIF and comparisons with earlier runs change. The finding has the new source value deployment-check and cites no source file; SARIF names the fixed path `deployment` in its place. The check result gains the sent request as an optional field; a resumed run whose record lacks it checks once more. Saved reports stay valid and gain no finding when rendered again. The check still sends one anonymous GET and makes no model calls.
verification: Cover the finding for one and several open protections, each result that stays an observation, the internal exposure, limited and failed checks, the Medium limit, a repeated publication step, the masked request without proxy credentials, the SARIF location, and a full offline controller run. Run make check-specs and the offline Analyzer gate.
---

# Report open deployment protections as one finding

On 2026-12-22 the user approved these additional sentences for REQ-053: "When a representative response lacks an expected browser or transport protection, the report adds one finding for the deployment that lists the open protections. It is rated Medium at most and shows the recorded request and response, with secret values masked, and for HTTPS the negotiated TLS version and cipher suite. A missing Referrer-Policy, and a missing HTTPS redirect on a deployment the user declared internal, stay observations in the deployment section."

A first draft proposed one finding per open protection. It was narrowed before approval, because it would have added findings of little value, such as a missing Referrer-Policy whose browser default is safe, or a missing HTTPS redirect of an internal test container.

Risks raised before approval: finding totals, SARIF and comparisons with earlier runs change for runs with `--base-url`. No model cost and no further request is added.

Decided separately and not part of this change: enabling the source check for browser protections (`FrontendSec`) by default, and testing which cipher suites and TLS versions a server accepts, which needs many more connections.
