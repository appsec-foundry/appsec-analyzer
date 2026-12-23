---
reason: In the Juice Shop report of 2026-12-23 a deployment that answers over plain HTTP got no finding for it, because the test run declares it internal. A missing HSTS header on an internal HTTPS address was already rated Medium, so an address without any encryption was treated more leniently than one with it.
affected_ids: [REQ-053]
compatibility: Assessments with an http:// address and --expected-exposure internal list the missing redirect in the deployment finding. If nothing else is open, they gain one Medium finding and its fix, so totals, SARIF and comparisons with earlier runs can change. Saved reports keep their findings and still show the redirect as an observation when rendered again. Requests, model calls, exit codes and other exposures stay the same.
verification: Cover an internal address with only the redirect open and with several open protections, the summary, the appendix and related notes, and a saved report from before this change rendered again. Run make check-specs and the offline Analyzer gate. No model calls.
---

# Report missing HTTPS on internal deployments

On 2026-12-23 the user approved replacing the last sentence of REQ-053 with: "A missing Referrer-Policy stays an observation in the deployment section. A deployment that answers over HTTP without redirecting to HTTPS is part of the finding even if the user declared it internal, because others on the same network can read or change the traffic."

This withdraws the exception for internal deployments that [the deployment finding](../deployment-check-finding/proposal.md) introduced on 2026-12-22. Its reason, that the finding says little about an internal test container, still holds for such a container. But internal can also mean a company network, where the risk is real, and the check cannot tell the two apart.

A Low rating for internal addresses was considered and dropped, because it would still rate no encryption below a missing HSTS header.

Risks raised before approval: finding totals and SARIF can change for internal HTTP addresses. No model cost and no further request is added.
