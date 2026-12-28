---
reason: In the Juice Shop report of 2026-12-23 the results of the deployment check were hard to find. The Management Summary named them in one sentence below the figures, protections in place appeared only in the appendix, and the TLS version stood in the address line without a status.
affected_ids: [REQ-038, REQ-053]
compatibility: The Management Summary gains the section Platform & Deployment Checks before Operational Strengths and loses the line Deployment check. The appendix lists the TLS version, undisclosed software versions, a strict Referrer-Policy and CORS results with a status, so its counts of protections in place and observations can rise. Saved models are unchanged and render in the new form. Findings, severities, scores, SARIF, requests, model input and exit codes stay the same.
verification: Cover an internal HTTP address, a protected HTTPS address, disclosed versions, an answer without CORS headers, a redirect, an expired certificate, a failed check, a certificate to renew, and readable, partly readable, unreadable and skipped platform settings. Run the controller tests with the exported HTML, the report anatomy, make check-specs and the offline Analyzer gate. No model calls.
---

# Show platform and deployment checks in the Management Summary

On 2026-12-23 the user asked for the results of `--base-url` to be easier to find and for the report to show what is in place as well, such as TLS settings. The user approved the compact form with one row per area and this wording ("Kompakt umsetzen"):

- REQ-053: "The assessment summary shows the results of the check in one table: what is open, what is in place, including the TLS version and certificate for HTTPS, and what could not be checked. Only open results from a representative response appear alongside related findings, controls and strengths."
- REQ-038: "The assessment summary shows these results together with those of the deployment check."

A first draft with one row per check was dropped, because it repeated the appendix and grew to about ten rows for an HTTPS address. While the change was made, the user asked that TLS, the certificate, server headers and CORS appear in it.

Risks raised before approval: the summary grows by a few lines, and marks for protections in place can suggest more safety than one request shows. The table therefore names only what the response or connection shows, keeps unknown results apart, and links to the appendix with the limits. No model cost and no further request is added.

The change also corrects links to §6 in the appendix table, which showed Markdown as text because a later step linked them a second time.

Decided separately and not part of this change: whether an invalid certificate becomes a finding, and an HTTPS address for the Juice Shop test run.
