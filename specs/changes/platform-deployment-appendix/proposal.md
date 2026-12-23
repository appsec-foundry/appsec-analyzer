---
reason: In the Juice Shop report of 2026-12-22 the platform settings and the HTTPS check stood as two raw result lists between Trust Boundaries and the architecture diagrams. The Management Summary counted three open protections while the deployment finding listed one, a redirect was recommended for a deployment declared internal, the advice for Referrer-Policy asked for the browser default already in effect, and the finding was classified as Denial of Service.
affected_ids: [REQ-038, REQ-053]
compatibility: The report sections Platform Security Settings and HTTPS Check of the Deployment under System Overview become one appendix, Platform and Deployment Checks, so links to the former anchor #https-check-of-the-deployment no longer resolve. Notes elsewhere in the report name only the protections of the deployment finding. Saved models are unchanged and render in the new form; the standalone commands, structured results, model input, ratings, scores and exit codes stay the same.
verification: Cover the count and the notes for an internal HTTP address, each reason for an observation, a limited and a failed check, a protected deployment, the classification of the finding, the scope lines, and readable, partly readable, unreadable and skipped platform settings. Run the controller tests with the exported HTML, the report anatomy, make check-specs and the offline Analyzer gate. No model calls.
---

# Move platform and deployment checks to one appendix

On 2026-12-23 the user approved the proposed design ("So umsetzen"):

- Scope names each check in one line with its result.
- The Management Summary and the notes in §6 and on finding cards name only real gaps, which are the protections the deployment finding lists.
- The results move to the appendix Platform and Deployment Checks. Open protections come first, each result that is no finding gives the reason, and other headers, the recorded exchange and the limits fold.
- Unreadable platform settings stay visible as unknown, with the next step.
- The deployment finding gets a fitting category.

The wording of REQ-038 and REQ-053 in `requirements.md` stays as it is; the acceptance details change.

The finding's CWE stays CWE-693. The taxonomy files that CWE under Denial of Service because it also covers missing health checks, so only the deployment finding is shown as Security Misconfiguration. A source finding with CWE-693 keeps its category from the taxonomy.

Not part of this change: reporting platform settings that are not set as findings.
