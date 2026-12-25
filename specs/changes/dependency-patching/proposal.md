---
reason: The result of the dependency check stood only under Scope and did not say that no malware was reported. The user wanted it found faster, without long CVE lists, with insufficient patching named and with useful recommendations.
affected_ids: [REQ-057]
compatibility: Applies only with --sca. The YAML holds the new optional field public_since per package, and packages to update are ordered by rating and by how long their vulnerability has been public. Finding titles, ratings and counts stay the same. The Management Summary has one more line, and Figure 1b no longer shows known vulnerabilities. Saved results without the field stay valid.
verification: Cover the order, the one-year limit, a result without the date, repositories with and without the practices, Figure 1b, and both findings in a full offline controller run. Run the offline Analyzer gate. No model run.
---

# Say how dependencies are patched

On 2026-12-25 the user asked for a clearer presentation of the dependency check and approved the two sentences added to REQ-057.

Decided here: more than 365 days counts as late. The date is the publication of the advisory, not of the update, so the report says how long the vulnerability has been public and only that this points to irregular updates.

Risks: an update tool or scan can run outside the repository, so the report says that it is not shown there, not that it is missing. The deadlines in the fix are examples.
