---
reason: Operators want to see the HTTP response behind each HTTPS check result as evidence, the protection of cookies the response sets, and the check results next to findings, controls, and strengths on the same topic. Reports listed a hardened HTTP stack as a strength while the check at the deployment found a missing CSP, with no link between the two.
affected_ids: [REQ-053]
compatibility: Structured results, saved check records, and reports gain a response excerpt, a Set-Cookie attributes row, and notes on finding cards, Top Threats groups, Operational Strengths, §6 control categories, and the Management Summary. The saved check record moves to version 2, so a resumed run checks a version 1 record once more. Saved reports without the new fields stay readable and re-render without them; re-rendering a saved report that has a check adds the notes. The check still sends one anonymous GET to the given URL and makes no model calls. States of existing rows, exit codes, findings, severities, counts, verdicts, strength ratings, and scores stay unchanged.
verification: Cover evidence for HTML, failed, and older records; masked CSP nonces, hashes, and URL query values; absence of Set-Cookie, Location, credential, and unchecked headers; overlong values and report-breaking characters; cookies with and without Secure, HttpOnly, and each SameSite value over HTTPS and HTTP, hostile names, and many cookies; links from open results to findings, controls, strengths, Top Threats groups, and the summary that leave ratings unchanged; no links without a completed check; and schema validation. Run make check-specs and the offline Analyzer gate.
---

# Show the HTTP response as evidence, rate cookies, and link the HTTPS check into the report

On 2026-12-19 the user approved two changes to REQ-053.

The first adds the received status line and the values of the checked response headers as evidence. Until then the acceptance contract kept all raw header values out of results; reports showed only a state and a fixed summary per check. The user chose the restricted variant: evidence shows only the headers the check evaluates. `Set-Cookie`, `Location`, credential headers, and unchecked headers never appear. CSP nonces and hashes and URL query values are masked.

The second adds cookie attributes and the links into the assessment report. The user approved this wording: "In an assessment, the report links each open check result to findings, controls, and strengths on the same topic, and its summary names the open check results. Users can also see whether cookies the response sets are protected." The approved points were:

1. Strengths and controls on headers, CORS, CSP, HSTS, TLS, or cookies that the check contradicts (weak, missing, unusable) get a note with a link to the check result.
2. Findings and threat groups on the same topic link to the check result and back. Severity, counts, verdict, and score stay the same.
3. The Management Summary names the open check results in one line.
4. For each Set-Cookie, the check shows the name, Secure, HttpOnly, and SameSite, never the value. A missing Secure over HTTPS and SameSite=None without Secure are defects; a missing HttpOnly is a notice.
5. The check still sends one request, no model sees the result, and the links come from fixed topics.

The user chose that a note on a strength leaves its rating unchanged, over lowering a contradicted strength to Partial.

Risks raised before approval: published reports then contain real header values, such as internal host names, paths, server versions, or CSP report addresses, and cookie names. The restricted header list and masking limit this. The fixed topic table can link a finding the observation does not affect; the guide says so. Re-rendering a saved report shows additional notes. Saved records and report schemas gain new fields.

Not part of this change: an active CORS test with an `Origin` header, a second request to compare nonces, any crawling beyond the given URL, and feeding the observation to model roles or into the findings register.
