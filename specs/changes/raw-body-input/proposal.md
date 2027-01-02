---
reason: A finding whose request takes a raw body such as XML, SOAP, or XML-RPC had no input location for that body, so the analysis recorded it as a form field or emitted no request. The AppSec Verifier then rejected the test because the recorded form fields do not match the raw body the request needs. In a DVWS-Node run three findings carried a raw XML body mislabeled as form fields.
affected_ids: [REQ-066]
compatibility: Findings whose request takes a raw body record it as that body with a content type and a template, which the Verifier can send. The shared verification-context schema gains an input location `body` and an optional `request.body` object; every schema that references it accepts the addition, and existing findings, ratings, counts, and saved assessments are unchanged. One sentence is added to the STRIDE analysis policy, paid on every analysis call.
verification: Offline. The schema accepts a variant with input location `body` and a `request.body` template and content type, and still accepts the existing form, JSON, query, header, and path locations. No model run; the recorded-body effect on a real target needs a paid analysis and is not checked offline.
---

# Record a raw request body as a testable input

On 2027-01-01 the user approved the wording of REQ-066 and its implementation, without a model run. The user was told that the effect on a real run needs a paid analysis, and that only the prevalence of the mislabel is checkable offline.

The feature mirrors the AppSec Verifier's raw-body input (already on the Verifier's `dev`), so the location name `body` and the `{{input}}`/`{{marker}}` placeholder contract match what the Verifier accepts. The content type comes from the source; a body whose structure or content type the source does not show is left without a request and its gap is stated, rather than recorded under another location.
