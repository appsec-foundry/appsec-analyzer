---
reason: A finding a runtime test could check often references a route whose method and path the entry-point inventory has already resolved to a concrete handler, yet records no request, because the registration line was not in the analysis model's window. The AppSec Verifier then has no request to test. Across saved runs about fifty testable findings had a resolved route but no request.
affected_ids: [REQ-067]
compatibility: A testable finding with a resolved route and no request gains a minimal request with that method and path, marked as derived from the inventory and as planning data. The shared verification-context schema gains a top-level `derived_requests` array; it is added only when `variants` is empty, so evidenced variants are untouched. Findings, ratings, and counts are unchanged, and a verification context remains planning data, never authorization to test. The step runs after findings are merged, deterministically, with no model call.
verification: Offline. Cover a testable finding with a resolved route and no variant that gains an inventory-derived request, a finding whose route is only inferred (no handler) that gains none, a finding that already has a variant that is unchanged, a non-testable or refuted finding that is skipped, and the route-inventory origin marking. Re-count deterministically over saved assessments. No model run.
---

# Derive a request from a resolved route

On 2027-01-01 the user approved the wording of REQ-067 and its implementation, without a model run.

A cheaper, deterministic alternative to an extra model step (the discarded REQ-049 test-path step): when a testable finding's route_ids resolve to a route the inventory ties to a concrete handler and the finding records no request, add the route's method and path as a derived request. A route only inferred, named in free text, or without a handler does not resolve, so its finding keeps no request and its unknown stays. Method and path come only from the inventory, never from model free text, and the derived request carries no evidence of its own, so it can never read as observed or confirmed exploitation.
