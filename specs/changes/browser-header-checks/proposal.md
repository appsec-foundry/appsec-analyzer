---
reason: An explicit script policy can override a restrictive default. Operators also need to distinguish short HSTS durations, passive CORS observations and optional isolation controls.
affected_ids: [REQ-053]
compatibility: Header states, counts and summaries change. Saved reports stay readable. The check uses the same single anonymous request and makes no additional network or model calls. Exit codes and scores stay unchanged.
verification: Exercise directive precedence, multiple policies, lifetime boundaries, malformed values, CORS limits, optional headers, redaction, both report schemas and saved reports. Run the offline Analyzer gate.
---

# Explain browser protection at the deployment URL

On 2026-12-18 the user approved all five checks and chose the shorter user outcome for REQ-053. The acceptance contract retains earlier promises and records the technical details. The user chose to include the four optional browser headers now. An absent optional policy is no defect.

Consumers of structured results may see new rows and states. Advice uses fixed text and keeps header contents private. No new credentials, targets, active origin tests or model costs are involved.
