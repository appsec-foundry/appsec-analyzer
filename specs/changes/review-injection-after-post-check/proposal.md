---
reason: An automatic check can confirm the code location without establishing where the inserted values come from.
affected_ids: [REQ-040, REQ-009]
compatibility: New assessments can send more source to the selected model and use more of the authorized budget. Ratings and finding counts can change. Commands and saved results remain compatible.
verification: Offline regression tests cover post-checks with and without a review, cited constants, outside and unknown sources, contradicted findings, and merged findings. Compare report and SARIF fixtures and run the offline Analyzer gate.
---

# Review injection sources after automatic checks

The user approved the REQ-040 wording and implementation on 16 December 2026. A successful post-check establishes only the property it checked. At every depth, an injection finding still needs an independent source review. Reuse a review covering the same scope. Keep the existing treatment of contradicted verification findings.

The user chose this over keeping the automatic exception and treating unresolved sources as unknown to save model calls. Extra reviews can increase model cost and the amount of source sent to the model. The same source permissions and budget apply. If the review cannot establish the source, retain the finding for manual checking at Medium or below under REQ-009.
