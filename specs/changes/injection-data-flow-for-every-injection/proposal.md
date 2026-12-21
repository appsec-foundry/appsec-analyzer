---
reason: Users want a data-flow diagram for every injection finding. The SVG export draws one only for findings with a recorded mechanism_trace or reviewed input paths with cited locations, so an injection finding whose input or path the review could not establish, such as one reported as an insecure practice, gets no diagram at all.
affected_ids: [REQ-014]
compatibility: No model calls, prompts or saved-result schema change. `export --svg` writes a `data-flow-F-NNN.svg` for every injection finding that the review has not refuted; diagrams of findings with a trace or reviewed paths stay as they are. Saved assessments get the new diagrams on re-export, showing file and line of the affected code; the code line appears only for assessments that record it, which needs a new assessment run. Tools that read every data-flow diagram as an established flow must read the review status and the gaps the diagram marks.
verification: Export tests for an injection finding without trace or paths (affected code, gaps with the review's reason, no solid connection, summary), for a refuted injection finding (no diagram), for a non-injection finding without trace (no diagram), and that existing trace and reviewed-path diagrams are unchanged; a source-lines test that the evidence location of an injection finding is recorded and that secrets stay excluded. No model calls.
---

# A data flow for every injection finding

The user asked for a data-flow diagram for every injection finding and approved this wording on 2026-12-21. In the analysed assessment only two of 36 findings had a diagram; an XSS finding whose sanitizer output is decoded again by a JSON deserializer had neither trace nor reviewed paths and got none.

Decisions: the diagram keeps the `data-flow` name and shows what the review could not establish as gaps, instead of an exploitation-path diagram drawn from `exploit_path`. That alternative was rejected because it does not show a data flow. Injection findings are those of REQ-009; a finding classified under another CWE, for example improper output encoding, gets no diagram under this rule.

Risks raised: a diagram that shows only the affected code and gaps could be read as an established flow, so the summary, the gap reasons and the missing solid connections must say otherwise. The diagram adds no information about the decoding chain itself; showing such chains needs the review to trace them, which would be a separate change with model cost.
