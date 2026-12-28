---
reason: Users want to see from the file name of an exported abuse-case diagram which findings it covers, so that diagrams can be matched to findings without opening them.
affected_ids: [REQ-014]
compatibility: The file names of exported abuse-case diagrams change from `abuse-case-<case-id>.svg` to `abuse-case-<case-id>_<finding-id>….svg` for every case whose steps involve findings. Tools that take the case ID as the whole name without prefix and extension must cut at the first underscore instead, and the export documentation must change with the implementation. A name changes when a later run links the case to other findings, so links to an earlier export's file break. Data-flow diagram names stay as they are. No model calls, prompts or saved-result schema change; saved assessments get the new names on re-export.
verification: Export tests for a case with several findings (step order, each ID once, steps without a finding skipped), for a case without findings (unchanged name), for a case whose IDs exceed the length bound (`_and-<n>-more`, full list in the export JSON), that the case ID is recovered before the first underscore, and that names collide neither between cases nor with data-flow diagrams. No model calls.
---

# Finding IDs in abuse-case diagram names

The user asked for the IDs of all findings an abuse case involves in its diagram's file name, so diagrams are easy to assign, and approved this wording on 2026-12-21.

Decisions: the IDs come from the `finding_id` of the case's steps, the findings the diagram shows, each once in step order. The underscore separator keeps the hyphenated case and finding IDs readable. A length bound with a count of left-out IDs keeps names valid on every file system; the export JSON keeps the full list.

Risks raised and accepted: the documented rule that a diagram name without prefix and extension is the exact report ID no longer holds for abuse cases, and a name is no longer stable across runs that link a case to different findings. The rejected safer variant kept the names and listed the finding IDs only in the export JSON and an attribute of the SVG root.
