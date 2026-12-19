---
reason: An SVG export of a larger assessment wrote dozens of diagrams into the same directory as the HTML and YAML reports, so the reports were hard to find among them. The user asked for a separate folder for the diagrams.
affected_ids: [REQ-014]
compatibility: export --formats svg and --svg now write the diagrams into the diagrams folder of the export destination, and the export JSON names them with that folder, such as diagrams/data-flow-F-007.svg. File names, contents and the other formats are unchanged; report figures copied with the Markdown format stay beside the report. Tools that read the diagrams from the top of the export directory need the new path. assess and saved assessments are unchanged.
verification: Offline export tests cover the diagrams folder for every format selection with SVG, its private mode, the deliverable names and digests in the export JSON, an export without diagrams creating no folder, and repeated exports giving the same result. Ruff and the specification gate run against the base commit. No live model call was made.
---

# Keep exported SVG diagrams in their own folder

The SVG export writes one file for each traced finding data flow and each recorded abuse case. A larger assessment yields dozens of them, which buried the HTML and YAML reports in the same directory. The export now puts the diagrams into a `diagrams` folder of its destination.

## Decisions

The user first approved writing the diagrams in every complete assessment as well. That would change the saved assessment state, which accepts only flat file names and at most 64 deliverables as safeguards, and newer saved results would no longer load in older Analyzer versions. The user then chose this narrower change to the export alone. Writing diagrams during `assess` remains a possible separate change.
