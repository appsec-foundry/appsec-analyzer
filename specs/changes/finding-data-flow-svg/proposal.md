---
reason: Users need separate diagrams for downstream tools that can follow each reviewed input through branches, shared steps and joins.
affected_ids: [REQ-014, REQ-015, REQ-054, REQ-011]
compatibility: The extra format is opt-in. Reports, default exports and saved assessments stay unchanged.
verification: Check stable identifiers, missing evidence, unchecked steps, literal labels, duplicate names, private publication and export without Markdown. Check path membership, gaps, order and repository identity at branches and joins. Replay the saved Juice Shop example and run the offline Analyzer gate.
---

# Export data flows and abuse cases as separate diagrams

The user approved the expanded wording of REQ-014 and chose one optional SVG format for both kinds of diagram. They chose to keep the current report unchanged. The simpler option was to use the existing YAML alone.

The additional files can contain internal paths, route names and case descriptions. The user accepted this for the selected local export. It needs no new hosts, credentials or model calls.

The user also approved the additional sentence in REQ-014 about intermediate steps, branches and joins. Showing the saved citations can make diagrams larger and disclose more internal paths to their recipients. The user chose this over keeping only the compact trace. The export uses existing evidence without additional analysis.
