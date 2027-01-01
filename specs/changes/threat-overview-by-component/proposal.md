---
reason: The Management Summary explained the threats with a table and a dense architecture figure. A reader could not see at a glance which component has which main problem and how to fix it.
affected_ids: [REQ-012]
compatibility: The REQ-012 outcome grows by the section Threat Overview after the Verdict, with the files `appsec-assessment.figure-threats.svg` and `appsec-assessment.figure-threats-dark.svg`. Figure 1, or Figures 1a and 1b, move from Security Posture & Top Threats to the start of chapter 2; their file names and the anchor `#figure-1b` stay. The Top Threats table, Figure 2, all counts, YAML and SARIF are unchanged. Saved reports stay as they are until they are rendered again. No model call is added.
verification: '`tests/test_threat_overview.py` covers the selection with more and fewer than five types, Critical and High findings outside every type, findings without a component, long and hostile texts, large systems, repeated rendering, the table that replaces a failed figure, a report without Critical or High findings, and the place and counts in the composed report. The report anatomy and golden tests cover the order of the sections.'
---

# Show the main threats by component with their fixes

The user approved this wording on 2027-01-01 as an addition to REQ-012: "A threat overview near the start of the report shows, by component, the main types of threat and how to fix them. Every type with a critical finding is shown; types with high findings are added up to a total of five. Each type states how many critical and high findings it covers. The counts match the rest of the report. Types that are not shown are listed below it with their number."

The user also approved the place directly after the Verdict and the move of the detailed architecture figure to chapter 2.

The sentences that REQ-012 already had about "the threat overview" describe the Top Threats table and the figures that share its numbers. They stay valid. The acceptance contract uses the names Top Threats table and Threat Overview to tell the two apart.

## Raised effects and the user's decisions

- At first at most five types were planned. The user asked that Critical findings always appear, so the number of types with a Critical finding has no limit and the figure can grow.
- The overview repeats part of the Top Threats table. The table stays, because it links every finding, which an embedded SVG cannot do.
- The short texts for the figure come from the existing titles of findings and measures. Texts written by a model for the figure were left out because they would add cost.

## Choices made during implementation

- Figure 1b moves together with Figure 1a. The two are halves of one view and refer to each other.
- Critical and High findings that belong to no threat form the type "Other findings", so that the counts add up.
- A figure that fails its self-check is replaced by a table, because a flaw in the presentation must not stop a finished assessment (REQ-021).
