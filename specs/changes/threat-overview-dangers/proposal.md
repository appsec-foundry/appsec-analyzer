---
reason: The Threat Overview listed every type of threat with its fixes. It filled most of a page, named neither the technical cause nor the most important points at a glance, and its fixes were partly general titles.
affected_ids: [REQ-012]
compatibility: The Threat Overview has no heading of its own any more and stands inside the Verdict, under the anchor `threat-overview`; the file names of the figure stay. The Top Threats table and Figure 2 move from the Management Summary to the start of chapter 3 with the same anchor, and stay in the summary of a report without that chapter. The tally of findings follows the explanations of the verdict. In new assessments, a measure for one finding carries the concrete fix of that finding as its title in the report, YAML and SARIF; IDs, priorities, findings, severities and totals are unchanged. No model call is added.
verification: '`tests/test_threat_overview.py` covers the selection, joined and raised findings, the counts per weakness, the choice and wording of the fix, file names, long and hostile texts, large systems, repeated rendering, the table that replaces a failed figure, and the places in the composed report with and without chapter 3. `tests/test_emit_general_mitigation_titles.py` covers the titles of measures. The report was also composed without a model from saved assessments of 13 applications in several languages; every finding registered as or raised to Critical appears in their overviews.'
---

# Show the most important dangers with their cause and first fix

The user asked for a small picture with the essential points instead of the list of all types, reviewed several drafts, and approved this one on 2027-01-02 with this text in place of the REQ-012 sentences about types by component: "A small overview near the start of the report shows the most important dangers for the application in words a product owner understands: what an attacker can do, in which component, which weaknesses and findings cause it, and which concrete fix to start with. It shows up to five dangers, and more if needed so that no critical finding is left out." The sentences on separate types for authentication, authorization and secrets and on matching counts stay.

## Raised effects and the user's decisions

- The overview no longer shows every type with a High finding. The number of the others stands below it, and the Top Threats table still lists the types.
- General fixes were rejected. The figure shows the fix of the finding itself, with the ID of its measure and the file, but no line number, because line numbers change with every edit and stand with the finding.
- The report named the same measure differently in 9 of 34 compared rows. The measure therefore takes over the words of its finding when it serves only that one.
- No Critical finding may be missing, including findings raised to Critical for their priority.

## Choices made during implementation

- The names of the dangers come from the verdict, which the assessment already writes. Their selection, order, counts, causes and fixes follow fixed rules, and dangers the verdict leaves out come from the fixed list of effects.
- A verdict concern whose findings are all below High does not appear in the figure, but stays in the explanations.
- A review of whole reports added what the move had left open. The introduction and the contents of chapter 3 name the Top Threats, Critical and High findings outside every type are named below that table, a danger in several components always says so, and the explanation of a raised danger names the raised finding. A finding of a check over the whole application no longer counts for a component. The closing console summary leaves the figure out.
- Reports saved before this change keep the general titles of their measures, while the figure shows the finding's own words.
