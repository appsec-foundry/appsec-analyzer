---
reason: The YAML model of an assessment is large, about 1 MB for the Juice Shop standard run, and has about 20 sections whose IDs refer to each other through fields that nothing explains. People and coding assistants that open a result folder without the review launcher read the whole file or guess how findings, mitigations, weaknesses and abuse cases relate. The reading rules exist only in the review skill.
affected_ids: [REQ-055]
compatibility: New results contain one more file, README.md, recorded with its hash like the other result files. Tools that list or count result files see it, and golden fixtures gain it. Saved results without the guide keep opening in review and export. Model use, costs, data sent to models or other hosts, and credentials do not change.
verification: Not implemented yet. The acceptance section lists the intended and negative cases; check_specs validates the catalog, binding and acceptance section.
---

# Reading guide for assessment results

Each assessment result gets a short README.md that lists its files, summarizes what was found and checked, and shows how findings, fixes and abuse cases relate. A YAML block at its top lets a coding assistant read counts, statuses and coverage gaps without opening the model.

The draft was built from the recorded Juice Shop run in `tests/fixtures/full-run/juice-shop-20261209/`. With the three overview tables it has about 260 lines.

## Decisions

The user approved the requirement wording on 2026-12-19.

- **New requirement instead of a sentence in REQ-014.** REQ-014 covers formats and exports and already holds several promises. Finding one's way in a result is a separate user outcome.
- **Always written.** The user asked for the guide on every run, without an option to leave it out.
- **Generated, not written by a model.** The guide uses a fixed template, counts and statuses from the saved model, and the titles of the listed entries. A model would add cost, make the guide unrepeatable and untestable against the model, and let repository text shape the file an assistant reads first.
- **Titles included.** The user asked for findings, mitigations and abuse cases with their titles. The same titles already appear in the Markdown and HTML reports.
- **Severity as in the report.** The guide shows the severity the report shows (`risk`). The review query helper reads `effective_severity` first and can differ for findings raised by attack chains; that is a separate defect.
- **Link to the Analyzer.** The guide names the Analyzer version and its source repository. Only release versions link to a release tag and its output schema, because development versions have no tag.

## Risks raised

- **Analysis text in the first file an assistant reads.** Titles come from model output based on the analyzed code. One-line titles with escaped control characters and an explicit note that they are data limit this risk without removing it. The simpler variant without overview tables would contain no such text, but an assistant would then have to take every list from the YAML file.
- **Large results.** Several hundred findings could make the tables long. Each table therefore stops at 100 rows and points to the YAML file for the rest.
- **Drift from the schema.** Field paths in the guide could go stale when the schema changes. A packaged mapping and a test against the output schema catch that.
- **Resume.** The guide is written with the other result files and changes no analysis job. Whether recording one more result file affects `--resume` of earlier runs is still to be confirmed before implementation.
