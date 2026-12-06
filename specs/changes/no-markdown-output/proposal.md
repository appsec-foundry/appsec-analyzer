---
reason: HTML is now the report people read. Users who pass a result folder on want only the HTML report and the YAML model in it, without the Markdown report and its figure files.
affected_ids: [REQ-014]
compatibility: Runs without --no-markdown publish the same files as before. A result saved with --no-markdown has no Markdown report, so export cannot create Markdown, HTML, or PDF from it later, and review gives the assistant only the YAML model. The option is not part of the run's settings, so it changes neither resume nor job identities. Saved results keep their recorded hashes, and their validation is unchanged.
verification: make check-specs BASE=c2f8c63e and the tests that read the changed specification files; the CLI tests in tests/test_public_assessment_operations.py for forwarding --no-markdown and refusing it with --no-html; the publication tests in tests/test_multi_repo_assessment.py for a result without Markdown, its --slug copies, and the kept Markdown report when the HTML report is missing; the export and review tests for a saved result without Markdown. No live assessment runs for this change.
---

# Leave out the Markdown report

On 2026-12-06 the user approved this addition to REQ-014: "Users can leave out the Markdown file for a run when the HTML report is written." The HTML report has been the default report for reading since the finding cards; the Markdown report stays the default and the source the HTML and PDF reports are converted from.

The approved acceptance points are in the acceptance contract:

- `assess --no-markdown` publishes the HTML report and the YAML model without `appsec-assessment.md`, also without its `--slug` copies.
- When the HTML report cannot be written, for example without Pandoc, the run keeps the Markdown report and says why.
- `--no-markdown` together with `--no-html` is refused before the run starts, without model calls.
- `review` works on such a result through the YAML model. `export` still writes SARIF and the other YAML-derived formats and says that Markdown, HTML, and PDF need the Markdown report.
- Adding or dropping the option on `--resume` loses no accepted analysis steps.

The user decided:

- PDF stays a purely optional export. With `--pdf` in the same run, the PDF is still converted from the Markdown report before it is left out.
- The combination with `--no-html` is refused, so every run keeps a readable report. Allowing YAML-only results for CI was offered as the alternative.
- Markdown stays the default; the option only leaves it out for one run. The user asked for an honest assessment first and was told that the gain is one file fewer in the folder.
- The figure files that only the Markdown report links to are left out with it, because the HTML report embeds them and the user asked for only HTML and YAML.

The user was shown these side effects before approving:

- A result without the Markdown report cannot be exported to HTML or PDF later. A new HTML report then needs a new assessment and its model cost.
- `review` gives the assistant only the YAML model, which holds every result but not the report prose.
- No change to model cost, to data sent to models or other hosts, or to credential use. Runs without the option publish the same files as before.
