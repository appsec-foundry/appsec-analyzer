---
reason: The default HTML report depended on Pandoc, a program pip cannot install, and its output could change with the installed Pandoc version. The user asked to convert the report in Python with markdown-it-py, keep syntax colours with Pygments, and stop when a report image is missing.
affected_ids: [REQ-014]
compatibility: No change to REQ-014's user outcome. Runs and exports no longer need Pandoc; --pdf still needs WeasyPrint. Installations gain the Python dependencies markdown-it-py, mdit-py-plugins and Pygments. The page structure, heading anchors and text match the Pandoc output for the golden reports; table rows lose Pandoc's odd/even classes, which no stylesheet uses. Bare URLs in prose are no longer turned into links. A report image that is missing, remote or of an unsupported type now stops the conversion instead of leaving a broken image; assess still keeps the Markdown report and names the export command.
verification: tests/test_export_html.py, tests/test_export_pdf.py, tests/test_public_export_cli.py, tests/test_report_markup.py and the parity test against the Juice Shop golden report pass without Pandoc installed. No model calls.
---

# Convert the HTML report without Pandoc

The user asked to replace Pandoc with markdown-it-py after a prototype showed identical structure and text for the golden reports. Decision RE-1 records the technical choice.

## Changed acceptance detail

The REQ-014 acceptance section no longer describes a tool check for the HTML report, because the report needs no program outside Analyzer. The PDF check from report-tools-preflight stays. A new sentence states that a missing, remote or unsupported report image stops the conversion.

## Risks and decisions

- Syntax colours: the user chose to keep them with Pygments, as a required dependency, so every installation writes the same page.
- Missing images: the user chose to stop the conversion. A report without one of its figures looks complete but is not.
- Export check: the check now reads the tokens of the parser that writes the page, so the check and the page cannot disagree. It still refuses links the page would drop, such as `javascript:`, so such a report is rejected rather than passed silently.
- Bare URLs stay text. The golden reports do not rely on them, and automatic linking turned names such as `req.user.id` into links.
- The container image no longer installs Pandoc.
