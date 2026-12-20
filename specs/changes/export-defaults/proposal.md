---
reason: Users want a readable report and structured data by default and a short way to add diagrams and PDF.
affected_ids: [REQ-014, REQ-015]
compatibility: Saved assessments and assess output stay unchanged. Scripts that expect Markdown from export must specify it.
verification: Test default and explicit CLI selections, combined and repeated switches, missing Markdown and PDF support. Run the offline Analyzer gate.
---

# Export HTML and YAML by default

The user approved HTML and YAML as the default for saved assessments and chose additive SVG, HTML and PDF switches over using only explicit format lists. An explicit list replaces the default selection. The switches add to either selection.

The default now converts the saved Markdown to HTML, so it can take longer and the normal document checks apply. Users who want the previous files can pass `--formats markdown yaml`. Without saved Markdown they can still choose YAML or SVG explicitly. PDF needs WeasyPrint. No additional model calls or credentials are required.
