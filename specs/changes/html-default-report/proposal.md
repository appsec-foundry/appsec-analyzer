---
reason: The finding cards approved for REQ-012 need coloured code lines, folding, and navigation that only HTML can show. The Markdown report of a standard Juice Shop assessment has 9,727 lines and is hard to read on screen.
affected_ids: [REQ-014]
compatibility: assess writes an additional HTML file by default. Runs without the HTML tool still complete with Markdown and YAML and a hint. Markdown and YAML stay complete for the review handoff, incremental runs, and other tools, and existing --html calls keep working.
verification: make check-specs BASE=7163551c and the tests that read the changed specification files. The implementation needs intended and negative cases for a missing HTML tool, the opt-out, equal finding and fix counts in HTML and Markdown, and an HTML file that requests nothing from other hosts.
---

# Write the HTML report by default

On 2026-12-05 the user approved this REQ-014 wording: "Results come as an HTML report for reading, in Markdown, and in structured YAML, with optional PDF, SARIF, Threat Dragon, and penetration-test task exports." It replaces "Results come in Markdown and structured YAML, with optional HTML, PDF, SARIF, Threat Dragon, and penetration-test task exports."

The user asked whether Markdown could be dropped. It stays, because REQ-014 already promised it, the review handoff gives the assistant the Markdown and YAML reports, incremental runs reuse sections of the previous Markdown report, and Markdown needs no extra tool. HTML becomes the format people read.

The approved acceptance points are in the acceptance contract: HTML by default with the completion message naming it first, an opt-out per run, completion without the HTML tool, the same findings, fixes, and counts as Markdown, and one file that requests nothing from other hosts.

The user was shown these risks before approving:

- The HTML export needs Pandoc. The container image contains it; local installations often do not. Without it, a run writes Markdown and YAML with a hint and does not fail.
- Runs without --html gain an additional file. Existing scripts and saved results keep working.
- Model and repository text in the HTML report stays text, including the new code blocks, as the REQ-012 contract requires.
- A simpler variant kept HTML optional with the new card design only behind --html; most users would then keep reading Markdown.

Design note: Markdown stays the single source, and the HTML export turns its diff blocks into coloured code lines. A separate HTML renderer from the YAML would be cleaner but much larger and is deferred. This change records the requirement only; the REQ-014 binding keeps its partial coverage until the implementation adds guards.
