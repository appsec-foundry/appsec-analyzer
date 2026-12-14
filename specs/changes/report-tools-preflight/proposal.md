---
reason: A run without Pandoc spent its model budget and then ended without the HTML report, which is the default and the report the completion message names first. A warning at the start was easy to miss in CI and background runs. The user asked that the run stop before any model call instead, unless the HTML report is switched off.
affected_ids: [REQ-014]
compatibility: Breaking for runs without Pandoc, or with --pdf and without WeasyPrint. They now exit before any model call instead of finishing with Markdown and YAML only; add --no-html or drop --pdf to keep the old result. Saved results, export, and the container image (which contains Pandoc and offers no PDF) are unchanged.
verification: tests/test_public_assessment_operations.py::test_assess_stops_before_the_run_when_a_report_tool_is_missing covers a missing and a broken Pandoc, --no-html, --pdf without WeasyPrint, and both reports off. No model calls.
---

# Stop before the run when a report tool is missing

The user asked that `assess` always write the HTML report and stop at the start when Pandoc is missing, unless they switch the report off. Before, the run warned and continued, and the HTML report was missing at the end.

## Changed outcome

REQ-014 now says that a run stops before any model call when a tool for a report it will write is missing, and says how to install the tool or leave the report out. The acceptance contract names the HTML and PDF tools, treats a tool that is found but does not start as missing, and applies the check to a resumed run. A conversion that fails after the check still keeps the Markdown report.

## Risks and decisions

- Automation without Pandoc fails after the update until it adds `--no-html`. The user accepted this as intended; the changelog names it.
- `--pdf` without WeasyPrint now stops the run as well. The user agreed, because `--pdf` is an explicit request.
- `--resume` stops too, even though most of the budget may be spent. The user agreed: the remaining phases also cost money, `--resume --no-html` works, and the message points to `export` to create the report later without model calls.
- The controller keeps its late fallback, so a Pandoc that disappears during a run still leaves the Markdown report and the `export` command.
- Replacing Pandoc with a Python converter, so the HTML report needs no system program, was discussed as a later, separate change.
