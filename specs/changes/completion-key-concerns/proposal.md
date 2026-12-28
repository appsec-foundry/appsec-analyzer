---
reason: The closing summary of an assessment shows the verdict level and counts, but not what was found. Users have to open the report to learn its main concerns, although the saved model already holds them.
affected_ids: [REQ-055]
compatibility: The closing summary gains up to six entries below the verdict, so scripts that read its lines see additional ones. Saved results, exports, model use, costs, data sent to models or other hosts, and credentials do not change.
verification: Tests in tests/test_summarize_threat_model.py and tests/test_multi_repo_assessment.py compare text and finding IDs with the recorded Juice Shop run and cover more than five concerns, a model without a verdict, control characters and wrapped lines. No live run was made.
---

# Key concerns in the closing summary

When an assessment completes, the terminal names up to five main security concerns from the report, each with its finding IDs.

## Decisions

The user approved the requirement wording on 2026-12-22.

- **The verdict's concerns, not the five highest-rated findings.** They group related findings, state the consequence and match the report. They have no fixed severity order, so the row is called `Key concerns` and not a top five.
- **Whole sentences, not titles.** Only the sentence says who can exploit a weakness and to what effect.
- **Further concerns are counted.** A verdict can hold up to eight. The summary names how many it leaves out.

## Risks raised

- **Weaknesses in logs.** The summary names concrete weaknesses, which then also appear in `console.log` and in CI logs that may have more readers than the report. Showing only titles was the sparser variant. The security assessment guide points this out.
- **Model text on the terminal.** The sentences come from a model that read repository content. Only printable characters are shown.
- **Longer output.** The summary grows by about ten lines at 100 columns.
