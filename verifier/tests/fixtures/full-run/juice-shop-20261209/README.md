# Full Juice Shop run from December 9, 2026

A complete standard-depth assessment of OWASP Juice Shop with AppSec Analyzer 0.1.1.dev0, followed by a dynamic check of the findings with AppSec Verifier 0.1.0a1 (`8e407b4e`) against a local Docker instance. The analyzed Juice Shop commit is `9fdb1f8f`.

This directory holds only the files needed for tests and offline analysis: the final report as YAML, run state, issues, and the logs of both tools. Reports in HTML and Markdown, figures, job files, host events, and HAR evidence were left out. The complete run is not part of the repository.

| File | Content |
| --- | --- |
| `run.json` | Run settings: repository, depth, budget, target URL, test accounts. |
| `target.log` | Output of the Juice Shop container. |
| `assessment/appsec-assessment.yaml` | Final Analyzer report, 123 findings. |
| `assessment/.assessment-state.json`, `.run-issues.json` | Run state and recorded run issues. |
| `assessment/console.log` | Analyzer console output. |
| `verification/verification.yaml` | Verifier results, 66 tested or skipped findings. |
| `verification/agent-log.jsonl`, `console.log` | Verifier steps and console output. |
| `verification/failed-findings.json` | Findings the Verifier could not process. |
| `analyzer-verification.json` | Verifier verdicts per Analyzer finding. |

Changes compared with the original run:

- The absolute run directory is replaced with `<run-dir>`.
- The password of an account the Verifier created on the throwaway container is replaced with `[redacted]`.

`assessment/appsec-assessment.yaml` is unchanged. Its SHA-256 still matches `source_assessment_sha256` in the Verifier files, and `tests/test_full_run_fixture.py` checks that. Do not edit or replace the files; add a newer run as a separate directory.

The same files are in the AppSec Analyzer repository under `tests/fixtures/full-run/juice-shop-20261209/`. Here the test also reads the report with the Verifier's loader and checks that the match keys of the recorded verdicts equal the current ones. The Verifier results come from `8e407b4e` and do not show the behavior of later Verifier versions. The analyses `docs/internal/analysis/inconclusive-causes-juice-2026-12-09.md` and `inconclusive-findings-2026-12-10.md` used this assessment for further runs whose output is not included.
