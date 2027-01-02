# Parts mirrored from AppSec Analyzer

The rules for these parts are in [AGENTS.md](../../AGENTS.md#relation-to-appsec-analyzer). Paths in the first column are relative to `verifier/`, those in the second to the repository root.

| Verifier | AppSec Analyzer (reference) |
| --- | --- |
| `loader.py`, `schemas/assessment.schema.yaml` (only the fields read) | `schemas/threat-model.output.schema.yaml`, published as `appsec-assessment.yaml` |
| `matchkey.py` | `_match_key` and `_CWE_FAMILIES` in `scripts/model/build_threat_model_yaml.py` (`MATCH_KEY_VERSION` 2) |
| `data/model-catalog.yaml` | `data/model-catalog.yaml`: same models and prices |
| `agent/host_codex_cli.py`, `agent/host_copilot_cli.py` | `appsec_analyzer/codex_cli.py`, `appsec_analyzer/copilot_cli.py`: same flags, versions and environment |
| `agent/host_claude.py` | `scripts/runtime/analyst_host.py`; the Verifier is stricter and stays so |
| `--profile` selection, cost limit and cost display in `cli.py` | `appsec_analyzer/cli.py` |
| `term_style.py`, `progress.py` | `scripts/renderers/term_style.py`, `appsec_analyzer/assessment/console.py` |
| `invocation.py` | `CALLED_AS` in `appsec_analyzer/verify.py` |
| `readiness.py`, the JSON of `check` (VER-091) | `_missing_parts` in `appsec_analyzer/verify.py` reads `kind`, and `name`, `ready` and `detail` of each part |
| the closing summary in `cli.py` | `_print_completion` in `scripts/orchestrator/orchestration_controller.py`: same order and value column |
| `budget_prompt.py` | `scripts/runtime/interactive_budget.py` |
| `scripts/check_release_meta.py` | the file of the same name; both programs are released with one version and one tag ([release runbook](../../../docs/releasing.md)) |
| `run_dirs.py` | `data_base` and `_slug` in `scripts/shared/assessment_location.py`: same platform data directories and name rule |
| `Dockerfile`, `container/`, `docs/container.md` | `Dockerfile`, `container/`, `docs/container.md`: same base image, Claude CLI pin and hardening |
| `export`, `schemas/analyzer-annotations.schema.yaml` (VER-021) | no reader yet |
| `verify/report.py` `annotate_assessment`, `schemas/annotated-assessment.schema.yaml` (VER-027) | `threats[]` and the root of `schemas/threat-model.output.schema.yaml` must keep accepting additional fields; `threats[].verification` is the Analyzer's |
| `verify/annotated_report.py` (VER-038) | one `<a id="t-…"></a>` line per finding from `scripts/renderers/compose_threat_model.py`, the column `Code check` of its overview of findings (`_OVERVIEW_HEAD`), the line of labels under the title from `_run_labels` there; in `appsec-assessment.html` from `scripts/exporters/export_html.py` the same anchors, each before its finding's `<section class="card …">` or folded `<details class="card …">`, the labels as a paragraph of `<code>`, the contents in `<nav>`, and its content security policy (images only as `data:`) |
| `verify/report.py` severity colours and the link to a finding in the Analyzer's report (VER-020) | `BADGES` in `scripts/renderers/compact_tables.py`, `display_id` in `scripts/_severity_rollup.py` (T-NNN shown as F-NNN), the `<a id="t-…"></a>` anchor per finding |
| `static_evidence.py` (VER-081) | `is_confirmed` in `scripts/shared/_finding_state.py` and `_exploitation_card` in `scripts/renderers/compose_threat_model.py`: which finding is "confirmed by static analysis" |
| `verify/rating.py` (VER-039) | the levels of `threats[].likelihood`, `impact`, `risk` and `effective_severity` |
