# Assessment workflow runner

This copyable Python example connects an AppSec Analyzer assessment to an interactive Claude review. Use Python 3.12 or later on Linux or macOS with an installed `appsec-analyzer` command. Sign in to Claude Code before starting a review.

## Start a run

From this directory, pass a test name and a local checkout or Git URL. The workflow uses the Claude profile, quick depth and a USD 8 assessment budget by default. Change the defaults and enabled steps in [`workflow.py`](workflow.py).

```sh
python3 workflow.py service-api \
  --repo https://git.example.org/team/service-api.git \
  --base-url https://staging.example.org \
  --step assess --step review
```

The example URL identifies a placeholder repository. Use your own repository URL or checkout. Repeat `--repo` to assess several sources together. Use `--depth` or `--budget` to override the defaults. `--base-url` is optional and appears as a reference in the terminal.

Omit `--step` to choose steps from the terminal menu. Repeat `--step` to choose the execution order. Each model-backed step asks for confirmation before launching. The assessment shows its own live progress and handles its own budget prompts. Your Claude review account and usage limits apply to the review session. [Review an assessment with AI](../../docs/security-assessment.md#review-an-assessment-with-ai)

## Open a saved run

The wrapper prints the run directory and the assessment output directory at startup. It groups runs under `~/assessments/<test-name>/` and creates a separate directory for each run. You can change that base directory with `--output-root`.

Copy the printed **Run directory** into `--run`. Select `assess` to continue an interrupted run with its saved settings. The Analyzer decides whether the earlier work can be reused. Use the same `--run` with `--step review` to open a verified report. If the run failed, read the Analyzer's message before continuing. The example prints the path to `console.log` when the Analyzer wrote it. [Assessment output and continuation](../../docs/security-assessment.md#output-and-continuation)

```sh
python3 workflow.py service-api --run /path/to/saved-run --step assess
python3 workflow.py service-api --run /path/to/saved-run --step review
```

In the Claude review, run the skill displayed by the wrapper. Set `REVIEW_SKILL` in `workflow.py` to a skill available in your Claude configuration. For example, enter `/ticket-entwuerfe` to start your company's ticket workflow with the assessment already open.

## Verify the example offline

From this directory, run `python3 -m unittest test_workflow`. The tests use a local Analyzer substitute to check the workflow and its recovery paths.
