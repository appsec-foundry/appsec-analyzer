# Assessment workflow runner

This copyable Python example connects an AppSec Analyzer assessment to an interactive Claude review. Use Python 3.12 or later on Linux or macOS with an installed `appsec-analyzer` command. Sign in to Claude Code before starting a review.

## Start a run

Run `python3 workflow.py` without arguments for an overview. It explains both call forms and each step's model use, gives example calls, and lists your five latest runs as commands to copy. `--help` shows the same overview without the runs.

From this directory, pass a test name and a local checkout or Git URL. The workflow uses the Claude profile, quick depth and a USD 8 assessment budget by default. Change the defaults and enabled steps in [`workflow.py`](workflow.py).

```sh
python3 workflow.py service-api \
  --repo https://git.example.org/team/service-api.git \
  --base-url https://staging.example.org \
  --step assess --step review
```

The example URL identifies a placeholder repository. Use your own repository URL or checkout. Repeat `--repo` to assess several sources together. Use `--depth` or `--budget` to override the defaults. `--base-url` names the running application. The `verify` step tests the findings there, and the review shows the URL as a reference.

Omit `--step` to choose steps from the terminal menu. Repeat `--step` to choose the execution order. Each model-backed step asks for confirmation before launching. The assessment shows its own live progress and handles its own budget prompts. Your Claude review account and usage limits apply to the review session. [Review an assessment with AI](../../docs/security-assessment.md#review-an-assessment-with-ai)

## Assess, verify and review in one call

The `verify` step tests the published findings in the running application with [AppSec Verifier](https://github.com/appsec-foundry/appsec-verifier). It needs an installed `appsec-verifier` command and `--base-url`. This call assesses OWASP Juice Shop, tests the findings in a local container, and opens the review with the results:

```sh
python3 workflow.py juice-shop \
  --repo https://github.com/juice-shop/juice-shop.git \
  --depth standard --budget 20 \
  --base-url http://localhost:3000 \
  --start-target "docker run --rm --init -p 127.0.0.1:3000:3000 bkimminich/juice-shop" \
  --account jim@juice-sh.op --account bender@juice-sh.op \
  --step assess --step verify --step review
```

With `--start-target`, the step runs that command when nothing answers at `--base-url` yet, waits up to five minutes for an answer, and stops the application after the Verifier. The command runs without a shell, and its output goes to `target.log` in the run directory. If the application already answers, the step uses it and starts nothing. For a Docker container, keep `--rm --init` so the container stops and is removed with its command. Pull the image beforehand if the download takes longer than five minutes.

`--account` names a test account for access-control tests. The Verifier asks for its password without showing it, or reads it from the variable in `USER=VARIABLE`. The workflow never sees the password. Juice Shop lists the passwords of its customers in `data/static/users.yml`. `--source` with a local checkout lets the Verifier read the code to plan its tests.

The Verifier lists the findings it can test and asks before it starts. It sends only reading requests to the host and port of `--base-url` and asks before a write request or larger model costs. It writes its report to `verification/` in the run directory, including `verification.html` and an annotated copy of the assessment report. The step then exports and imports the results, so the review in the same call receives them. Run `--run RUN_DIRECTORY --step verify` again to continue an interrupted verification. Findings that already have a verdict keep it.

`--base-url`, `--start-target`, `--account` and `--source` are saved with a new run and cannot be changed for a saved run.

Add `--yes` to run the selected steps without the workflow's questions. The Verifier then starts without questions as well: it sends only reading requests and keeps its default limits. It cannot ask for passwords then, so give each account as `USER=VARIABLE` and set the variables before the call. The Analyzer still asks how to go on when you continue an unfinished assessment.

## Open a saved run

The wrapper prints the run directory and the assessment output directory at startup. It groups runs under `~/assessments/<test-name>/` and creates a separate directory for each run. You can change that base directory with `--output-root`. The overview lists only runs under the default base directory.

Pass the printed **Run directory** to `--run`, or copy a command from the overview. Select `assess` to continue an interrupted run with its saved settings. The Analyzer decides whether the earlier work can be reused. Use the same `--run` with `--step review` to open a verified report. If the run failed, read the Analyzer's message before continuing. The example prints the path to `console.log` when the Analyzer wrote it. [Assessment output and continuation](../../docs/security-assessment.md#output-and-continuation)

```sh
python3 workflow.py service-api --run /path/to/saved-run --step assess
python3 workflow.py service-api --run /path/to/saved-run --step review
```

In the Claude review, run the skill displayed by the wrapper. Set `REVIEW_SKILL` in `workflow.py` to a skill available in your Claude configuration. For example, enter `/ticket-entwuerfe` to start your company's ticket workflow with the assessment already open.

## Use an existing Verifier report in review

If you already have a Verifier annotations JSON export for this assessment, open its saved run with `--run` and add the import step before the review. A new run cannot use an existing export, because it publishes a model with a new checksum. The workflow reads the export before any step starts and stops at once if the file is missing or not valid JSON.

```sh
python3 workflow.py service-api --run /path/to/saved-run \
  --verification-report /path/to/analyzer-verification.json \
  --step verifier-report --step review
```

The import checks the checksum against the published assessment model and resolves each annotation to an Analyzer finding ID. It creates a private `review-evidence-*.json` file alongside the assessment directory. This file contains finding IDs, verdicts, target origin, environment and build match when available. It keeps older retained verdicts marked separately. The import reads local files and uses the Analyzer's saved-result commands.

The workflow prints the context file's path before opening Claude. Give that path to your ticket skill in the review. Configure the skill to read the JSON as evidence alongside the saved assessment and preserve the verdict and tested build for each finding. A finding without an annotation has no imported verification result.

To review without Verifier results, leave out `--verification-report` and `--step verifier-report`. The workflow uses report context only when that report is imported in the current invocation. If the import fails, a sequence stops at the import step. In the interactive menu you can choose to review without the report.

## Verify the example offline

From this directory, run `python3 -m unittest test_workflow`. The tests use a local Analyzer substitute to check the workflow and its recovery paths.
