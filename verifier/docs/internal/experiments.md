# Measuring a change

How to measure a change to the Verifier on the few findings it concerns, instead of a full scan, and how to keep or discard it. Results go to [improvement-log.md](improvement-log.md); this file holds only the procedure.

## Before the run

- Read the improvement log first. If a published run already answers the question, use it and start nothing.
- A run contacts a real target and costs model calls, so it needs the maintainer's explicit go with a cost or time limit (see `AGENTS.md`). Propose the exact command, the findings and an estimate, then wait. A request to fix or test a change is no go for a run.
- Build the change first: the tests it affects, `ruff check .`, a pull request with green CI. Do not merge it to measure it.

## Choosing the findings

- Measure against one recorded assessment, never against a new one: the Analyzer numbers findings differently in every run, and a full assessment varies by more than one fix reaches. The reference is the assessment of run `20261220-120639_dev_125e6e13` in appsec-analyzer-test, `results/juice-shop/standard/20261220-120639_dev_125e6e13/`, with its full verification beside it (100 minutes, USD 17.52).
- Select the findings the change concerns by file, line and CWE in that assessment, and add one or two findings of the same class that the reference confirmed, as controls. Name the selection and why each finding is in it.
- Estimate from earlier selective runs: two findings took 3 minutes and USD 0.53 (workflow run 50670982639). A finding takes about 100 s and USD 0.30 on average; a finding that stagnates can use its whole allowance.

## Starting the run

The workflow `scan-suite.yml` in matthiasrohr/appsec-analyzer-test verifies the reference assessment again with only the selected findings. With `verifier` it takes the Verifier from the pull request's branch, so the change is measured before its merge:

```sh
gh workflow run scan-suite.yml -f app=juice-shop -f action=verify -f browser=true -f verify_minutes=20 -f verify_findings=T-068 -f verifier=claude/x
```

`gh workflow run` may be refused in a cloud session; the same dispatch goes through the REST API with `gh api -X POST repos/matthiasrohr/appsec-analyzer-test/actions/workflows/scan-suite.yml/dispatches -f ref=main -f 'inputs[app]=…' -f 'inputs[action]=verify' -f 'inputs[browser]=true' …`. `verify_category` selects a class instead of numbers. `browser` runs the proof browser, which XSS confirmations need. The result goes to `verify-<time of the run>/` beside the full verification and does not replace it; the manifest names the selection and the Verifier's branch and commit. The job log shows each refused step with its rule and the agent's reason. Do not wait in a loop for the run: schedule one check after the estimated time.

## Reading the result

- First ask whether the change took effect: is the request now derived, sent, or the proof now checked as intended? The console log `console-verification-*.log` with its reasoning lines and, where the run wrote it, `verification-*.analysis.txt` answer this; the verdict comes second.
- Compare each selected finding with its result in the reference run: verdict, rationale, refused steps, cost and time.
- One run shows whether a change works on its findings, not whether it raises the confirmation rate. Verdicts flip between runs without a change (see the improvement log), so a single flipped verdict is no proof either way.

## Keeping or discarding

- Keep: the maintainer merges the pull request. Add the measurement to the improvement log with the workflow run, the result path, cost and time.
- Discard: when the change did not take effect or made the findings worse, close the pull request unmerged, or revert it if it was merged, and record in the improvement log what was measured and why it was dropped, so no later session tries it again. A measured failure is a result, not something to delete.
