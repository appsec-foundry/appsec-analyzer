# Handover: verify findings in the code (2026-12-23)

Work on REQ-056 and the "Code check" result, on branch `claude/gallant-cannon-lpt5rw`, which contains `claude/wonderful-knuth-ubqt23` and `dev` up to pull request 112. There is no pull request. Read this first, then [the proposal](../../../specs/changes/verify-findings-in-code/proposal.md), which holds the decisions and the reasons.

## What the maintainer wants

The report said "not confirmed" almost everywhere. Findings should be verified from the source where that is possible, without a separate phase if one makes no sense, and the report should show the result clearly.

## State

| Commit | Content |
| --- | --- |
| `d4466b76` | The evidence review decides the result; the report shows one "Code check" per finding. |
| `857bd925` | The second round takes five findings per job, may read the analyzed files of the same repository, and gets missing source up front. |
| The commit that adds this file | The two errors of the second run, see below. |

## Measured runs

All runs: Juice Shop at commit `2ce4a9b3`, standard depth, workflow `scan-suite.yml` in `matthiasrohr/appsec-analyzer-test`, budget USD 30. The results are under `results/juice-shop/standard/` on `main` there.

| | `20261223-113350` (dev `b2b974ef`) | `20261223-140921` (`d4466b76`) | `20261223-161055` (`857bd925`) |
| --- | --- | --- | --- |
| Verified | 2 | 11 | 17 |
| Verified with a condition | 39 | 40 | 39 |
| Weakness only | 76 | 49 | 47 |
| Not decided | 7 | 25 | 14 |
| Contradicted | 5 | 5 | 9 |
| Settled by the second round | 12 of 24 | 26 of 115 | 49 of 112 |
| Open over source nobody read | not counted | 46 | 24 |
| Cost in USD | 20.76 | 23.14 | 22.93 |

The first column is recalculated with the later rules. Each state has one run, so part of the difference can be chance. All verified findings of the second and third column and all contradicted findings of the third were compared with the source and hold. The last commit has not been measured with a model.

## The two errors of the third run

- **A need the application supplies itself.** T-040 (passkey overwrite, `routes/passkey.ts:142`) became "weakness only" because the attacker needs the victim's credential ID. `POST /rest/passkey/login-options` returns it without a login. T-026 (public signing key) and T-119 (own registration) have the same cause. The second round now looks again at findings whose path is complete except for such a need (`_open_question`, `_needs_first`); dropping the need requires a new citation (`validate_evidence_follow_up`).
- **General proxy conditions.** T-048, T-079, T-117, T-128 and T-141 depended only on a proxy that might exist, which REQ-008 excludes. `_general_condition` in `scripts/model/merge_threats.py` drops these. The first version matched single words and also dropped a named gateway, a payment gateway, and "Route registration and any auth or proxy in front are not shown" (T-030 of the first run). It now drops only a reason that says nothing else. Against the saved results of all three runs it removes only general ones and keeps, for example, a proxy that overwrites `X-Forwarded-For`; one general reason in other words stays (T-122 of the second run).

## Known weaknesses, not worked on

- Frontend XSS findings often stay open because the server code behind the page is not read, although the second round may read it (T-030, T-031, T-032, T-085, T-087, T-088). The preload follows imports and names, and nothing connects a page to its server route.
- Findings of the same weakness can still differ: T-002 and T-030, T-086 and T-087. `same_place` helps only if the first round decided one of them.
- Some verified findings describe the same weakness twice (T-055 and T-073, T-092 and T-132).

## Checks

Before the last small cleanup (an unused parameter of `path_gaps`), the affected tests gave 6360 passed, 9 failed and 5 skipped, and `test_code_proof.py` with `test_evidence_follow_up.py` gave 111 passed. After it, the tests around that function gave 465 passed and one of the same nine failed. `make check-specs` and ruff are clean. Not run: the complete test suite and the complete runs of the controller fixture.

Known failures that also occur without this work: the nine tests (checked at `b2b974e`) in `test_console_cost_display.py`, `test_finding_state.py` and `test_multi_repo_assessment.py`, 34 in `test_run_tests.py`, and the packaging tests that stop at `install_layout` in the cloud container, which also makes `make check-analyzer` fail there.

Feature branches publish no HTML report. The report is only in the workflow artifact, which the cloud session's network does not reach. To look at the presentation, render the saved YAML locally.

## Next steps

1. Ask the maintainer whether to open a pull request to `dev`. `dev` has moved on since the branch started (pull request 112 changes the report's tables).
2. Offer work on the known weaknesses, frontend XSS first.
3. Still undecided by the maintainer: whether an injection finding that only an abuse case reported and the review contradicts should enter the register.
4. A further model run needs the maintainer's approval and a cost limit. The earlier approvals covered one run each.
