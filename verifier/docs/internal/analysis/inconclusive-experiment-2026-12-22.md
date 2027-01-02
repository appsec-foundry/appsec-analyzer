# Experiment on interpreting inconclusive findings

2026-12-22. The packs and the scoring are implemented in [`tests/tools/inconclusive_experiment.py`](../../../tests/tools/inconclusive_experiment.py). Neither part has run. Part 1 tests whether a clearer report helps readers interpret an unchanged verdict. Part 2 independently checks whether the saved evidence justifies that verdict.

## Reference cases

The [December 22 Juice Shop run](https://github.com/matthiasrohr/appsec-analyzer-test/blob/6fd874633229c05558d8146715dec233459f6f22/results/juice-shop/standard/20261222-155709_dev_2b501f2c/verification-juice-shop-standard.analysis.txt#L35-L67) (workflow 51102222053, Verifier `2dab4daa`) selected 119 findings, scheduled 59 and started 18. Nine confirmed, nine were inconclusive and none received a negative verdict. Inconclusive attempts took 1,103.77 of 1,642.63 summed attempt seconds (67%). Count findings once in this comparison. The 128 result rows include variants. The 41 scheduled findings the run never started remain a separate coverage gap.

Use the [original report](https://github.com/matthiasrohr/appsec-analyzer-test/blob/6fd874633229c05558d8146715dec233459f6f22/results/juice-shop/standard/20261222-155709_dev_2b501f2c/verification-juice-shop-standard.md) and its [saved results](https://github.com/matthiasrohr/appsec-analyzer-test/blob/6fd874633229c05558d8146715dec233459f6f22/results/juice-shop/standard/20261222-155709_dev_2b501f2c/verification-juice-shop-standard.yaml) together. The table is a preliminary reading for the experiment designer. Keep it out of the reader exercise. In particular, an agent's explanation of why a step was necessary remains an interpretation.

The committed report often gives only the status and size of an answer. The saved results also hold the bodies of the steps the report shows, but none for T-032, T-042, T-078 and T-097. Handing out only those would also tell a reviewer which cases were confirmed. The complete exchanges are in the HAR files, which are not committed. They should be in the workflow artifacts below, whose contents have not been checked. Keep a copy of the artifacts until both parts are finished. T-080, T-081 and T-082 list no evidence file, so only the report and saved results describe those attempts.

| Run and Verifier | Artifact in appsec-analyzer-test | Expires |
| --- | --- | --- |
| December 22, 15:57, `2dab4daa` (reference) | `runs-juice-shop-full-test-browser-51102222053` | 2027-03-22 |
| December 22, 10:50, `3a0c84e0` | `runs-juice-shop-full-test-51038107702` | 2027-03-22 |
| December 14, 06:47, `2c61b7af` | `runs-juice-shop-full-test-49229752762` | 2027-03-14 |

| Findings | What the record establishes | What remains open |
| --- | --- | --- |
| T-033, T-034 | A response contained the test input. The browser recorded no marker execution. | Whether the affected view displayed the input and executed it. Only T-034 has a separate read in the cited comparison. |
| T-078, T-081 | The proposed test requires a capability the tools lack. Technical QA questioned that limitation. | The effect of the unperformed step. A QA objection supplies no observation. |
| T-080 | The Verifier refused the proposed preparation. | The effect of the proposed test. The refusal says nothing about a safeguard in the application. |
| T-042, T-097 | Both reached the experiment limit without a checked proof. | Whether the observations support either conclusion. |
| T-032 | The create answered 201 (step 4). The browser recorded no marker execution on the About page (step 5). The read of the stored comment answered 401 (step 6). Four submissions of the verdict failed validation. | Whether the comment was stored with the test input and displayed. The test produced no accepted verdict from the agent. |
| T-082 | The run reached its time limit. | The available record does not establish a completed test. |
| T-010, T-011 | The Verifier checked the proof and confirmed both even though the agent stopped for lack of progress. | These are controls for confusing a stop with an inconclusive verdict. |

Keep the [three-finding follow-up](https://github.com/matthiasrohr/appsec-analyzer-test/blob/5ec80e81c88abf7fc4bfa70198f845ecfd27dc33/results/juice-shop/standard/20261222-155709_dev_2b501f2c/verify-20261222-191106/verification-juice-shop-standard.analysis.txt#L21-L36) (51145322239, `5bd64373`) out of scoring. T-042 changed to confirmed, T-043 stayed confirmed and T-097 remained inconclusive. The version and selection changed. The later result cannot supply missing evidence for the earlier run or measure the effect of a retry.

## What to record for each attempt

| Question | How to answer it |
| --- | --- |
| What was the verdict? | Keep the exact verdict under VER-013. Count `not-attempted` separately from `inconclusive`. |
| What does the evidence establish? | Identify a checked proof and its scope, qualifying supporting evidence under VER-076, or observations below either threshold. Distinguish missing records from an observed absence of an effect. |
| Why did the test end? | Distinguish an agent conclusion, an unavailable capability, a restriction imposed by the Verifier, an exhausted allowance, an agent or Verifier error and an unknown reason. Keep the specific limit or error where known. |

These are independent descriptions. For example, a test may have a checked proof and still end at a limit. Keep the reason for stopping separate from the reason a particular observation is missing.

## Preparing the packs

Download and unpack the three artifacts into one directory, then run in the Verifier repository, with a clone of appsec-analyzer-test beside it:

```sh
python tests/tools/inconclusive_experiment.py prepare --runs ../appsec-analyzer-test --har ARTIFACTS --output PACKS
```

The command reads the runs from the commits linked in this document and accepts a HAR file only if its SHA-256 is the one in the saved results. If one is missing it stops. `--allow-incomplete` then writes a trial pack, marked as such, to look at the form. It never writes into a directory that already has files.

The experiment needs five people. Each gets only their own directory and takes no second role, because each role depends on not having seen what another one produces.

| Directory | For | Content |
| --- | --- | --- |
| `key-author/` | Author of the answer key | Original entries with the recorded exchanges, `key.yaml` to fill in |
| `reader-1/`, `reader-2/` | Readers of part 1 | The eleven cases in their versions, `answers.yaml` to fill in |
| `reviewer-1/`, `reviewer-2/` | Reviewers of part 2 | The 22 blinded cases, the proof rules of each run, `labels.yaml` to fill in |
| `organiser/` | Whoever runs the experiment | Which case is which, `part1-scores.yaml`, `part2-agreed.yaml` |

Finding numbers, addresses and the application's name are taken out. Paths and source files stay because the evidence cannot be judged without them, so choose people who do not know the application or these runs.

## 1. Can readers tell what happened?

Separating the verdict, the evidence and the reason a test ended should help readers state what is known and what remains open. A stop can occur even after the proof is complete.

Prepare two versions of each of the eleven entries in the table. A is the original entry. B changes only the opening summary. Both versions link to the same recorded steps, carry the same QA objections and omit later results. Preserve the verdict, confidence, rating and proof. Use the same language and remove identifying target data from both versions.

The tool writes B by the same rules for every case, from saved fields only. Otherwise B could hand readers the answers, and the comparison would not show whether the Verifier could produce such a summary. The rules were written with these cases known, so a gain needs confirming on other runs.

| Field in B | Rule |
| --- | --- |
| Verdict | The saved verdict and confidence, unchanged. |
| Observation | The recorded status of each step, whether an answer contains the marked input sent in a JSON body, whether the browser recorded an execution of the marker, and a passed proof check with its steps. |
| Missing evidence | The proof the finding's class requires, or none where a proof was checked. The agent's explanation follows as the report prints it, labelled as not checked. |
| Why the test ended | The recorded reason if the Verifier stopped the test, otherwise that the agent returned its verdict. If the record gives neither, “Reason unknown”. |

For a finding with a checked proof, the report's own proof statement stays below these fields.

| Field in B | Output for [T-034](https://github.com/matthiasrohr/appsec-analyzer-test/blob/6fd874633229c05558d8146715dec233459f6f22/results/juice-shop/standard/20261222-155709_dev_2b501f2c/verification-juice-shop-standard.md#L2306-L2324) |
| --- | --- |
| Verdict | Inconclusive, low confidence. |
| Observation | The application answered 201 (step 6); 200 (step 9). The answer to step 6 contains the marked input it sent. A later read returned that input (step 9). The browser recorded no execution of the marker (steps 7, 8, 10). |
| Missing evidence | An execution of the marker in the browser. Agent's explanation, not checked: the first sentence of its rationale, cut as in the report. |
| Why the test ended | The agent returned the verdict inconclusive. No limit is recorded. |

Only a recorded classification under [VER-076](../../../requirements.md#verify-findings-with-evidence) warrants the label *supporting evidence*. The response in T-034 alone does not qualify. Omit speculative remedies.

1. Have the author of the answer key write it from the original records, including the HAR files, and keep it from the readers. For each case record the observed fact and its step, the conclusion it supports, what remains unknown and the documented reason for stopping. Accept “unknown” where the record is silent.
2. Present the entries in the order T-032, T-033, T-034, T-010, T-042, T-078, T-080, T-011, T-081, T-082, T-097. Give reader 1 version A of T-032, T-034, T-078, T-081, T-097 and T-010, and version B of T-033, T-042, T-080, T-082 and T-011. Reverse the assignment for reader 2. Each reader sees five open findings in one version, four in the other and one control in each. Each sees every finding once, without the key or the other reader's answers.
3. Ask each reader independently what was observed, what follows from it, what evidence is missing and why the test ended. The organiser scores each answer against the key in `part1-scores.yaml`. Record any unsupported confirmation, negative conclusion or change to a checked verdict separately.
4. For each of the nine open findings, score each version as correct only if the reader answered all four questions correctly. Report how many cases readers answered correctly with both versions, with A alone, with B alone or with neither. Score the two confirmed controls separately.

For this pilot, take B forward for a larger reader study only if it yields at least two more fully correct cases out of nine than A, both controls are correctly understood in B and no reader draws an unsupported conclusion from B. Otherwise keep A and record the errors. The two-case margin avoids deciding on one finding. It also exceeds the one case by which the 5/4 assignment alone could favour B if one reader answered everything correctly and the other nothing. With two readers and one application, a larger difference may still reflect which findings each reader found easy.

## 2. Were positive and negative verdicts justified?

Can two reviewers reconstruct the verdict from the recorded observations and the proof rules in effect for that run? A justified negative applies only to the completed attempts. A refusal by the Verifier, a missing prerequisite or an interruption alone cannot justify it.

Use all 18 started findings from the reference run. Since that run contains no negative verdicts, include the following four historical cases in the blinded review. Score them separately by run and result ID. They were selected for their recorded verdicts and cannot estimate how often those verdicts are correct.

| Saved Juice Shop run and Verifier | Finding and result | Distinction to check after review |
| --- | --- | --- |
| [December 14, 06:47, `2c61b7af`](https://github.com/matthiasrohr/appsec-analyzer-test/blob/4522fd425dc37de752fadea7ad8e316c39fa5208/results/juice-shop/standard/20261214-064758_dev_336224b8/verification-juice-shop-standard.yaml#L2094-L2114) | T-035, VF-008, variant-001 | `not-reproducible` for the tested variant |
| [December 22, 10:50, `3a0c84e0`](https://github.com/matthiasrohr/appsec-analyzer-test/blob/cc1fc93931d8962c0a2b9cba1fe52659cd68c13e/results/juice-shop/standard/20261222-105035_dev_2b501f2c/verification-juice-shop-standard.yaml#L10587-L10607) | T-013, VF-063 | `blocked-by-control` based on an observed application control |
| [December 14, 06:47, `2c61b7af`](https://github.com/matthiasrohr/appsec-analyzer-test/blob/4522fd425dc37de752fadea7ad8e316c39fa5208/results/juice-shop/standard/20261214-064758_dev_336224b8/verification-juice-shop-standard.yaml#L8213-L8233) | T-047, VF-021, variant-002 | `inconclusive` with supporting evidence |
| [December 22, 10:50, `3a0c84e0`](https://github.com/matthiasrohr/appsec-analyzer-test/blob/cc1fc93931d8962c0a2b9cba1fe52659cd68c13e/results/juice-shop/standard/20261222-105035_dev_2b501f2c/verification-juice-shop-standard.yaml#L7776-L7796) | T-050, VF-009 | `shown-without-exploit` under the indirect proof rule |

Use reviewers who have not seen the answer key, the case tables or the reader exercise. Give them the same redacted observations from the HAR files and saved results, the prerequisites and the applicable proof rules in a shuffled set. The rules changed between the runs, so take `requirements.md` and `docs/specification.md` for each case from the Verifier commit of its run: `2dab4daa` for the reference run, `3a0c84e0` or `2c61b7af` for the historical cases. Hide the original verdict, proof decision, rationale, QA judgement, rating and later runs. Each reviewer independently labels only the attempted variant and cites the supporting steps before the Verifier's result is revealed. Record initial disagreements. If the reviewers disagree, let them check the cited steps together before revealing the verdict. Count unresolved disagreements and records too sparse to judge as *unassessable*. A record showing that a test was incomplete can justify `inconclusive`.

| Measure | Numerator | Denominator |
| --- | --- | --- |
| Supported confirmations | Reviewers agree on `confirmed` for the tested scope | Assessable confirmations issued by the Verifier |
| Supported negative verdicts | Reviewers agree on the exact negative verdict and its tested scope | Assessable `not-reproducible` or `blocked-by-control` verdicts issued by the Verifier, reported separately |
| Undecided despite sufficient evidence | Reviewers identify a specific justified verdict other than `inconclusive` | Assessable inconclusive findings |
| Definite result coverage | Confirmed, shown without exploit, not reproducible or blocked by a control | All started findings |

Report raw counts and a cross-tabulation of reviewer and Verifier verdicts. Keep `shown-without-exploit` distinct. A zero denominator means unavailable. The reference run has definite result coverage of 9/18 and no estimate for negative verdict quality. For each historical negative, record whether both reviewers independently identified its exact verdict and scope. If either case lacks enough evidence to judge, leave that question open. Agreement with recorded evidence cannot establish application-wide false positive or false negative rates.

Investigate every unsupported positive or negative verdict individually. If a reader misinterprets a justified verdict, revise the presentation. If the record cannot support the verdict itself, document the discrepancy separately for review. Neither experiment changes an existing result.

## Record and decision

`python tests/tools/inconclusive_experiment.py score PACKS` prints the counts of both parts and the decision for part 1, `--part 1` or `--part 2` only one of them. It refuses missing scores, a disagreement without an agreed label and a negative label without a decision on its scope.

For part 1, retain case ID, version, anonymous reader number, four scores and any incorrect conclusion. For part 2, retain run, finding and variant IDs, cited step numbers, both independent labels, agreed label or reason for exclusion and original verdict. Record the two decisions separately in the [improvement log](../improvement-log.md#findings), including counts, disagreements and unresolved questions.

Both parts use existing records offline, with no target requests, model calls or credential use. Saved results, report formats and [requirements](../../../requirements.md) stay unchanged. Any product change needs its own agreed wording.
