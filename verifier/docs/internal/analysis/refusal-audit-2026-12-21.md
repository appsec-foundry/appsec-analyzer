# Refusals in the injection runs, by reason (2026-12-21)

Asked by the maintainer on 2026-12-21: before further single fixes, find out which refusals hold the test agent back and whether a general rule follows. Continues [injection-handover-2026-12-21.md](injection-handover-2026-12-21.md) and the goal of [agent-latitude-2026-12-20.md](agent-latitude-2026-12-20.md).

## Source and method

The `Refused steps by finding` section of `verification-*.analysis.txt` in all 15 selective runs published under `results/juice-shop/standard/20261220-120639_dev_125e6e13/verify-20261221-*/` in appsec-analyzer-test (061340 to 182555). They hold 121 refused steps in 52 distinct messages; 22 belong to findings of other classes (T-031, T-051, T-053, T-068) and are left out. The 99 refusals of the 10 injection findings were sorted by the reason the refusing rule exists. The runs span Verifier versions from `main` before the work to `cbb2cbb`, so a count says how often a rule was met during the day, not how often it is met today. One target; the sorting is by message, and only the three rules marked "checked in code" were read in the source.

## Result

| Reason | Refusals | Rules met |
| --- | --- | --- |
| Safety: the step would leave what the finding or the write rules allow | 55 | marker on a write, VER-014 (21); request without evidence for the finding, VER-008 (12); route not the finding's, VER-008 (14); no `\|\|`, so no record beyond the baseline's, VER-011 (3); controls at most twice (2); write outside the accepted plan (2); own-record request used as a plan (1) |
| Declaration incomplete: the Verifier cannot generate controls from it | 18 | observation missing (5); template without exactly one placeholder (5); empty plan (3); schema values (2); baseline missing, pointer and text together, `fixed` setting the injected input (1 each) |
| Form only, since resolved | 9 | probe first; the Verifier runs it itself since `2bb327f` (VER-054) |
| Form only, open | 9 | the automatic probe needs a baseline value for a non-NoSQL input and refuses the whole plan without one (4, checked in code: `tools.py` near line 587); the closing prefix accepts only quotes, brackets and spaces, so `%'))` and `a'` are refused (2, checked in code: `experiments.py` line 188); spelling of the path placeholder (2); `&&` joining the Verifier could add itself (1) |
| Proof validity | 8 | `observe_path` only with generated controls on a write (2); an operator object as baseline (2); login bypass needs a declared protected resource (2); own controls cannot confirm (1); a prerequisite needs a target answer (1) |

## Reading

- The assumption that the agent is mainly held back by rules that only fix a form does not hold: 18 of 99 refusals were form only, and half of those are resolved. More than half enforce a safety rule and must stay.
- The safety refusals repeat because the agent meets a rule only by being refused, and each refusal costs one of its 12 decisions. Two rules make up 47 of the 55. The route and evidence rules (26) were mostly met before the Verifier derived the own-account write itself (`ce24419`, VER-008); in the two full runs on `cbb2cbb` they occur twice. The marker rule (21) is still met in every run, about three times per full run.
- In the two repeat runs on `cbb2cbb` (14 and 9 refusals over 10 findings) no undecided verdict was caused by a form refusal. T-062 was lost to where the proof reads its observation, T-034 to a baseline without a stored record, T-081 to the target's own rule. So removing form rules would not have changed a verdict there; the two general gaps of the handover (Next steps 9) would.
- A rule that fits all four rows: the Verifier refuses a step only for safety, for the validity of the proof, or because a declaration lacks what it needs to generate controls; where it can meet a rule or complete a declaration itself, it does that instead of refusing; and a refusal names everything wrong with the step at once. This is a proposal, not a decision, and is drawn from one class on one target.

## What follows, in the order of effect

1. The two general changes of the handover, as drafts for VER-011 (the proof reads an engine error in either answer of an observed experiment) and VER-008 (a stored record for a boolean proof, recognised, created where allowed, otherwise named in the report). They concern the verdicts that are undecided today.
2. The marker rule: where the declared template is text, the Verifier could place the marker itself outside the placeholder instead of refusing. It changes what a write carries, so it needs a requirement; where the only input carries an operator (T-081) the refusal stays.
3. The four open form rules. Each is a small change without a new requirement if it only completes a declaration; the closing prefix needs a look at why it is limited before it is widened.
4. Not recommended from this data: a general cleanup of refusing rules, or more decisions per finding. The numbers do not show that either would change a verdict.
