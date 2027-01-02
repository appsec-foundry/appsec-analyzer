# Handover: what the rules around the test agent cost, and where to go next (2026-12-21, evening)

For a fresh session. It continues [injection-handover-2026-12-21.md](injection-handover-2026-12-21.md) and [agent-latitude-2026-12-20.md](agent-latitude-2026-12-20.md) and covers both injection and access control. Conclusions and their state are in the [improvement log](../improvement-log.md); this file holds the reasoning and the next steps. Nothing here is approved unless it says so.

## In short

State on 2026-12-22: the direction below went on in two documents a fresh session reads first: the design [proof-from-record-design-2026-12-21.md](proof-from-record-design-2026-12-21.md) (Next steps 1), with the baseline run of the access-control findings (Next steps 3, run 50902453743), and [free-reads-handover-2026-12-21.md](free-reads-handover-2026-12-21.md) for the first part that is built: a GET the finding does not name needs no declaration (pull request 46, merged into `main` on 2026-12-22 (merge commit `3492755`), measured in runs 50909924756 and 50913386612). The text below describes the state before.

Two pull requests of this session are merged into `main` (44: a held injection proof concludes a finding, the Verifier places the marker before a probe's baseline). Branch `claude/tender-bell-cxmk7z` (`d39017a`, from `main` at `77ae0ae`) holds one more change, not merged and without a pull request: a write proof's change may name its record in a body field (VER-010), and a refused DELETE says that no proof covers one. Its measuring run showed the refusal text working and the body field accepted, but the finding it was built for stopped one rule later. That pattern, each single fix exposing the next rule, is the main finding of the day, and the maintainer asked whether restricting the agent this finely makes sense. The answer recorded here: the safety rules do, the form rules mostly do not, and the next step should be a design for access control that judges the proof from the recorded steps instead of adding plan forms. That design is not written yet.

## State of the code

- `main` at `77ae0ae`: pull requests 42, 43 and 44 merged. Pull request 44 was measured in workflow run 50894910486 (T-007, T-035, T-008, T-062: 4 of 4 confirmed, T-007 by the Verifier's conclusion).
- `claude/tender-bell-cxmk7z` at `d39017a`: `change.id_field` (VER-010) and the clearer refusals. Suite 3385 passed, 14 skipped; ruff clean. The sentence added to VER-010 in `requirements.md` was built at the maintainer's request and still needs the maintainer's confirmation with a merge. Measured once (below).
- `claude/elegant-mccarthy-0kjrj0`: an older, unmerged branch of another session with two experiments behind environment switches and four requirement drafts for access-control writes (A create-side proof, B records without a field for the marker, C DELETE of the test's own record, D the body field). It conflicts with `main`. D is rebuilt on `claude/tender-bell-cxmk7z` without a switch and with a stricter check; its analysis and drafts A to C are in the [agent-latitude handover](agent-latitude-2026-12-20.md) since 2026-12-23, and the branch can be deleted.

## Measuring run 50899048442 (`claude/tender-bell-cxmk7z`, T-053, T-051, T-031)

5m48s, about USD 1.01 at API prices, 34 model calls; published in appsec-analyzer-test under `results/juice-shop/standard/20261220-120639_dev_125e6e13/verify-20261221-210644/`.

- T-051 (its only request is a DELETE): not-attempted after 35 seconds and one refused plan; the agent quoted the new refusal and stopped. In run 50674876591 it tried five plans. The verdict is unchanged and correct: the Verifier does not delete.
- T-053 (PATCH `/rest/products/reviews`, the review's id in the body): the plan with `id_field` was accepted at step 3, where run 50674876591 looped through eleven refused plans. The finding then stopped at the next rule. The owner has to create a review first, with `PUT /rest/products/:id/reviews`, which another file declares. Three requests and one plan with it were refused as not the finding's route, and `derive_request` was refused because the agent cited a source search and not a source read. VER-008's own-record allowance covers a creating POST without a record in its path; this create is a PUT whose path names a product. Undecided, as before, for a different reason.
- T-031 (PUT `/api/BasketItems/:id`): undecided as before. The record has only numeric fields, so no write can carry the marker (VER-014). That is draft B, not built.

Reading: both changes did what they were built for, and neither changed a verdict. T-053 needed two more rules relaxed after the one that was fixed (a create that is a PUT below another record, a derivation from a search). This is one run on one target.

## What the day showed about the rules

Sorted from the refusal audit ([refusal-audit-2026-12-21.md](refusal-audit-2026-12-21.md), 99 refusals of the injection findings) and from the access-control runs:

- Safety rules (55 of 99): scope, methods, the marker on every write, only the test's own record, limits. They protect data on the target and stay in code. They are not too fine; the cost is that the agent meets each one only by being refused, and each refusal uses one of its twelve decisions.
- Proof validity (8): the Verifier generates an injection experiment's controls, the agent's own never confirm. This stays; otherwise the model could pick the controls that fit.
- Form of the declaration (36, half of them resolved since): placeholders, accepted prefixes, which field must stand where, which experiment comes first. They protect nothing. They exist because the code expects a plan in one exact form.
- What worked and what did not, over all runs of the day: every change that moved a mechanical step into code held in each run that reached it (the probe run by the Verifier, the derived write, the engine error read at the write, the marker before a result, the held proof concluding a finding). Advice in a refusal's text held in none reliably.
- For access-control writes the pattern is the same one level up: a finding is confirmed only if it fits one of the declared proof forms. T-053 fitted none, got a form of its own (`id_field`), and then failed the next rule. Each new form is a special case with its own schema field, prompt text and tests.

## Recommended direction (not approved, not designed yet)

Asked by the maintainer on 2026-12-21 whether restricting the agent this finely still makes sense. Recommendation given, in four parts:

1. A narrow, fixed safety envelope the agent knows from the start: scope, allowed methods, the marker, only records the test created, limits. No DELETE.
2. Inside it the agent sends what it judges useful, without plan forms.
3. The proof is judged afterwards, in code, from the recorded steps of the finding, instead of from a form declared in advance. XSS and SSRF already work this way (`proof_ready`); for access control it is largely possible: who created the record, who changed or read it, which marker the owner's read shows.
4. Where the Verifier can complete a declaration itself, it does so instead of refusing.

Two limits stay. For injection the controls must come from the Verifier, so only the form can be loosened, not the principle. For a write on a record the Verifier must know before sending which record the write names, so some declaration is unavoidable there; that is the reason `id_field` exists.

This is a change to the plan mechanism and to what VER-010, VER-011 and VER-043 promise. It needs a requirement the maintainer approves before any code. The evidence is one target.

## Next steps

1. Write the design for access control first, as a document for the maintainer and not as code: which checks form the envelope, how the proof is read from recorded steps, what happens to the existing plan forms, what it costs in prompt and model calls, and which findings of the reference assessment it would reach. Start from the split of the 17 access-control write results in the agent-latitude handover and from `changed_check`, `owned_check` and `access_check` in `agent/experiments.py`.
2. Decide with the maintainer what happens to `claude/tender-bell-cxmk7z`: merge it as it is (it is safe and tested, and the DELETE refusal saves steps), or keep only the refusal texts and leave `id_field` out until the design says whether plan forms remain.
3. Still unmeasured on `main`: the access-control changes of 2026-12-20 (VER-078 read comparisons in code, VER-008 own record). A selective run over the access-control findings of the reference assessment would say how many are open today; it needs the maintainer's go and a time limit.
4. Injection: the second target, before further tuning on Juice Shop (injection handover, Next steps).
5. Not to build without a new decision: drafts A, B and C. C (DELETE of the test's own record) was discussed and set aside; the conditions under which it could be taken up are in the improvement log, Decided or rejected.

## Practical notes

- Selective runs: `gh api -X POST repos/matthiasrohr/appsec-analyzer-test/actions/workflows/scan-suite.yml/dispatches -f ref=main -f 'inputs[app]=juice-shop' -f 'inputs[action]=verify' -f 'inputs[browser]=true' -f 'inputs[verify_minutes]=10' -f 'inputs[verify_findings]=…' -f 'inputs[verifier]=<branch>'`, only with the maintainer's go and a time limit; runs queue one at a time. Results appear as the newest `verify-<date>-<time>/` directory; `verification-*.analysis.txt` lists refused steps, `verification-*.yaml` holds rationale, proof and observations per finding.
- Checks in a cloud session: a Python 3.12 venv with `requirements-dev.lock`, as the injection handover describes. graphify is not installed there.
- Cost of this session's two runs: about USD 2.05 (50894910486) and USD 1.01 (50899048442); the runs earlier in the day on other branches are in the injection handover.
