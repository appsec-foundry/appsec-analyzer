---
reason: The report calls a finding "confirmed by static analysis" without saying whether the code proves it alone or a setting, a library, or unread code still decides. Users cannot tell where a runtime test is still needed, and tools have no field to select findings by.
affected_ids: [REQ-008, REQ-054]
compatibility: The v2 result gains the optional field code_proof on confirmed findings; validation against a saved copy of the schema needs the new copy. Saved results stay valid, and their confirmed findings are shown as open. The evidence review returns more output in the same calls, so cost can rise. Confirmed findings with a traced data flow can now also show the exploitation path. Verdict rules, severity, score, order, SARIF, commands, credentials and the kinds of data sent to the model do not change.
verification: tests/test_code_proof.py covers the cases listed in the acceptance section with scripted review answers, and a saved Juice Shop result was rendered offline. The binding stays partial, because no run with a real model has measured how often settled is right, how many findings are settled, or what the added output costs. That comparison needs the user's request and a cost limit.
---

# State whether the code settles a confirmed finding

Extends REQ-008: a confirmed finding is either settled in the code or names what remains open. REQ-054 now lets the review record a path for a confirmed finding that has a mechanism trace. This change adds the wording and implements it.

## Decisions

The user approved the wording and acceptance points on 2026-12-23 and asked for the implementation.

- **Two states.** Missing information is a kind of open condition, not a third state.
- **Visible, but not dominant.** One addition to the Exploitation line, one to the overview row, and one count each in the Management Summary and the overview.
- **Fixed values in YAML.** AppSec Verifier or another tool can select findings by them later. The report does not mention the Verifier.

## Implementation choices

- **The review asks for the path of traced findings too.** In the saved run, none of the 14 confirmed findings with a trace stated the attacker's access, so none could have been settled.
- **Open conditions come last in the review's answer,** after the verdict and the path, so naming one does not reopen the verdict.
- **Only citations of the review count.** The locations of a mechanism trace come from the analysis that reported the finding and stay in `mechanism_trace`.
- **Disagreement stays open.** If a second review of the same location could not establish the finding, the combined finding is open.
- **SARIF is unchanged.** The approved wording names the report and the YAML result.

## Risks raised

- **Wrong "settled".** A wrong judgment goes unnoticed if the runtime test is skipped because of it.
- **Cost.** The evidence review writes more output. The amount is not measured; there is no additional call.
- **Few settled findings at first.** Reviews often do not see middleware, settings, or library code.
- **Data.** No additional data is sent to the model.

## Rejected alternatives

- **Derive the state from existing data only.** F-116 of the saved run would count as settled although its handler was not read.
- **Three states.** A separate state for missing information adds no decision for the reader.
- **A separate review phase or a second model.** It costs more calls.
