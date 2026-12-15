---
reason: A run stopped with "error; the host ended the call with an unnamed error; check the host login", while the gateway had answered "422 Budget has been exceeded". The fixed code alone did not tell the user that the gateway budget was used up, and they had to dig the text out of private event files. The user asked for the provider's API error to be shown on the console.
affected_ids: [REQ-016]
compatibility: A stop or pause caused by a refused Claude CLI call adds one `Provider` row to the stop message on stderr. Exit codes, failure codes, retries, costs, the shared diagnostic feed, the progress file, structured output, reports and saved results do not change. The private debug file gains a `provider_message` field for such calls. Codex CLI, Copilot CLI and API hosts keep showing only the fixed code.
verification: Unit tests of the message extraction cover a gateway budget refusal, control and bidirectional characters, a secret, an over-long message, a model answer, a declined turn, a host limit and a call without an API error. Tests of the stop rows cover a stopped run, a rate-limit pause and a run without a provider message. A stand-in Claude CLI test checks that the message reaches the error but not its text or the summary. Routed tests of the changed modules. No model calls.
---

# Show the provider's error message when a run stops

The user approved this outcome sentence for REQ-016 in the conversation: "When a model provider or gateway rejects a call and the run stops, the stop message also shows the provider's short error message, marked as provider text." They also approved four acceptance points: the text appears with the code and HTTP status and is at most 300 characters long; it comes only from the error envelope of a refused API call, never from a model answer or stderr; control and formatting characters are removed and recognizable secrets masked; and it appears only on the console and in the private debug file.

Until now the REQ-016 acceptance rules allowed only fixed codes and exit or HTTP statuses on the console, and REQ-041 keeps Copilot CLI provider text out of diagnostics. This change relaxes the console part for Claude CLI stops only. The diagnostic feed rule and REQ-041 are unchanged.

## Risks raised and the user's decision

Before approval, these risks were named:

- Console output often lands in shared CI logs, and gateway messages can contain internal account IDs and cost figures.
- Some providers repeat parts of a rejected request in their error message, which could include source code. Masking does not recognize every secret.
- The text comes from a third party and could contain misleading instructions. The label and the length bound only reduce this.

The safer variant was offered: show no provider text, only the path to the private event file of the failed call. The user chose the approved wording with the text shown.
