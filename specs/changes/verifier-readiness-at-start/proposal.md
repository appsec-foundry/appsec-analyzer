---
reason: The installation command shown for the Verifier brings no proof browser, so users learned only after a long assessment that cross-site scripting findings cannot be confirmed on their machine.
affected_ids: [REQ-069]
compatibility: The start of an assessment in an interactive terminal can take a second or two longer, at most 15 seconds, and its Verifier row can name missing parts. An older Verifier without the command counts as installed. Exit codes, reports and runs without a question stay as they are.
verification: Offline tests with a stand-in Verifier that is ready, partly ready, older, and unresponsive, and tests of the Verifier's `check` command.
---

# Say at the start what the Verifier is not ready for

On 2027-01-02 the user approved the wording of REQ-069 and of VER-091 in the Verifier. The Verifier's new command `check` decides what is ready; Analyzer only reads its JSON answer, so neither program imports the other.

Raised risks and decisions:

- Analyzer starts the Verifier at the start of an assessment. The time limit keeps it from holding up the run, and it contacts neither a target nor a model provider.
- The check cannot tell whether a login or key is accepted, and the Verifier says so.
- Nothing is installed automatically.
