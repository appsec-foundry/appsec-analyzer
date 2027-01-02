---
reason: After an assessment, users saw only one command for the Verifier among the next steps and had to type it themselves, so the step from findings to tests in the running application was easy to miss.
affected_ids: [REQ-069]
compatibility: In an interactive terminal, `assess` ends with a question after its closing summary when it published findings. Commands chained after it there wait for the answer unless `--non-interactive`, `--quiet` or the new option `--skip-verify` is set. CI, runs without a terminal, exit codes, reports and saved results stay as they are.
verification: Offline tests with a stand-in Verifier for each answer, an unchanged exit code, every situation without a question, a missing Verifier, and Ctrl-C during the tests.
---

# Offer the Verifier after an assessment

On 2027-01-02 the user asked for a smoother step from Analyzer to the Verifier and approved the wording of REQ-069 with pictures of the console. The Verifier's guided run already asks for the URL and the sign-in, so Analyzer only leads to it.

Raised risks and decisions:

- The Verifier makes its own model calls, by default up to USD 10 and with Claude, even if the assessment used another provider. It shows model and limits before its confirmation.
- Installing the Verifier from the question would download and run code during an assessment. The user chose to show the commands instead.
- The `--base-url` of an assessment is not proposed as the target, because it often names the production system.
- A missing Verifier was noticed only at the end. The user asked to check for it at the start; it stays optional, so the start check only informs. It covers the command itself, not the proof browser, which the Verifier reports.
- The user asked for an option that skips the question in an interactive terminal: `--skip-verify`.
- Enter declines, because keys pressed during a long run must not start anything.
