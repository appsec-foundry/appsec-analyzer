---
reason: Started as `appsec-analyzer verify`, the Verifier named itself `appsec-verifier`, closed in a different order than `assess`, and the Analyzer called its own code checks "Verify" like the command that tests the running application.
affected_ids: [REQ-069]
compatibility: Options, exit codes, reports and saved results stay as they are. On the console, `assess` names the step "Verify" and the row "Verification" "Code checks". The Verifier's closing summary in colour changes its rows; without colour it stays the same. Scripts that read these console rows need the new names.
verification: Offline console tests of both programs, the environment handed to a stand-in Verifier, and refusal of any other name for the call.
---

# One frame for both consoles

On 2027-01-02 the user chose to align the consoles as shown in pictures of both, before and after.

The Verifier follows the Analyzer's closing summary: a headline with project, duration and model, then results, cost, reports and the next step in the same column. It keeps its red accent, its progress per finding, and shows no result in green. The next step is the command that continues the run, offered only if that would test a finding again; it leaves out `--yes`, so the target is confirmed again.

The Verifier reads the name of the call from an environment variable, because neither program imports the other and the Analyzer adds no option. The Verifier accepts only the form `<name> verify` and uses it for display alone.

The report keeps the word "verification" for these checks.
