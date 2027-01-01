---
reason: Users need two repositories, two installations and a separate command to get from an assessment to a tested finding, and a mistake in the shared file format shows up only after a change is merged in both places. Typing `assess --repo` for the most common call is unnecessary.
affected_ids: [REQ-068, REQ-069]
compatibility: Existing commands, options, exit codes and saved results stay as they are. A first argument that is an existing directory or a Git URL used to be an unknown command and starts an assessment. An unknown command is reported as `unknown command` instead of `invalid choice`. The Verifier stays a separate package with its own command; its installation address changes to this repository with the subdirectory `verifier`.
verification: Offline, without a model call or a contacted target. Compare the short form with the named command, cover typos, files and missing paths, check the arguments and exit code handed to a stand-in Verifier, the proposal of the latest assessment, each case without a question, and that neither program imports the other. Run the tests of both programs.
---

# AppSec Verifier in the Analyzer repository

On 2027-01-01 the user asked for the integration on a feature branch and approved the wording of REQ-068 and REQ-069.

The Verifier lies in `verifier/` with its history, package, requirements, tests and safety rules. The two programs share the file `appsec-assessment.yaml` and the command that starts the Verifier, and no code.

`verify` is a command of its own instead of an option of `assess`, because the Verifier needs a running target, test accounts and permission, and has many options that do not concern an assessment. The short form makes model calls like `assess`; a typo therefore starts nothing unless a directory of that name exists.

A release covers both programs with one version and one tag. This is provisional until the user decides it. It rests on two places: the release workflow and `make release-check`, which run the metadata checks of both programs against the same tag.
