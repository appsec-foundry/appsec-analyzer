---
reason: The operator could not see from a score which frontend and backend technologies a repository uses, which of them the checks cover, or why an area without findings scores low.
affected_ids: [REQ-036]
compatibility: Add an optional `tech_stack` field to JSON/YAML results under interface version 1 and two parts to the text summary. Scores, scoring version 2, comparison fingerprints, verdicts, and exit codes stay the same. Results saved earlier remain valid; consumers that validate against a saved copy of the closed score schema must update it. The retained direct script is unchanged.
verification: Run the technology-overview, public score, summary, retained scoring, distribution, and specification tests. Cover frontend and backend assignment, inherited versions, test-only dependencies, unread routes, malformed and hostile manifests, a failed overview, and agreement of claimed coverage with the scanners.
---

# Technology stack and observed controls in the score

Name the declared frontend and backend frameworks, databases, security libraries, and deployment files before the areas, and state for each language and backend framework how far the checks cover it. Show per area what its checks observed, which only the structured output contained before.

The operator approved this scope after these limits were raised: a declared dependency does not prove use; only technologies in the packaged vocabulary are named; versions are declared rather than installed; and saved copies of the closed schema need an update. A complete dependency list with versions was left out. Counting test data and fixtures in the score is a separate question, because it would change scores and need a new scoring version.

Checks on four public applications showed that language shares by bytes let a few bundled scripts outweigh hundreds of source files, so shares count files. They also showed Flask as covered although no route was found, so a framework without found routes is reported as partly covered.
