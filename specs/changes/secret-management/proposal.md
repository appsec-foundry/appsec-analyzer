---
reason: Verification asked only whether secrets are embedded in the source, and only at thorough depth. The finding titles in the latest saved standard run of each test application name embedded or exposed secrets and none about replacement, separation or access rights.
affected_ids: [REQ-063, REQ-040]
compatibility: Thorough assessments verify the additional aspect SecretMgmt, which adds model calls and can change findings, scores and cost. TC-DATA-03 moves from DataProt to SecretMgmt, so a profile that selects DataProt alone no longer runs it. Profiles can name SecretMgmt. The test case catalog has version 10.
verification: Cover the starting points in code and deployment files, examples with and without each weakness, components without secrets, and the open questions in the report. Run make check-specs and the tests of the changed modules. No model run.
---

# Check how secrets are managed

On 2026-12-31 the user said that the question was about detecting weak secret management, not only secrets in the source, and approved the text of REQ-063 and its implementation without a run with a model.

The user was told these risks: additional model calls, estimated at no more than about USD 1 per Juice Shop run and not measured, and false reports where a secret store exists only outside the repository. The second is why the questions exclude such findings and the report names what stays open.

The user then asked whether this really makes sense and agreed to two conditions: the open questions take one line in the report, and the change is merged only after a run with a model has shown what it finds. If the secret management questions add hardly any findings there, they are to run at `thorough` depth only.

That run took place on 2026-12-31 with a limit of USD 12, on insecure-spring-app at `standard` depth (Actions run 53043381771). The questions cost about USD 0.25 of USD 10.08 and led to four findings of verification, for embedded secrets and passwords in a log. An earlier run without them, 20261227-103120, had reported all of them. The user therefore chose `thorough` only.

The patterns were tried on published Python and JavaScript packages without a model. Projects with starting points had between 1 and about 30, which fits one model job per component.

Not measured: the questions on an application with more weaknesses of this kind, their yield at `thorough` depth, and how often a deployment file at the root of a repository belongs to no component and so starts no question.
