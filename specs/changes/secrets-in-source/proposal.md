---
reason: In 23 small examples of common ways to store a credential in source, the fixed rules reported 4. Whether an assessment reported the others depended on the model; the cookie secret of Juice Shop appears in 8 of 21 saved standard runs.
affected_ids: [REQ-062, REQ-051]
compatibility: Assessments can hold one additional finding with the source secret-check, also in SARIF, and the additional optional field meta.secret_check. Validators with a saved copy of the output schema need the current one. More values are masked in model input. scan-sources and score stay the same.
verification: Cover each kind of credential, likely test and placeholder values, credentials other findings report, masking of model input, and a complete run with a fake model whose report, exports and requests hold no value. Run make check-specs and the tests of the changed modules. No model run.
---

# Report secrets found in the source

On 2026-12-31 the user asked how well Analyzer detects weaknesses in authentication, authorization, OAuth, OpenID Connect and secret management, and approved the text of REQ-062 and its implementation without a run with a model. The user later said that the management of secrets mattered more than finding them, and approved finishing this check together with REQ-063.

The user was told these risks: false positives, more findings, and somewhat dearer later steps. A variant that reports only formats without doubt was offered and not chosen. REQ-042, a separate scan command with a model review, stays open.

The check found every stored credential in the 21 examples that hold one. In 60 published Python and JavaScript packages it reported 41 places, about half of them real embedded credentials. The largest took about 30 seconds while 8 checks ran at the same time. Secrets the fixed masking did not recognize, such as a fallback in `process.env.X || '...'` or the key in `cookieParser('...')`, reached the model before and are masked.

Not covered: the Git history, binary files, and credentials whose name and format say nothing.
