---
reason: The question about OAuth sign-in started in only 5 of 17 small examples of common libraries and flows. With this change each of them starts a fitting question. No question covered an authorization server of the application's own, provider settings in the repository, scopes, renewal and revocation of a provider's tokens, or how a sign-in joins an existing account.
affected_ids: [REQ-065, REQ-040]
compatibility: Standard and thorough assessments of applications with OAuth or OpenID Connect ask up to two more questions and start the existing ones at more places, which adds model calls and can change findings, scores and cost. The test case catalog has version 11 and an additional optional field open_questions. Applications without OAuth get no additional model call.
verification: Cover the starting points per language and settings format, examples with and without each weakness, look-alikes, and the open line in the report. Compare the starting points on public packages. Run make check-specs and the tests of the changed modules. No model run.
---

# Check OAuth and OpenID Connect for insecure use

On 2026-12-31 the user asked to cover insecure use of OAuth too, approved the text of REQ-065 and its implementation without a run with a model.

The user was told these risks: additional model calls for applications with OAuth, whose cost was not measured, and false reports where a protection is set only at the provider. The questions therefore treat such settings as undecidable, and the report names them in one line.

The patterns were tried on published Python, JavaScript and Java packages without a model. They led to the sign-in code, token checks and authorization servers of pretix, Open WebUI, JupyterHub, Kinto, django-allauth and Authlib. Two broad patterns were narrowed because they matched newsletter settings and the application's own API tokens.

The change builds on REQ-063, whose handling of configuration files and open questions it uses.

Not measured: which weaknesses a model finds with these questions and what a run costs. A realm export written on one line is not read.
