# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

<!-- Add entries here as work lands; move them under a dated heading at release. -->

- **The Verifier has moved into the AppSec Analyzer repository.** `appsec-verifier update` keeps reading the old repository until you reinstall once: `pipx install --force "git+https://github.com/appsec-foundry/appsec-analyzer.git@main#subdirectory=verifier"`, then repeat the `pipx inject` commands you used. Commands, options and saved runs stay the same.
- New `check` command: shows whether your machine is ready for model access, XSS tests and the sign-in in a browser, and how to add what is missing.
- `appsec-analyzer verify` of an installed AppSec Analyzer starts the Verifier and proposes your latest assessment. The console and the help then name that command.
- With the `claude` profile, a finding no longer ends without a result when the model repeatedly gives wrong arguments while taking an action for a tool. The model is told what was wrong and goes on.
- The closing summary in colour has the order of AppSec Analyzer's: results, cost, reports, next step. `Next steps` gives the command that continues a run with undecided or unfinished findings.

## 0.1.2 (2027-01-02)

- An assessment of a newer AppSec Analyzer no longer stops the run before the first test because its test details hold a field or value the Verifier does not know. Unknown fields are ignored, and findings whose test details are read only in part are named before the run starts.
- Findings on GraphQL endpoints can be tested through a single argument of an operation, for injection and for access to another account's record, also one a test account creates for the test. A GraphQL query sent as POST needs `--allow-intrusive`.
- Endpoints that take a raw request body, such as XML, SOAP or XML-RPC, can be tested for injection: the Verifier places its controls and the finding's marker into the body with the matching content type. These requests count as writes and need `--allow-intrusive`.
- Endpoints that receive a file upload can be tested: the Verifier sends a multipart file part with a small harmless file that carries the finding's marker, never a real or your own file. An upload is a write and needs `--allow-intrusive`.
- A finding whose input is a request header can now be tested. An ordinary header, such as `X-Forwarded-For`, `Referer` or `True-Client-IP`, is sent with the value the test needs; a finding that names the `Authorization` or `Cookie` header as its input is tested with the test account's session. The `Host` and proxy headers are still not set from a finding's input.
- Command injection can be confirmed through an evidenced path segment: where the proof needs a command separator in the path, the scope check allows that one separator for that control, while host, port and path prefix stay enforced.
- A finding about another account's record can be confirmed when the record is readable without a login, if your access rule reserves it or a list in the application shows it to its owner only. Records that a list shows to others count as public. An access rule `anyone` in the scope file excludes requests that are meant to be public.
- With the `claude` profile, a finding no longer ends without a result because the model took its actions for unavailable ("No such tool available"). The action it called is taken as its next step and checked like any other; only if it is not a valid step is the model asked once more.
- The test agent can read routes and names such as `/user/role` when the password of a test account is the same plain word, here `user`. The password is still masked where it stands as a value, but the model can read the word if the target prints it in running text.
- Findings that name a GraphQL operation only by its route reference are tested at the operation's endpoint, and a route that answers every method (`ANY` in the assessment, for example in Symfony, Django or ASP.NET) is read as such, so the requests to it are no longer refused. Saved assessments profit without a new analysis.
- An answer that holds only GraphQL errors counts as no access although its status is 200, so it no longer confirms missing authentication, and a GraphQL mutation sent as GET is treated as a write.
- The annotated copies of the Analyzer's report show the runtime results after the Management Summary instead of before it, name each finding's result once and leave out the course of the internal reviews, which stays in `verification.html`. Open review questions are still shown.
- The overview of findings in the annotated copies shows each finding's runtime status again, below its code check. It was missing for reports of AppSec Analyzer since December 23, 2026.

## 0.1.1 (2026-12-30)

- The test agent no longer reads further files that hold secrets, such as `prod.env`, `credentials.json`, `secrets.yml` or a Terraform state, and the passwords and keys in a `wp-config.php` are masked.
- A finding learns from earlier findings of the run how a test record can be created on the target, and a create the target answers with an error, for example for a missing CAPTCHA, can be sent once more in corrected form. Up to one additional write request per finding or location.
- Pages opened in the proof browser follow the same rule as other requests: a parameter may not carry a URL to an internal or third-party address. The rule also covers spellings such as `http:/host` and `http:\\host`, and in SSRF tests bare IP addresses. SVG payloads with an XML namespace and `javascript:` URLs are no longer refused as such.
- A cross-site scripting proof counts even if an earlier attempt of the same finding was invalid, and web storage sessions also work when the target URL names the default port or has capital letters in its host.
- In colour, the default output of `verify` shows each result on the left under its finding's heading instead of in a narrow column, and the closing summary starts with the verdicts. Output without colour and `--verbose` progress keep their layout.
- The plan of the run keeps ordinary words and routes readable when the password of a test account is a plain word such as `user`, instead of showing `[redacted]`.
- The container image holds Claude CLI 2.1.352 instead of 2.1.311.

## 0.1.0 (2026-12-28)

First release of AppSec Verifier, still alpha.

If you installed a preview without a branch name, reinstall once with `pipx install --force git+https://github.com/appsec-foundry/appsec-verifier.git@main`. Otherwise `appsec-verifier update` follows the development branch `dev`.

- Tests the findings of an AppSec Analyzer assessment against a running application and confirms a finding only with the [proof its weakness requires](README.md#what-it-verifies): cross-site scripting, access control, injection, path traversal, open redirect, SSRF and session cookie attributes.
- Sends requests only within your [scope and limits](README.md#safety), after you confirm the plan. Only reading requests are sent unless you allow writes.
- Signs in with [test accounts](README.md#scope-and-test-accounts) from the command line, an identities file, a login program or a browser window you sign in with.
- Plans the tests with Claude, Codex, GitHub Copilot, the Anthropic or OpenAI API, or Kimi ([model profiles](README.md#model-profiles)), with a limit on cost, calls or time.
- Writes a [report](README.md#output) in HTML, Markdown and YAML with verdict, evidence and proof of concept per finding. `--annotate` adds the results to a copy of the Analyzer's report.
- Checks a setup with `preflight` before a run, continues an interrupted run with `--resume`, and runs without questions in CI.
- Installs with pipx or as a [container image](docs/container.md) without the proof browser.
