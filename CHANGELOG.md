# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

<!-- Add entries here as work lands; move them under a dated heading at release. -->

- The plan of the run keeps ordinary words and routes readable when the password of a test account is a plain word such as `user`, instead of showing `[redacted]`.
- In colour, the default output of `verify` shows each result on the left under its finding's heading instead of in a narrow column, and the closing summary starts with the verdicts. Output without colour and `--verbose` progress keep their layout.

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
