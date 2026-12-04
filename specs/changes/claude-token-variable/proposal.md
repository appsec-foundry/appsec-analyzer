---
reason: Users keep their Claude token under their own variable names, for example in CI, and want Analyzer to use it without renaming it to ANTHROPIC_API_KEY or CLAUDE_CODE_OAUTH_TOKEN.
affected_ids: [REQ-052]
compatibility: New optional --claude-token-env on assess, preflight, analyze-threats, audit-requirements and authnz-review. Without it, behavior is unchanged. Saved results and profiles are unaffected.
verification: tests/test_claude_token_env.py covers every listed command, commands without model calls, a token given as a name, API key and OAuth token selection, the unchanged default, unset, empty and blank variables, and redaction; make check-specs and the standalone offline gate.
---

# Choose the variable that holds the Claude token

The user asked for an option to use another token variable name, such as `--claude-token-env`. The user approved the wording of REQ-052 and its five acceptance points as proposed in the conversation.

## Raised risks and decisions

- Credential use: the named token replaces the default Claude token variables and the Claude login for the run. The user accepted this.
- Token kind: Claude CLI treats API keys and OAuth tokens differently, for example for billing and cost display. The user chose detection by prefix (`sk-ant-oat` is an OAuth token) over a separate option for the token kind.
- Secrets before model use: the token is passed through a default variable, so the existing redaction under REQ-051 covers it.
- Cost: the option adds no model calls. Commands without model calls do not offer it.
- A documentation-only alternative, setting `ANTHROPIC_API_KEY` from the other variable before the call, was named; the user chose the option.
