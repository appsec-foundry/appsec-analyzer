---
reason: Users who named a Git token for a run saw the platform settings check run anonymously and had to repeat the same variable with --platform-token-env.
affected_ids: [REQ-038]
compatibility: Without --platform-token-env, assess now sends the Git token named by --git-token-env or APPSEC_GIT_TOKEN_ENV to the platform API of the one selected host. --platform-token-env keeps precedence and still stops a run on several hosts. Ambient Git tokens stay unused for the check. Saved results keep their format; runs with a named Git token can show more checked settings than before. No model calls are added.
verification: Offline tests cover the named Git token for one host, precedence of the platform token, ambient Git tokens left unused, anonymous checks for several hosts, the token kept out of results and console output, and the controller passing the variable name to the phase; run make check-specs, the platform settings tests, the platform settings controller test, and Ruff checks.
---

# Use the named Git token for the platform settings check

The user ran `assess` against a self-hosted GitLab with a Git token and saw the platform settings check run anonymously. They asked whether repeating the token for the platform check makes sense when it is the same token. After a discussion of the options, the user approved this changed sentence for REQ-038 as proposed:

> The check uses a token the user supplied for it, or else the Git token the user explicitly named for the run when all checked repositories are on one host. Without such a token, only public data is checked.

Approved acceptance points:

1. With `--git-token-env NAME` and without `--platform-token-env`, the console says for one host that the check uses the Git token named NAME, and the check uses it.
2. With `--platform-token-env`, only that token is used, even when another Git token is named.
3. An ambient `GITLAB_TOKEN`, `GIT_TOKEN`, or `APPSEC_GIT_TOKEN` that was not named is not used for the check. When the check then runs anonymously, the console names the option that releases a token.
4. With repositories on several hosts, the check runs with public data only, says so, and does not stop the run. `--platform-token-env` with several hosts still stops the run.
5. The token never appears in results, logs, or diagnostics.

## Risks and decisions

The risks raised before approval:

- The named Git token also goes to the platform API of the same host; on GitHub that is `api.github.com` rather than `github.com`. The Git token already reaches the merge and pull request API under REQ-045.
- A token with write access would serve read-only requests. The guide keeps recommending a read-only token.
- Existing calls with `--git-token-env` produce more checked settings and fewer `not checkable` results than before.
- A resumed run keeps reusing its saved anonymous result.

The user chose this variant over only a clearer console hint and over automatic use of ambient Git tokens, which was advised against. `APPSEC_GIT_TOKEN_ENV` counts as naming the token, because the guides document it as the equivalent of `--git-token-env`. No live qualification or model-backed assessment is authorized by this change.
