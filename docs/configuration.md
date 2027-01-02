# Configuration

Use this guide to choose a command, set its spending limit, and configure repository and provider access. Save settings you reuse in a [scan profile](profiles.md).

An [organization distribution](organization-distributions.md) can provide its own command with bundled scan, model, and organization defaults. The upstream `appsec-analyzer` command keeps its defaults.

## Assessment settings

`appsec-analyzer assess` accepts local paths or explicitly selected HTTPS/SSH Git URLs through `--repo`. You can also select an output directory, profile, depth, and trust mode. Name the repository; `assess` never falls back to the current directory. Without a depth, `assess` asks in an interactive terminal and otherwise uses `standard`. Without a profile, it uses your `default` scan profile if present, otherwise `claude`. With `--non-interactive`, name the profile explicitly too (or use the compatible `--host` option). Run `assess --help` for all options.

Select `--profile claude`, `codex`, `codex-cli`, or `copilot-cli` for Claude CLI, OpenAI API, Codex CLI, or GitHub Copilot CLI. The last three are experimental. Profiles set models, depth, budget or call limit, exports, and report attributes. Explicit CLI options override profile defaults.

Store your YAML files under `~/.config/appsec-analyzer/profiles/` and `model-profiles/`, or select an external scan file. See [scan and model profiles](profiles.md) for examples and [models and cost](model-selection.md) for provider defaults.

Use `--org-profile FILE` and optionally `--preset NAME` to select [organization defaults](org-profiles.md). `--no-org-profile` disables them for the run.

For custom abuse cases, repeat `--abuse-case-file PATH` or list the paths under `abuse_case_files` in a scan profile. See [custom abuse cases](security-assessment.md#custom-abuse-cases) for the format and limits.

## Other commands

`scan-sources` runs fixed checks without a model account. It supports repeated `--repo`, depth, trust mode, an existing external output directory, and `--json`. Git URLs still require a download.

`score REPO` gives a quick scanner-based indication without model calls. It accepts one top-level Git checkout, a directory without Git, or an explicit Git URL, with text, JSON, or YAML output. It uses no model profile or budget and writes nothing into the checkout. See [security scoring](security-score.md) for coverage and limits.

`analyze-threats` answers a focused question about selected code, a design, or a change. It uses Claude CLI and a per-call budget. Select background documents with repeatable `--context FILE`. See [focused threat analysis](threat-analyst.md) for scope and remote-review options.

[AuthNZ review](authnz-review.md) checks authentication and authorization in one local checkout through Claude CLI. It accepts explicit requirements and can save reports and pentest plans. Saved output needs an empty private directory outside the source; `--save` creates a fresh application subdirectory.

## Git repository access

Keep credentials out of Git URLs. SSH uses existing authentication and trusted host keys; `APPSEC_GIT_SSH_KEY_FILE` selects an external key file. HTTPS uses a token from your environment or your Git credential helper. Analyzer takes the first token it finds in this order:

1. The variable named by `--git-token-env NAME` or `APPSEC_GIT_TOKEN_ENV`. Pass the variable's name, never the token. It is used for every URL in the run, and for the platform settings check when all repositories are on one host.
2. `APPSEC_GIT_TOKEN`
3. `GIT_TOKEN`
4. `GITLAB_TOKEN`, only for `gitlab.com` and the host in `GITLAB_HOST`, so it never reaches another Git host.

`APPSEC_GIT_USERNAME` sets the token's username when the provider needs one (default: `git`). `GITLAB_HOST` can also identify a known GitLab instance for the [platform settings check](platform-security-settings.md#self-hosted-gitlab); without it, that check takes the host from the repository URL and first tries the public GitLab project API.

When access fails, the message names the cause, and for a login problem the variables Analyzer looked for or the one whose token was rejected. An unknown failure names the selected token variable without claiming that the token was rejected.

Analyzer does not follow HTTP redirects. If the host redirects to another URL, the message names it. If an HTTPS URL without `.git` fails, Analyzer tries it once with `.git` on the same host and shows the URL that worked. It skips this attempt when the cause is the connection, a rejected token, a request limit, or a server error, because `.git` cannot change those.

Set `APPSEC_URL_ALLOWLIST` to restrict destinations to exact hostnames, separated by commas. Retrieval rejects prohibited network addresses, disables redirects, and does not load repository-owned Git hooks or filters.

HTTPS retrieval uses the proxy from `HTTPS_PROXY` and honors `NO_PROXY`. The proxy must be an `http`, `https`, `socks5`, or `socks5h` URL. The proxy resolves the Git host, so Analyzer cannot check the destination address itself; `APPSEC_URL_ALLOWLIST` still applies. SSH remotes ignore proxy variables. The preflight prints the host, and the proxy host and port if one is used, before it contacts Git. It stops after 30 seconds.

## Spending limits

`assess` makes model calls. The `claude` and `codex` profiles default to USD 12, 20, or 40 for `quick`, `standard`, or `thorough`; `audit-requirements` and `authnz-review` default to USD 5. Set a positive, finite `--budget USD` to change the limit. Audit and AuthNZ review require at least USD 0.05. `--hard-budget` is a compatible alias.

The selected limit appears on stderr before analysis. Your scan profile can set a budget for a particular depth under `depths`. Codex CLI and Copilot CLI use call and time limits instead of USD budgets.

## Provider access

The `claude` profile uses your Claude login or an external Anthropic API credential. Keep credentials outside repositories and reports.

`APPSEC_CLAUDE_EXECUTABLE` sets the command that starts the Claude CLI, by default `claude`. Every command that uses the Claude CLI follows it, and so does `review` with Claude Code. Give a program name or an absolute path, optionally followed by arguments, for example `export APPSEC_CLAUDE_EXECUTABLE="my-launcher claude"`. Analyzer looks for a program name only in absolute directories on your PATH; it skips relative entries such as `./bin`. Put quotes around a path that contains spaces. Analyzer splits the value into words without a shell, so aliases, variables and `;` do not work. If you start Claude through a shell alias, set this variable to the alias's command, or put a script named `claude` in a directory that comes earlier on your PATH. Options such as `--model` are refused, because they could switch off Analyzer's own safeguards; put them in a script instead. Do not put a token in the value: other users on the machine can see command arguments in the process list.

If your Claude token is stored under another name, pass that name with `--claude-token-env NAME` on `assess`, `preflight`, `analyze-threats`, `audit-requirements` or `authnz-review`. Pass the variable's name, never the token. For that run, the token replaces `ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, `CLAUDE_CODE_OAUTH_TOKEN` and your Claude login. A token that starts with `sk-ant-oat` is used as an OAuth token from `claude setup-token`; any other value is used as an API key. If the variable is unset or empty, Analyzer stops before it makes a model call. For example: `appsec-analyzer assess --repo . --claude-token-env TEAM_CLAUDE_TOKEN`.

The `codex` profile uses `OPENAI_API_KEY` and models from the installed catalog. It sends limited source excerpts to `https://api.openai.com/v1/responses`, sets `store: false`, and gives the model no tools. Requests have no explicit output-token limit unless your model profile sets one. The legacy generic gateway is available only to offline contract tests. Repository content cannot select profiles, hosts, endpoints, credentials, or models.

Select `--model "lite claude"` for LiteLLM or `--profile bedrock` for native Bedrock Converse. Configure the operator-owned `providers.yaml` separately from scan/model profiles, and supply `LITELLM_API_KEY` or `AWS_BEARER_TOKEN_BEDROCK` externally. These adapters use USD budgets and remain unqualified for live assessment quality. See [provider connections](providers.md) for the schema, gateway deployment checks, regional pricing, model prefixes and authentication limits.

The `codex-cli` profile needs Linux or macOS, Codex CLI 0.163.0 or newer on `PATH`, and a ChatGPT login. It uses `max_calls` instead of a USD budget and reports no monetary cost. See [setup and recovery](profiles.md#use-your-chatgpt-plan-with-codex-cli).

The `copilot-cli` profile needs Linux or macOS, GitHub Copilot CLI 1.0.101 on `PATH`, and its login. It uses `max_calls` and `max_duration` instead of a USD budget. See [Copilot CLI setup and limits](profiles.md#use-github-copilot-cli).

Supported `APPSEC_*` environment variables can override models. See [model selection](model-selection.md) for the current options.
