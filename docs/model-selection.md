# Models and cost

The built-in scan profiles work without user configuration:

```sh
appsec-analyzer assess --repo /path/to/project --profile codex --assessment-depth standard
appsec-analyzer assess --repo /path/to/project --profile codex --assessment-depth thorough
appsec-analyzer assess --repo /path/to/project --profile claude --assessment-depth quick
```

Without a depth, `assess` asks in an interactive terminal and otherwise uses `standard`. Without a profile, it uses your scan profile `default`, if present, otherwise `claude`. Non-interactive runs require an explicit profile or compatible host selection. The `claude` and `codex` profiles default to USD 12, 20, or 40 for `quick`, `standard`, or `thorough`; change that with `--budget USD` or a scan profile. Codex CLI uses ChatGPT plan allowance with local call and time limits. See [scan and model profiles](profiles.md) for settings and examples.

## Codex profile

`codex` uses the tool-less OpenAI Responses adapter and `OPENAI_API_KEY`, not a Codex CLI login. It requests structured JSON, sets `store: false`, and exposes no tools to the model.

| Depth | Model alias | Current model | Reasoning effort |
| --- | --- | --- | --- |
| `quick` | `gpt-sol` | `gpt-6.1-sol` | `low` |
| `standard` | `gpt-sol` | `gpt-6.1-sol` | `medium` |
| `thorough` | `gpt-sol` | `gpt-6.1-sol` | `high` |

These defaults apply to every role except `recon_scanner`, which uses `gpt-luna` (`gpt-6-luna`) with low reasoning effort at every depth. This routing has offline coverage; live assessment quality remains unqualified. A user model profile can change the model or effort for individual roles and depths. Analyzer resolves `gpt-sol`, `gpt-luna`, and `gpt-astra` using its installed [model catalog](../data/model-catalog.yaml). Explicit model IDs are also supported when present in that catalog. Catalog changes ship with Analyzer; the aliases do not discover new models over the network.

By default, requests omit `max_output_tokens`. Analyzer imposes no cap below the model maximum. An explicit limit is optional and includes both reasoning and visible output tokens. Incomplete answers caused by that limit fail with `output_token_limit`.

Each OpenAI request is limited to 240,000 bytes, which keeps it below the long-context pricing threshold. Large components can therefore need more exchanges than with Claude CLI.

Before a call, Analyzer reserves the cost of the largest input and output the call may use. For the output it takes your limit, or the model maximum if you set none. The default Sol model is priced at USD 2.50 per million input tokens (including possible cache-write charges) and USD 10 per million output tokens. A reservation can prevent a call even if the answer would have been short. The approved budget still applies.

An OpenAI `--model` value must match the selected survey model or its requested alias. Claude role flags and `--reasoning-model` are rejected on this adapter; use a model profile for per-role OpenAI settings. Before a paid run, check the [official model page](https://developers.openai.com/api/docs/models/gpt-6.1-sol) and [pricing table](https://developers.openai.com/api/docs/pricing).

## Codex CLI profile

At standard depth, Codex CLI uses low reasoning effort for trust boundaries, controls, evidence checks, consolidation, fix proposals and report writing. Architecture, STRIDE and test case investigation keep medium effort. Reconnaissance and the quick and thorough settings follow the Codex API profile above.

`codex-cli` uses the same installed model aliases as `codex`, through Codex CLI 0.163.0 or newer and its ChatGPT login. The account/workspace must allow the selected model. It does not use `OPENAI_API_KEY` and cannot enforce or report a dollar charge. It defaults to 1,000 model exchanges, four hours, and at most four components at a time. Use `--max-calls` and `--max-duration`; `--budget`, profile `budget`, and `max_output_tokens` are rejected. See [setup and limitations](profiles.md#use-your-chatgpt-plan-with-codex-cli).

## Claude profile

`claude` uses the Claude CLI and its configured login or external credentials. The built-in model profile records the existing role defaults for `quick`, `standard`, and `thorough`. Repository-dependent controller adjustments and supported environment overrides still apply unless a user model profile explicitly overrides that role's model. Explicit `--model` and supported per-role CLI flags take precedence. Organization restrictions still apply.

`--reasoning-model` selects the models for the survey, triage, and merging together. Other roles keep their models. `--model` and the single-role flags such as `--stride-model` take precedence. Only the `claude` profile accepts this option; with the other profiles, use a model profile.

| Value | Survey | Triage | Merging |
| --- | --- | --- | --- |
| `sonnet-economy` | Sonnet | Sonnet | Sonnet |
| `sonnet` | Sonnet | Sonnet | Sonnet |
| `opus-cheap` | Sonnet | Sonnet | Opus |
| `opus` | Opus | Opus | Opus |

Sonnet is `claude-sonnet-5-5`, Opus is `claude-opus-5-5`. Without the option, `quick` and `standard` use `sonnet-economy`, and `thorough` uses `opus`. `haiku-economy` is an older name for `sonnet-economy`. Opus costs more than Sonnet; the [depth comparison](#choosing-a-depth) shows the effect on `thorough`.

Reconnaissance uses Sonnet (`claude-sonnet-5-5`) at every depth by default. This can increase cost and runtime compared with the earlier Haiku default; the effect on cost and assessment quality has not been measured in the comparison below. Existing budget limits and explicit model overrides still apply. Set `APPSEC_RECON_SCANNER_MODEL=haiku` for one run, or override `roles.recon_scanner.model` in a user model profile, to select Haiku.

Users can set models and reasoning effort in their own Claude model profiles. The adapter does not expose `max_output_tokens`; a Claude profile containing that field is rejected. The USD budget and existing execution bounds remain in force.

The independent evidence verifier stays on Sonnet in the built-in Claude profile, including at `thorough` depth. Only thorough requires the [additional exploitation evidence](security-assessment.md#how-the-results-come-together); quick and standard retain the existing review. Operator model overrides still apply. This refinement has not been measured in the comparison below.

### Choosing a depth

Start with `standard`. Use `quick` for a fast first overview, and `thorough` when you want the widest coverage and can pay about two to three times as much as for `standard`. [What each depth does](profiles.md#what-each-depth-does) lists the settings behind each depth.

On 2026-10-26 and 2026-10-27, one run per depth assessed the same Juice Shop source (about 820 source files) with the `claude` profile:

| | `quick` | `standard` | `thorough` |
| --- | ---: | ---: | ---: |
| Cost | USD 8.17 | USD 14.71 | USD 39.74 |
| Time | 22 minutes | 41 minutes | 1 hour 36 minutes, including earlier attempts that `--resume` continued |
| Findings in the register | 51 | 104 | 147 |
| Critical and High findings | 24 | 35 | 50 |
| Verification results | none | 31 findings, 3 controls, 14 undecidable | 49 findings, 6 controls, 1 partial, 28 undecidable |
| Confirmed abuse cases | not checked | 6 of 14, 4 not checked because of the limit | 8 of 14 |

`quick` found the most severe known problems of this application: SQL injection in login and product search, code execution through the stored user name, XXE and path traversal in file uploads, server-side request forgery, and the JWT signing key in the source code. It missed code execution in B2B orders, which both other depths rated High, and problems with two-factor authentication, CAPTCHA, and the metrics endpoint. It runs no verification and checks no abuse cases, so its findings rest on the survey and the scanners alone.

`standard` found all of these problems, verified the main security aspects, and checked abuse cases. At USD 0.14 per finding, it had the lowest cost per finding.

`thorough` reported the widest coverage: 61 instead of 48 weakness types (CWEs), including an open redirect, unsigned coupon codes, and missing WebSocket handshake authentication that no other depth reported. With Claude, it uses Opus for the survey and for verification, which caused most of the additional cost. Each additional Critical or High finding cost about USD 1.70. The run needed about USD 40, which is the default budget of this depth. When the budget runs short, Analyzer skips later checks, such as verification and abuse cases, to complete the report. Check the run summary for skipped work before treating a completed report as fully verified.

Read the counts with care:

- More findings do not mean as many more weaknesses. In the thorough run, several problems appear two or three times, for example once from the survey and once from verification under another weakness type.
- The same problem can get a different severity in another run. Code execution through the stored user name was Critical in `quick` and `thorough`, but High in `standard`.
- Every run rated a request field as Critical that a scanner rule reported, although the application overwrites that field with the signed-in user before it is used. Where verification sees such a protection, the report marks the finding as contradicted by verification. `quick` runs no verification and shows no such mark.
- Abuse-case results also varied. Two attack chains that `standard` confirmed as Critical stayed unresolved in `thorough`, although both runs used the same model for this check.
- In these runs, `standard` checked at most three business rules. It now checks all built-in rules, at a few cents per rule.

These are single runs on one application, not a benchmark. Costs and results depend on the project, models, limits, budget, and retries.

## Compatibility and qualification

Existing `--host claude-cli` and `--host openai` calls remain supported. The old `--host openai --profile codex-quick|codex-standard|codex-thorough` forms also remain supported when their suffix matches `--assessment-depth`. Prefer `--profile codex` with a separate depth for new commands. If both profile and host are supplied, they must select the same adapter; conflicts fail before host preflight or repository retrieval.

`--org-profile` selects separate organization assessment settings. The requirements audit continues to use `--host claude-cli`.

The `codex`, `codex-cli`, `lite`, and `bedrock` profiles have not completed live end-to-end qualification at any depth. User model combinations also remain unqualified. The legacy generic gateway remains unavailable through the CLI; the separate LiteLLM adapter uses an explicitly configured operator connection. See [LiteLLM and Bedrock setup](providers.md) for model prefixes, authentication, pricing and limits.
