# Platform security settings

`appsec-analyzer platform-settings URL` checks security settings of a repository on github.com, gitlab.com, or a self-hosted GitLab without model calls. It sends read requests to the platform API. It sends no source code and writes nothing to the repository or the platform.

```sh
appsec-analyzer platform-settings https://github.com/your-org/your-project
appsec-analyzer platform-settings https://gitlab.com/your-group/your-project --token-env GITLAB_READ_TOKEN --yaml
appsec-analyzer platform-settings https://gitlab.example.com/your-group/your-project
```

Replace the example URLs with your own repository. `--json` and `--yaml` are mutually exclusive. The URL must be an HTTPS or SSH URL of a repository on one of these hosts. Local paths and other hosts are rejected.

## Self-hosted GitLab

Analyzer reads the destination host from the repository URL. When `GITLAB_HOST` is unset, it first tries the GitLab project API on that host without a token. A recognizable project response identifies the platform. A private project can require the read-only token you explicitly supply with `--token-env` or, in an assessment, `--platform-token-env` or the Git token you named with `--git-token-env`. If the host or project cannot be identified or read, the check fails and an assessment treats the settings as unknown; a missing host variable does not skip the check. The Git read-access preflight is a separate check.

You can still set `GITLAB_HOST` to identify a known GitLab instance directly, such as `gitlab.example.com`. Other custom hosts then stay unsupported. Analyzer never takes the platform host from repository files. Platform detection does not change Git authentication: automatic use of `GITLAB_TOKEN` still requires `gitlab.com` or the host in `GITLAB_HOST`; `--git-token-env GITLAB_TOKEN` selects it explicitly for Git access.

Requests go to port 443 of that host, so URLs with their own port are rejected. A self-hosted host passes the same checks as Git retrieval before every request: `APPSEC_URL_ALLOWLIST` applies, and addresses such as loopback or link-local are refused. Private addresses are allowed. If your proxy settings apply to the host, the proxy reaches it and only the allow-list applies. For a private certificate authority, add it to the certificates your system trusts.

Settings your version or license does not offer or return are reported as `not checkable`. The reason can read `missing permission`, because Analyzer cannot always tell a missing feature from missing access.

## Token

Without `--token-env`, only publicly readable data is checked. Many settings need more access, so expect `not checkable` results for them.

`--token-env NAME` reads the token from the environment variable `NAME`. Use a read-only token. The command fails if the variable is unset or empty. Analyzer sends the token only to the platform host, refuses redirects to another host, and does not write it to results, logs, or diagnostics. It never takes a token from repository files or from an existing command-line login.

For GitHub, a fine-grained token with read access to `Metadata` and `Administration` covers the Actions and branch protection checks. Secret scanning and push protection are visible only with repository admin or organization security manager access. GitLab roles are not yet confirmed; see the open points in the [check catalog](internal/contracts/platform-security-settings.md#open-points).

## Results

Each check reports one state:

| State | Meaning |
| --- | --- |
| `set` | The setting is configured. It does not show that the setting works or that no bypass exists. |
| `not set` | Every source for the check was readable and none enforces it. |
| `not checkable` | Analyzer could not read the setting. The reason is `missing permission`, `feature not offered by the platform or plan`, or `platform error`. |

A setting that cannot be read never counts as `set` or `not set`. A missing field and an empty answer count as unreadable when the platform also returns them to callers with too little access.

For GitLab, Analyzer checks every matching protected-branch rule before reporting that force pushes are blocked. If a page is unreadable or more than 20 pages of 100 rules are needed, the result is `not checkable`.

The checks, their IDs, and what counts as `set` are listed in the [check catalog](internal/contracts/platform-security-settings.md). The result names the platform, repository, visibility, access level, and check time. It describes the settings at that time, not the code, and is not a release approval.

## In a scan

`assess` runs the same checks as the Platform Security Settings phase, after the context is captured and before the architecture analysis. It checks every repository you selected as a URL on github.com, gitlab.com, or a self-hosted GitLab. When `GITLAB_HOST` is unset, other selected URL hosts are tried as GitLab candidates. A local checkout is shown as skipped and sends no request, even if its Git remote points to GitHub or GitLab. Add `--platform-token-env NAME` to use a read-only token from an environment variable. Without it, the check uses the Git token you named with `--git-token-env NAME` (or `APPSEC_GIT_TOKEN_ENV`), so one token can serve both when it may read the repository and the API. On GitLab, that means the scopes `read_repository` and `read_api`. A Git token that you did not name, such as `GITLAB_TOKEN`, `GIT_TOKEN`, or `APPSEC_GIT_TOKEN`, is never used for this check. Without any of these tokens, only public data is checked. Before the first request, the start check names the variable it uses. A token goes to one host only. With repositories on several hosts, including unconfirmed candidates, `--platform-token-env` stops the run at the start, and a named Git token is not used for this check, which then reads public data only. A check that fails is recorded as unknown and does not stop the scan. The start check names the cause; when the repository is not readable without a token, it names `--platform-token-env`.

Before the first request, the phase prints the platform host. It saves results in the private working directory and reuses them on resume, also when the resumed run adds a token; the start check then says that the token applies only to a new run. After an Analyzer update or a changed limit, the phase checks again. If nothing but the time differs, it keeps the earlier result and its check time, so finished steps are not repeated. To try a token without model calls, run `appsec-analyzer platform-settings URL --token-env NAME` first.

Control analysis and the survey receive only fixed fields: check ID, state, reason, repository, access level, and check time. Platform free text does not reach a model. These roles must treat unreadable or unchecked settings as unknown. Settings alone cannot prove a finding or control. Other roles receive no platform results. In a combined scan, the summary lists all checked repositories without assigning them to components.

The Management Summary shows in the table Platform & Deployment Checks which settings are set, not set or unreadable. The report also names the outcome in one line under Scope and lists the settings in the appendix Platform and Deployment Checks. Settings that are not set come first. If no setting could be read, the report says that their state is unknown and what access is missing. For a local checkout, Scope says that the check did not run and why. The model stores the result in `meta.platform_security_settings`.

## Limits

Administrator access, webhooks, and deploy keys are not checked. Only github.com, gitlab.com, and self-hosted GitLab are supported; GitHub Enterprise is not. Custom ports are unsupported. Identifying a host from its project API does not prove who operates it or authorize sending an ambient token. The self-hosted check has been tested offline only.
