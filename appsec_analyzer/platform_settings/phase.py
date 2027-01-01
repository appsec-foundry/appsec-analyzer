"""The Platform Security Settings phase of a scan (REQ-038).

The phase runs only for repositories the user selected as a supported GitHub or GitLab URL.
Nothing is derived from repository content, so a Git remote in a local checkout never starts it.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Callable, Sequence
from pathlib import Path

from appsec_analyzer.platform_settings.checks import CATALOG, MISSING_PERMISSION, NOT_CHECKABLE, NOT_SET, SET
from appsec_analyzer.platform_settings.service import PlatformSettingsError, check_platform_settings
from appsec_analyzer.platform_settings.source import SourceError, parse_repository, platform_hosts
from appsec_analyzer.terminal import field

ARTIFACT = "platform-settings.json"
SCHEMA_VERSION = 1
LOCAL = "local repository; give a GitHub or GitLab URL to check its platform settings"
UNSUPPORTED = (
    "URL is not recognized as a supported platform repository; "
    "if this is a self-hosted GitLab, set GITLAB_HOST to its host name"
)
FAILED = "the platform check could not finish"
# The start-check line of a skipped repository; the stored reason keeps the full text.
_SKIPPED = {"local_repository": "local checkout", "unsupported_platform": UNSUPPORTED}
# The start-check text of a denied read, by whether the user gave a platform token.
DENIED_ANONYMOUS = (
    "not readable without a token, treated as unknown; Git token not used, retry with --platform-token-env NAME"
)
DENIED_TOKEN = "not readable with your token, treated as unknown"
ANONYMOUS = "anonymously (public data only)"


def _failure(exc: PlatformSettingsError, token: str | None) -> str:
    """Why the check failed and what helps, for the start check only; the stored row keeps a fixed reason."""
    if exc.denied:
        return DENIED_TOKEN if token else DENIED_ANONYMOUS
    return f"could not be checked: {field(str(exc))}; treated as unknown"


def _platform_token(
    sources: Sequence[str], token_env: str | None, git_token_env: str | None
) -> tuple[str | None, str, str | None]:
    """The token for the platform requests, how the start check describes it, and a note on an unused Git token."""
    if token_env:
        token = os.environ.get(token_env, "").strip()
        if token:
            return token, "with your read-only token", None
    elif git_token_env and (token := os.environ.get(git_token_env, "").strip()):
        if len(platform_hosts(sources)) <= 1:
            return token, f"with the Git token you named ({field(git_token_env)})", None
        # One token goes to one host; the Git token stays with Git for a run on several hosts.
        return None, ANONYMOUS, f"Git token {field(git_token_env)} not used here: the repositories are on several hosts"
    return None, ANONYMOUS, None


def _anonymous(document: dict) -> bool:
    """Whether a saved result was checked, or failed, without a token."""
    for row in document["repositories"]:
        if not isinstance(row, dict):
            continue
        result = row.get("result") if row.get("status") == "checked" else row
        if isinstance(result, dict) and result.get("access") == "anonymous":
            return True
    return False


def _display(source: str) -> str:
    """The selection without any credentials a URL might carry."""
    return field(re.sub(r"(://)[^/@]*@", r"\1", source))


def _looks_like_url(source: str) -> bool:
    return "://" in source or source.startswith("git@")


def _short(source: str) -> str:
    """A local checkout by its folder name, which the run header already shows in full; a URL as selected."""
    return _display(source) if _looks_like_url(source) else field(Path(source).name or source)


def _checked(path: str, result: dict) -> tuple[str, str]:
    """The start check of a checked repository: its counts, naming the settings that are not set.

    ✓ when every setting is set, ⚠ when one is not set, otherwise ·. Titles come from the catalog.
    """
    summary, titles = result["summary"], dict(CATALOG)
    missing = [titles[row["id"]] for row in result["checks"] if row["state"] == NOT_SET and row["id"] in titles]
    tokenless = sum(row["state"] == NOT_CHECKABLE and row["reason"] == MISSING_PERMISSION for row in result["checks"])
    parts = [f"{summary[SET]} set"] if summary[SET] else []
    if missing:
        parts.append(f"{summary[NOT_SET]} not set ({'; '.join(missing)})")
    if summary[NOT_CHECKABLE]:
        unchecked = f"{summary[NOT_CHECKABLE]} not checkable"
        if tokenless and result["access"] == "anonymous":
            unchecked += (
                " without a read-only token"
                if tokenless == summary[NOT_CHECKABLE]
                else f" ({tokenless} without a read-only token)"
            )
        parts.append(unchecked)
    text = f"{path}: {', '.join(parts)}"
    return ("⚠" if missing else "·" if summary[NOT_CHECKABLE] else "✓"), text


def _reusable(path: Path, sources: Sequence[str]) -> dict | None:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    rows = document.get("repositories") if isinstance(document, dict) else None
    if document.get("schema_version") != SCHEMA_VERSION or not isinstance(rows, list):
        return None
    return (
        document
        if [row.get("source") for row in rows if isinstance(row, dict)] == [_display(s) for s in sources]
        else None
    )


def _without_times(document: dict) -> dict:
    """The document without the check times, to tell whether a repeated check found anything else."""
    rows = []
    for row in document["repositories"]:
        if isinstance(row, dict) and isinstance(result := row.get("result"), dict):
            row = {**row, "result": {key: value for key, value in result.items() if key != "checked_at"}}
        rows.append(row)
    return {**document, "repositories": rows}


def run_phase(
    sources: Sequence[str],
    directory: Path,
    *,
    token_env: str | None,
    resume: bool,
    say: Callable[[str, str], None],
    git_token_env: str | None = None,
) -> dict:
    """Check each selected URL once and keep the result for a resumed run.

    ``token_env`` names the platform token. Without it, the Git token the user named with
    ``git_token_env`` applies when all selected URLs are on one host; an ambient Git token never does.
    ``say(symbol, text)`` reports each step as a start check of the run.

    Model steps receive the result with its check time. A run that checks again although it takes over
    earlier steps, after a plugin change or with other limits, therefore keeps the saved result when
    only the time differs; a new time alone would repeat every step that received it (REQ-016).
    """
    target = directory / ARTIFACT
    token, access, unused = _platform_token(sources, token_env, git_token_env)
    if resume and (document := _reusable(target, sources)) is not None:
        note = "reusing the result of the interrupted run"
        if token and _anonymous(document):
            note += "; it was checked without a token, so the token you gave now applies only to a new run"
        say("·", note)
        return document
    if unused:
        say("·", unused)
    rows = []
    for source in sources:
        label = _display(source)
        try:
            repo = parse_repository(source)
        except SourceError:
            code, reason = (
                ("unsupported_platform", UNSUPPORTED) if _looks_like_url(source) else ("local_repository", LOCAL)
            )
            say("·", f"platform settings check skipped for {_short(source)} ({_SKIPPED[code]})")
            rows.append({"source": label, "status": "skipped", "reason": reason, "code": code})
            continue
        say("·", f"sending read requests to {repo.host} {access}; no source code")
        try:
            result = check_platform_settings(source, token)
        except PlatformSettingsError as exc:
            say("⚠", f"{field(repo.path)} {_failure(exc, token)}")
            rows.append(
                {
                    "source": label,
                    "status": "failed",
                    "reason": FAILED,
                    "code": "check_failed",
                    "access": "token" if token else "anonymous",
                }
            )
            continue
        say(*_checked(field(repo.path), result))
        rows.append({"source": label, "status": "checked", "result": result})
    document = {"schema_version": SCHEMA_VERSION, "repositories": rows}
    if (saved := _reusable(target, sources)) is not None and _without_times(saved) == _without_times(document):
        say("·", "same result as in the interrupted run, whose check time the report keeps")
        return saved
    from shared._atomic_io import atomic_write_json

    directory.mkdir(mode=0o700, exist_ok=True)
    atomic_write_json(target, document)
    return document
