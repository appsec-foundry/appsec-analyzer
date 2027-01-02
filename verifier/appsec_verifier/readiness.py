"""The `check` command (VER-091): which tests this machine is ready for, without an assessment or a target.

It looks at what is installed and configured, contacts nothing, makes no model call and installs nothing. AppSec
Analyzer reads the JSON form at the start of an assessment, so a missing part can be added before the tests.
"""

from __future__ import annotations

import json
import os
import sys
from collections.abc import Callable
from dataclasses import asdict, dataclass

from .agent import HostUnavailable
from .agent.profiles import resolve
from .auth import browser_login
from .tools.browser import BrowserUnavailable, ProofBrowser


@dataclass(frozen=True)
class Part:
    """One part of the installation. `without` says what a run lacks while it is missing, `detail` what was found
    or, when it is not ready, why and how to fix it."""

    name: str
    ready: bool
    without: str
    detail: str


def _model(profile: str, environ) -> tuple[bool, str]:
    try:
        _, info = resolve(profile, environ=environ, check_access=False)
    except HostUnavailable as exc:
        return False, f"{profile}: {exc}"
    return True, f"{profile} · {info['runtime']} · {info['auth']} (not tested against the provider)"


def _proof_browser() -> tuple[bool, str]:
    try:
        ProofBrowser.check_available()
    except BrowserUnavailable as exc:
        return False, str(exc)
    return True, "Playwright and Google Chrome"


def _sign_in() -> tuple[bool, str]:
    why = browser_login.unavailable()
    return why is None, why or "Playwright, Google Chrome and a display"


def parts(profile: str, environ=None) -> list[Part]:
    checks: tuple[tuple[str, str, Callable[[], tuple[bool, str]]], ...] = (
        ("Model", "no finding can be tested", lambda: _model(profile, os.environ if environ is None else environ)),
        ("XSS tests", "cross-site scripting cannot be confirmed, and reports have no screenshots", _proof_browser),
        ("Browser sign-in", "test accounts need an identities file or a pasted session", _sign_in),
    )
    found = []
    for name, without, check in checks:
        ready, detail = check()
        found.append(Part(name, ready, without, detail))
    return found


def check_command(profile: str, *, as_json: bool = False) -> int:
    """Print the parts; exit 2 when the model is not ready, because then no finding can be tested."""
    from . import cli
    from .term_style import Style

    found = parts(profile)
    usable = found[0].ready
    if as_json:
        print(json.dumps({"kind": "readiness", "ok": usable, "parts": [asdict(part) for part in found]}))
        return cli.EXIT_OK if usable else cli.EXIT_BLOCKED
    st = Style.for_stream(sys.stdout)
    rows: list[tuple] = []
    for part in found:
        if part.ready:
            rows.append((part.name, f"ready ({part.detail})", ""))
        else:
            rows.append((part.name, f"not ready: {part.detail}. Without it, {part.without}.", "warn"))
    print("\n".join([*cli._title(st, "check"), *cli._facts(st, rows, width=15)]))
    return cli.EXIT_OK if usable else cli.EXIT_BLOCKED
