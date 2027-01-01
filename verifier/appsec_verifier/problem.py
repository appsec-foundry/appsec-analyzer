"""What the user sees when an unexpected error ends a command, and where to report a possible defect.

The address is fixed: nothing about the run goes into it, because opening it would already send that to GitHub.
An error's text can hold a credential or target data (VER-016), so the message names its type and the
Verifier's own code locations only.
"""

from __future__ import annotations

import os
import traceback
from pathlib import Path

from .version_info import version_string

REPORT_URL = "https://github.com/appsec-foundry/appsec-analyzer/blob/main/verifier/README.md#report-a-problem"
TRACEBACK_VARIABLE = "APPSEC_VERIFIER_TRACEBACK"
MAX_LOCATIONS = 3
_PACKAGE = Path(__file__).resolve().parent


def report_hint() -> str:
    return f"possible defect in Verifier {version_string()}; what to include: {REPORT_URL}"


def _locations(error: BaseException) -> list[str]:
    """The Verifier's functions the error passed, innermost first, relative to the installation."""
    found = []
    for frame in reversed(traceback.extract_tb(error.__traceback__)):
        path = Path(frame.filename).resolve()
        if path.is_relative_to(_PACKAGE):
            found.append(f"{frame.name} ({path.relative_to(_PACKAGE).as_posix()}:{frame.lineno})")
    return found[:MAX_LOCATIONS]


def unexpected_error(error: Exception, kept: list[tuple[str, str]] | None = None) -> str:
    """The message for an exception no command handled. An error of the operating system with a known cause, such
    as a full disk, is no defect: it is shown with its cause and path, without the address. `kept` names what the
    run saved before it ended, as label and text."""
    if isinstance(error, OSError) and error.strerror:
        where = f": {error.filename}" if error.filename is not None else ""
        lines = [f"✗ The command stopped: {error.strerror}{where}"]
    else:
        lines = ["✗ The command stopped by an internal error", f"  - {type(error).__name__}"]
        lines += [f"  - in {location}" for location in _locations(error)]
        lines.append(f"  → Report bug: {report_hint()}")
    lines += [f"  → {label}: {text}" for label, text in kept or ()]
    if os.environ.get(TRACEBACK_VARIABLE) == "1":
        lines.append("".join(traceback.format_exception(error)).rstrip())
    return "\n".join(lines)
