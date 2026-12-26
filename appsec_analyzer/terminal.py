"""Shared terminal field formatting for public commands."""

import re
import traceback
from pathlib import Path

# The README section that says how to report a defect and what to leave out. Fixed text: nothing about the
# run goes into the address, because opening it would already send that to GitHub.
REPORT_URL = "https://github.com/appsec-foundry/appsec-analyzer#report-a-problem"


def field(value: object) -> str:
    """Keep repository-controlled names and scanner text on one terminal line."""
    return re.sub(r"\s+", " ", re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", str(value))).strip()[:240]


def frame_path(filename: str) -> str:
    """A traceback frame's file relative to the installation, or its last two parts outside it."""
    path, root = Path(filename).resolve(), Path(__file__).resolve().parent.parent
    if path.is_relative_to(root / "appsec_analyzer") or path.is_relative_to(root / "scripts"):
        return path.relative_to(root).as_posix()
    return "/".join(path.parts[-2:])


def code_location(error: BaseException) -> str:
    """The function and line of Analyzer's own code where an exception arose, or "" when none of it is involved.

    The path is relative to the installation, so it names the place without the user's home directory.
    """
    package = Path(__file__).resolve().parent
    for frame in reversed(traceback.extract_tb(error.__traceback__)):
        path = Path(frame.filename).resolve()
        if path.is_relative_to(package) or path.is_relative_to(package.parent / "scripts"):
            return f"{frame.name} ({path.relative_to(package.parent).as_posix()}:{frame.lineno})"
    return ""


def error_summary(error: BaseException) -> str:
    """An unexpected exception on one terminal line: its type, its message and where it arose."""
    message, where = field(error), code_location(error)
    return type(error).__name__ + (f": {message}" if message else "") + (f" in {where}" if where else "")


def report_hint() -> str:
    """The installed version and where to report a possible defect; the address stands on its own line."""
    from appsec_analyzer.version_info import describe

    return f"possible defect in Analyzer {describe()}; what to include:\n{REPORT_URL}"
