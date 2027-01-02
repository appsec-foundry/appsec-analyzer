"""Terminal colour and logo, laid out like AppSec Analyzer's.

Adapted from AppSec Analyzer's ``scripts/renderers/term_style.py``: the same
roles and logo shape, but the logo and the accents are red where the Analyzer's
are turquoise, so the two tools are told apart at a glance. Status and severity
keep the Analyzer's colours. One rule decides whether a stream gets colour:

1. ``NO_COLOR`` (any non-empty value) disables colour.
2. ``FORCE_COLOR`` (non-empty, not ``0``) enables it.
3. ``TERM=dumb`` disables it.
4. Otherwise colour follows ``stream.isatty()``.

Off a terminal every helper returns its text unchanged, so logs, CI output and
the tests that read them see plain text. ``COLORTERM=truecolor`` or ``24bit``
selects the 24-bit palette; any other terminal gets the 16 base colours.

Callers colour text only after ``preflight.printable`` has removed control
characters from it, so escape sequences on the terminal come only from here
(VER-005).
"""

from __future__ import annotations

import os
import shutil
import sys
import textwrap
from collections.abc import Mapping
from typing import IO

from .invocation import called_as

RESET = "\033[0m"
TAGLINE = "Verifies assessment findings against a running app"

# role -> (24-bit RGB, base-16 SGR). Status and severity as in AppSec Analyzer;
# accent, agent and the logo in red and rose tones instead of its turquoise and
# lavender. The accent is a light rose, so it is not read as critical.
_PALETTE: dict[str, tuple[tuple[int, int, int], str]] = {
    "accent": ((238, 150, 172), "95"),
    "agent": ((206, 150, 214), "35"),
    "ok": ((143, 209, 158), "32"),
    "warn": ((240, 198, 110), "33"),
    "critical": ((236, 109, 118), "31"),
    "high": ((239, 150, 109), "91"),
    "medium": ((240, 198, 110), "33"),
    "low": ((124, 196, 228), "36"),
    "muted": ((109, 118, 134), "90"),
    "iris_rim": ((86, 22, 34), "31"),
    "iris": ((184, 52, 70), "31"),
    "iris_core": ((246, 150, 150), "91"),
    "iris_bracket": ((198, 108, 150), "35"),
}
_ATTRS = {"bold": "1"}
# White on a background, for the results that must not be missed. Without 24-bit colour from the fixed 256-colour
# table: viewers map the 16 base colours to their own shades, some too light for white text.
_BADGES: dict[str, tuple[str, str]] = {
    "verified_badge": ("38;2;255;255;255;48;2;182;35;36", "38;5;231;48;5;124"),
    "code_badge": ("38;2;255;255;255;48;2;27;124;131", "38;5;231;48;5;30"),
}


def color_enabled(stream: IO[str] | None, env: Mapping[str, str] | None = None) -> bool:
    """Whether output written to ``stream`` should carry colour."""
    env = os.environ if env is None else env
    if env.get("NO_COLOR"):
        return False
    force = env.get("FORCE_COLOR", "")
    if force and force != "0":
        return True
    if env.get("TERM") == "dumb":
        return False
    return is_terminal(stream)


# The widest a console line gets, as AppSec Analyzer's DEFAULT_COLUMNS: longer lines are hard to read on a wide
# window.
MAX_COLUMNS = 140
# The width assumed when no terminal tells its own, as AppSec Analyzer's UNKNOWN_COLUMNS: a viewer of piped output,
# such as a CI log, breaks a longer line at its own width, back at column 0.
UNKNOWN_COLUMNS = 120


def columns() -> int:
    """The terminal's width: ``COLUMNS``, else that of standard output or, when it is redirected, of standard
    error. Without a terminal to ask, as behind ``docker run`` without ``-t`` with colour forced, `UNKNOWN_COLUMNS`:
    80 columns would leave the progress grid too little room to wrap in."""
    width = shutil.get_terminal_size((0, 0)).columns
    if width <= 0:
        try:
            width = os.get_terminal_size(sys.__stderr__.fileno()).columns
        except (AttributeError, ValueError, OSError):
            width = 0
    return width if width > 0 else UNKNOWN_COLUMNS


def is_terminal(stream: IO[str] | None) -> bool:
    try:
        return bool(stream is not None and stream.isatty())
    except (AttributeError, ValueError):
        return False


def break_path(word: str, first: int, rest: int) -> list[str]:
    """A path in pieces of at most ``first``, then ``rest`` characters, each but the last ending in its separator.
    A name wider than a row stays whole."""
    pieces, width = [], first
    while len(word) > width:
        cut = max(word.rfind("/", 0, width), word.rfind("\\", 0, width)) + 1
        if cut <= 1:
            cut = next((i + 1 for i, ch in enumerate(word) if ch in "/\\" and i > 0), 0)
        if not cut or cut == len(word):
            break
        pieces.append(word[:cut])
        word, width = word[cut:], rest
    return [*pieces, word]


def trim_break(text: str, start: int, end: int) -> tuple[int, int]:
    """A row's span of ``text`` without the ``·`` left at its edge where a line breaks between two parts."""
    if start and text.startswith("· ", start):
        start += 2
    if end < len(text) and text.endswith(" ·", start, end):
        end -= 2
    return start, end


class Style:
    """Wrap text in colour for one output stream, or leave it untouched."""

    def __init__(self, enabled: bool, truecolor: bool = False) -> None:
        self.enabled = enabled
        self.truecolor = enabled and truecolor

    @classmethod
    def for_stream(cls, stream: IO[str] | None, env: Mapping[str, str] | None = None) -> Style:
        env = os.environ if env is None else env
        return cls(color_enabled(stream, env), env.get("COLORTERM", "").lower() in ("truecolor", "24bit"))

    def _sgr(self, role: str) -> str:
        if role in _ATTRS:
            return _ATTRS[role]
        if role in _BADGES:
            return _BADGES[role][0 if self.truecolor else 1]
        rgb, base = _PALETTE[role]
        return "38;2;{};{};{}".format(*rgb) if self.truecolor else base

    def __call__(self, text: str, *roles: str) -> str:
        """``text`` in the given roles (``"accent"``, ``"bold"`` …)."""
        if not self.enabled or not text or not roles:
            return text
        return f"\033[{';'.join(self._sgr(r) for r in roles)}m{text}{RESET}"

    def gradient(self, text: str, start: str, end: str) -> str:
        """``text`` blended from one role's colour to another's, per character."""
        if not self.enabled or not text:
            return text
        if not self.truecolor:
            return self(text, start)
        (r0, g0, b0), _ = _PALETTE[start]
        (r1, g1, b1), _ = _PALETTE[end]
        n = max(len(text) - 1, 1)
        parts = []
        for i, ch in enumerate(text):
            t = i / n
            rgb = (round(r0 + (r1 - r0) * t), round(g0 + (g1 - g0) * t), round(b0 + (b1 - b0) * t))
            parts.append("\033[38;2;{};{};{}m{}".format(*rgb, ch))
        return "".join(parts) + RESET


def logo(st: Style, detail: str, width: int | None = None) -> list[str]:
    """The three-line logo of AppSec Analyzer, in red, with the command typed, the Verifier's tagline and ``detail``.

    Shown only on a terminal. With ``width``, a ``detail`` too long for that many
    columns continues on further lines under its own column.
    """
    indent = 14  # The iris and its brackets before the text column.
    pieces = [detail]
    if width is not None and indent + len(detail) > width:
        pieces = textwrap.wrap(detail, width - indent, break_on_hyphens=False) or [detail]
    bracket = lambda text: st(text, "iris_bracket")  # noqa: E731
    rim = lambda text: st(text, "iris_rim")  # noqa: E731
    top = rim("▄") + st("█", "iris") + rim("▄")
    middle = rim("█") + st("█", "iris") + st("█", "iris_core") + st("█", "iris") + rim("█")
    bottom = rim("▀") + st("█", "iris") + rim("▀")
    name = st(st.gradient(called_as(), "iris", "iris_bracket"), "bold")
    return [
        f"   {bracket('╭')}  {top}  {bracket('╮')}  {name}",
        f"   {bracket('│')} {middle} {bracket('│')}  {st(TAGLINE, 'muted')}",
        f"   {bracket('╰')}  {bottom}  {bracket('╯')}  {st(pieces[0], 'muted')}",
        *(" " * indent + st(piece, "muted") for piece in pieces[1:]),
    ]
