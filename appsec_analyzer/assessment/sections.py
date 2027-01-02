"""The run's coloured console view: phases and steps as titled rules, with their results in columns below.

Phase, progress and times stand once in the rule that opens a phase or a step, such as
``── Step 5.2 · Component survey ───── ━━── ~15% · 5m · ~36m left``, instead of on every row. Without colour the
console keeps its grid, whose rows each stand on their own in a searched or parsed log.

This module only lays out text. `console._AssessmentConsole` decides what is said and when.
"""

from __future__ import annotations

import re
import textwrap
from typing import Callable

# The time stamp and two spaces before a row, and the mark and its space before the row's text.
_STAMP = 10
_TEXT = _STAMP + 2
# Where a row's results start, and the room for its duration and the run's share at the right edge.
_RESULTS = 54
_TIME_WIDTH = 8
_SHARE_WIDTH = 7
# Narrower rows join their parts instead of setting them in columns.
_COLUMNS_MIN = 100
_BAR_WIDTH = 12

_TOOK = re.compile(r"(?:\d+m)?\d+s")
_POSITION = re.compile(r"\d+/(?:\d+|\?) ")
_FINDINGS = re.compile(r"(\d+) findings?")
_NONE_FOUND = re.compile(r"\w[\w/ ]* 0")
_MODELS = re.compile(r" ?\(([^()]*)\)$")
_CHECKS = re.compile(r"(\d+) component check results?\b.*")
_LIST_ENTRY = re.compile(r"\S+ {2,}")
_PART_ROLES = ((re.compile(r"\d+ confirmed"), "ok"), (re.compile(r"\d+ unclear"), "warn"))
_QUIET = re.compile(r"\d+ refuted\b.*|\d+ checks|.* tokens\b.*")
_NONE = "  – none"

# One output line: whether it carries the time stamp, and its text.
Line = tuple[bool, str]
# The run's share, elapsed and remaining time, as the grid's columns name them.
Run = tuple[str, str, str]


class Sections:
    """Lays out one run's rows; remembers which step's heading they stand under."""

    def __init__(self, st, width: Callable[[], int], wrap: Callable, spent: re.Pattern) -> None:
        self.st, self._width, self._wrap, self._spent = st, width, wrap, spent
        # The method whose heading was last, whether this phase had one, and whether a row was written yet.
        self.step, self.stepped, self.begun = "", False, False

    @property
    def width(self) -> int:
        return max(30, self._width())

    def _paint(self, text: str, *roles: str) -> str:
        """`text` in `roles`, with the amount of a budget figure in its own colour."""
        text = text.replace("\xa0", " ")
        pieces, end = [], 0
        for found in self._spent.finditer(text):
            pieces += [self.st(text[end : found.start()], *roles), self.st(found[1], "accent")]
            pieces.append(self.st(found[2], *(role for role in roles if role == "warn")))
            end = found.end()
        return "".join(pieces) + self.st(text[end:], *roles)

    def _pieces(self, text: str, first: int, rest: int) -> list[str]:
        """`text` wrapped between its parts; a budget figure stays whole."""
        kept = self._spent.sub(lambda found: found[0].replace(" ", "\xa0"), text)
        return self._wrap(kept, max(first, 10), max(rest, 10)) if len(kept) > first else [kept]

    def _below(self, indent: int, lines: list[str]) -> list[Line]:
        return [(False, " " * indent + line) for line in lines]

    def _quiet(self, text: str) -> list[Line]:
        """Muted lines under a title."""
        room = self.width - 3
        return self._below(
            3,
            [
                self._paint(piece, "muted")
                for line in text.split("\n")
                if line
                for piece in self._pieces(line, room, room)
            ],
        )

    def _results(self, text: str, quiet: bool) -> str:
        """A line of results: counts stand out, tokens and refuted hits step back."""
        painted = []
        for part in text.split(" · "):
            role = next((role for pattern, role in _PART_ROLES if pattern.fullmatch(part)), "")
            if role:
                painted.append(self.st(part, role))
            elif _FINDINGS.fullmatch(part.strip()):
                painted.append(self.st(part, "bold"))
            elif quiet or part == _NONE or _QUIET.fullmatch(part.replace("\xa0", " ")):
                painted.append(self._paint(part, "muted"))
            else:
                painted.append(self._paint(part))
        return self.st(" · ", "muted").join(painted)

    # Phases and steps

    def _rule(self, name: str, role: str, line: str, line_role: str, share: float, run: Run) -> list[Line]:
        """A title in a rule across the window that ends with the run's progress and times."""
        done, elapsed, left = run
        times = " · ".join(part for part in (done, elapsed, left and f"{left} left") if part)
        bar = "" if done == "planning" else self.st.bar(round(100 * share), 100, _BAR_WIDTH) + " "
        used = 3 + len(name) + 1 + 1 + len(times)
        rule = self.width - used - (_BAR_WIDTH + 1 if bar else 0)
        if rule < 2:
            bar, rule = "", self.width - used
        title = f"{self.st(line * 2, line_role)} {self.st(name, role, 'bold')} "
        if rule < 1:
            return [(False, title.rstrip()), *self._quiet(times)]
        return [(False, f"{title}{self.st(line * rule, 'muted')} {bar}{self.st(times, 'muted')}")]

    def start(self, name: str, detail: str, share: float, run: Run) -> list[Line]:
        """A phase's title and what it does."""
        lines = [(False, "")] if self.begun else []
        self.step, self.stepped, self.begun = "", False, True
        lines += self._rule(name, "accent", "━", "accent", share, run)
        return lines + self._quiet(_MODELS.sub(r" · \1", detail).removeprefix(" · "))

    def heading(self, method: str, name: str, explanation: str, detail: str, share: float, run: Run) -> list[Line]:
        """A step's title and what it does; `detail` is what its start says beyond that it started."""
        self.step, self.stepped, self.begun = method, True, True
        lines = [(False, ""), *self._rule(name, "agent", "─", "muted", share, run)]
        for line in textwrap.wrap(explanation, self.width - 3, break_on_hyphens=False):
            lines += self._quiet(line)
        first, *more = detail.split("\n")
        return lines + self._quiet("\n".join([_MODELS.sub(r" · \1", first), *more]))

    def done(self, name: str, detail: str, run: Run) -> list[Line]:
        """A phase's last row."""
        lines = [(False, "")] if self.stepped else []
        self.step, self.stepped = "", False
        took, *parts = detail.split(" · ")
        return lines + self._columns(f"{name} done", ("ok", "bold"), parts, took, run)

    # Rows

    def row(self, event: str, method: str, detail: str, run: Run) -> list[Line]:
        """A row of the current phase; `method` names what it belongs to and is said where no heading says it."""
        self.begun = True
        said = method if method != self.step else ""
        if event in ("⚠", "↻"):
            return self._text(event, "warn", f"{said} · {detail}" if said else detail, "warn")
        parts = detail.replace("\n", " · ").split(" · ")
        took = next((part for part in parts[1:] if _TOOK.fullmatch(part)), "")
        rest = [part for part in parts[1:] if part != took]
        if method and parts[0] == "done":
            # What a step found comes before how much it looked at.
            rest.sort(key=lambda part: not _FINDINGS.fullmatch(part))
            return self._columns(f"{method} done", ("ok", "bold"), rest, took, run)
        if method == "Scanners" and " hit" in parts[0]:
            return self._columns(parts[0], (), [part for part in rest if not _NONE_FOUND.fullmatch(part)], took, run)
        if method == "Evidence":
            return self._columns(parts[0], (), rest, took, run)
        if method == "Code checks":
            for index in (2, 3):
                if checks := _CHECKS.fullmatch(" · ".join(parts[index:])):
                    # An aspect of the verification, after its last row; a cost stands between its counts.
                    counts = [parts[1], f"{checks[1]} checks", *parts[2:index]]
                    return self._columns(parts[0], (), counts, "", None)
        if event == "✓":
            name = f"{said} · {parts[0]}" if said else parts[0]
            return self._columns(name, (), rest, took, run, quiet=method == "Code checks")
        # A start only matters until its result comes.
        roles = ("muted",) if detail.startswith("started · ") else ()
        return self._text("·", "muted", detail, *roles, lead=said)

    def _mark(self, mark: str, role: str) -> str:
        """A mark; the cursor then moves to the text, since some terminals draw a mark two cells wide."""
        return f"{self.st(mark, role)} \033[{_TEXT + 1}G"

    @staticmethod
    def _counted(part: str) -> str:
        """A finding count set right in its column."""
        found = _FINDINGS.fullmatch(part)
        if not found:
            return part
        return f"{found[1]:>3}{part[len(found[1]) :]}" if int(found[1]) else _NONE

    def _name(self, text: str, *roles: str) -> str:
        """A row's name; its position, such as ``2/9``, steps back."""
        if not roles and (position := _POSITION.match(text)):
            return self.st(position[0], "muted") + text[position.end() :]
        return self.st(text, *roles)

    def _columns(
        self, name: str, roles: tuple[str, ...], parts: list[str], took: str, run: Run | None, *, quiet: bool = False
    ) -> list[Line]:
        """A result row: name, results, duration and the run's share in columns, or joined in a narrow window.

        Without `run` it details the row above and has neither a mark nor a share.
        """
        head = self._mark("✓", "ok") if run else "  "
        if self.width < _COLUMNS_MIN:
            room = self.width - _TEXT
            pieces = self._pieces(" · ".join([name, *parts, *([took] if took else [])]), room, room)
            first = pieces[0]
            if first.startswith(name):
                first = self._name(name, *roles) + self._paint(first[len(name) :])
            return [(True, head + first), *self._below(_TEXT, [self._paint(piece) for piece in pieces[1:]])]
        edge = self.width - _TIME_WIDTH - _SHARE_WIDTH
        text = " · ".join([*map(self._counted, parts[:1]), *parts[1:]])
        results = self._pieces(text, edge - _RESULTS, edge - _RESULTS) if text else []
        names = [name]
        if len(name) > _RESULTS - _TEXT - 2 and text:
            # A name longer than its column takes rows of its own.
            names = textwrap.wrap(name, edge - _TEXT, break_on_hyphens=False)
            results = [*[""] * len(names), *results]
        lines = []
        for index in range(max(len(names), len(results))):
            line, used = "", _TEXT
            if index < len(names):
                line = self._name(names[index], *roles) if index == 0 else self.st(names[index], *roles)
                used += len(names[index])
            if index < len(results) and results[index]:
                line += " " * (_RESULTS - used) + self._results(results[index], quiet)
                used = _RESULTS + len(results[index])
            if index == 0 and run:
                share = "" if run[0] == "planning" else run[0]
                if end := f"{took:>{_TIME_WIDTH}}{share:>{_SHARE_WIDTH}}".rstrip():
                    line += " " * max(1, edge - used) + self.st(end, "muted")
            lines.append(line)
        return [(True, head + lines[0]), *self._below(_TEXT, lines[1:])]

    def _text(self, mark: str, mark_role: str, detail: str, *roles: str, lead: str = "") -> list[Line]:
        """A row of running text; further lines, such as a list's entries, follow under it."""
        room = self.width - _TEXT
        if not lead and detail.startswith(("Merge · ", "Injection · ", "Dataflow · ")):
            lead, _, detail = detail.partition(" · ")
        first, *entries = detail.split("\n")
        pieces = self._pieces(first, room - (len(lead) + 2 if lead else 0), room)
        lines = [(self.st(lead, "bold") + "  " if lead else "") + self._paint(pieces[0], *roles)]
        lines += [self._paint(piece, *roles) for piece in pieces[1:]]
        for entry in entries:
            if found := _LIST_ENTRY.match(entry):
                hang = " " * min(len(found[0]), room // 2)
                wrapped = textwrap.wrap(entry, room, subsequent_indent=hang, break_on_hyphens=False)
            else:
                wrapped = self._pieces(entry, room, room)
            lines += [self._paint(piece, *roles) for piece in wrapped]
        return [(True, self._mark(mark, mark_role) + lines[0]), *self._below(_TEXT, lines[1:])]

    # The terminal's live area

    # Where the live area's rows start, such as the bars of the components at work.
    LIVE_INDENT = _STAMP

    def live(self, spinner: str, share: float, run: Run, detail: str) -> str:
        """The status line, rewritten in place: spinner, progress, times and what runs right now."""
        done, elapsed, left = run
        times = " · ".join(part for part in (done, elapsed, left and f"{left} left") if part)
        bar = "" if done == "planning" else self.st.bar(round(100 * share), 100, _BAR_WIDTH) + " "
        used = _TEXT + (_BAR_WIDTH + 1 if bar else 0) + len(times) + 2
        pieces = self._pieces(detail, self.width - used, self.width - _TEXT) if detail else [""]
        head = f"{self.st(spinner, 'accent')} {bar}{self.st(times, 'muted')}  {self._paint(pieces[0])}"
        return "\n".join([head, *(" " * _TEXT + self._paint(piece) for piece in pieces[1:])])
