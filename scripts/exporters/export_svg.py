"""Standalone, model-free SVGs for finding data flows and abuse cases in a validated assessment (REQ-014).

Each diagram explains itself without the report. A data flow reads from top to bottom: the entry route and
parameter, the code lines the input passes inside their functions, the safeguard and why it fails, the
vulnerable code with the attacker-controlled value marked, and the fix. Every injection finding (REQ-009) gets
one; without a trace or cited input paths it shows the affected code and marks the input, the path and the
safeguard as not established, without bridging the gap. An abuse case is a sequence diagram:
one column per party, one arrow per attacker step, and a note per step with its result, the finding that makes
it possible, why an open step is open, and the fix that breaks the chain. Its file name carries the case ID
and, after an underscore each, the findings of its steps.

All text is model or repository text and stays plain SVG text; ElementTree escapes it.
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from collections.abc import Iterator
from dataclasses import asdict

from renderers import finding_flow
from renderers._severity_rollup import display_id, register_threats
from shared import _finding_state
from shared._finding_locator import strip_trailing_locator
from shared._injection import is_injection

from exporters.input_paths import InputPath, Location, Step, reviewed_paths, steps

_INK = "#101828"
_TEXT = "#344054"
_MUTED = "#475467"
_FAINT = "#667085"
_BLUE = "#155baa"
_FRAME = "#3538cd"
_RED = "#b42318"
_RED_BG = "#fef3f2"
_RED_LINE = "#fda29b"
_AMBER = "#b54708"
_AMBER_BG = "#fffaeb"
_GREEN = "#027a48"
_GREEN_BG = "#ecfdf3"
_GREY = "#98a2b3"
_SANS = "DejaVu Sans, Segoe UI, sans-serif"
_MONO = "DejaVu Sans Mono, Consolas, monospace"
_WIDTH = 900
_LANE = 32
_COLORS = (_BLUE, "#067560", "#7546a4", "#985012", "#335e75")
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_SEVERITY = {"Critical": _RED, "High": "#c4320a", "Medium": _AMBER, "Low": _BLUE}
# Abuse-case file names stay below this length; left-out finding IDs are counted (REQ-014).
_MAX_NAME = 199
_FINDING_ID = re.compile(r"F-[0-9]{3,100}")
# Words of a recorded input name that never name the value itself.
_NOT_VALUES = {"and", "body", "from", "header", "in", "into", "of", "params", "query", "req", "request", "res", "the"}


def _color(index: int) -> str:
    return _COLORS[(index - 1) % len(_COLORS)]


def _clean(value: object) -> str:
    return " ".join(_CONTROL_CHARS.sub(" ", str(value or "")).split())


def _wrap(value: str, width: int, size: int, *, mono: bool = False, limit: int = 0) -> list[str]:
    """Greedy word wrap by estimated glyph width; a token wider than the line is split."""
    text = _clean(value)
    if len(text) > 8192:
        raise ValueError("SVG label too long")
    per = 0.6 if mono else 0.58
    wide = any(ord(c) > 0x2FFF for c in text)
    columns = max(8, int(width / (size * (1.0 if wide else per))))
    lines: list[str] = []
    line = ""
    for word in text.split(" "):
        while len(word) > columns:
            if line:
                lines.append(line)
                line = ""
            lines.append(word[:columns])
            word = word[columns:]
        candidate = f"{line} {word}" if line else word
        if len(candidate) > columns and line:
            lines.append(line)
            line = word
        else:
            line = candidate
    if line:
        lines.append(line)
    if limit and len(lines) > limit:
        lines = lines[:limit]
        lines[-1] = lines[-1][: max(0, columns - 2)].rstrip() + " …"
    return lines or [""]


class _Canvas:
    """An SVG document with a running vertical position and text helpers."""

    def __init__(self, kind: str, identifier: str, title: str, caption: str):
        self.identifier = identifier
        self.width = _WIDTH
        self.root = ET.Element(
            "svg",
            {
                "xmlns": "http://www.w3.org/2000/svg",
                "id": identifier,
                "data-kind": kind,
                "role": "img",
                "font-family": _SANS,
            },
        )
        label = "Data flow" if kind == "data-flow" else "Abuse case"
        ET.SubElement(self.root, "title").text = f"{label} · {identifier} · {_clean(title)}"
        ET.SubElement(self.root, "desc").text = _clean(caption)
        self.background = ET.SubElement(self.root, "rect", width="100%", height="100%", fill="#ffffff")
        self.header = ET.SubElement(self.root, "rect", width="100%", fill="#f2f4f7")
        self.y = 28
        self.text(self.root, "kind", f"{label} · {identifier}", size=13, color=_MUTED, bold=True)
        self.y += 4
        self.text(self.root, "heading", title, size=20, color=_INK, bold=True)
        self.y += 2
        self.text(self.root, "caption", caption, size=14, color=_TEXT)
        self.label = f"{label} · {identifier}"

    def close_header(self) -> None:
        self.y += 6
        self.header.set("height", str(self.y))
        self.y += 22

    def text(
        self,
        parent: ET.Element,
        role: str,
        value: str,
        *,
        x: int = 30,
        width: int = 840,
        size: int = 13,
        color: str = _TEXT,
        bold: bool = False,
        mono: bool = False,
        limit: int = 0,
        anchor: str = "",
        marks: tuple[str, ...] = (),
    ) -> ET.Element:
        """Wrapped text whose full label stays readable for tools when it spans several lines."""
        lines = _wrap(value, width, size, mono=mono, limit=limit)
        node = ET.SubElement(parent, "text", {"data-role": role, "fill": color, "font-size": str(size)})
        if bold:
            node.set("font-weight", "bold")
        if mono:
            node.set("font-family", _MONO)
        if anchor:
            node.set("text-anchor", anchor)
        for line in lines:
            if self.y > 100_000:
                raise ValueError("SVG diagram too tall")
            span = ET.SubElement(node, "tspan", x=str(x), y=str(self.y))
            _marked(span, line, marks)
            self.y += size + 5
        if len(lines) > 1:
            node.set("data-label", _clean(value))
        return node

    def rect(self, parent: ET.Element, x, y, width, height, *, fill="#ffffff", stroke=_TEXT, **extra) -> ET.Element:
        attrs = {"x": str(x), "y": str(y), "width": str(width), "height": str(height), "fill": fill, "stroke": stroke}
        attrs.update({k.replace("_", "-"): str(v) for k, v in extra.items()})
        return ET.SubElement(parent, "rect", attrs)

    def badge(self, parent: ET.Element, x: int, y: int, label: str, color: str, *, filled: bool) -> int:
        label = _clean(label)
        width = int(len(label) * 7.4) + 16
        self.rect(parent, x, y, width, 20, fill=color if filled else "#ffffff", stroke=color, rx=4)
        node = ET.SubElement(
            parent,
            "text",
            {"x": str(x + width // 2), "y": str(y + 14), "font-size": "12", "font-weight": "bold"},
            fill="#ffffff" if filled else color,
        )
        node.set("text-anchor", "middle")
        node.text = label
        return x + width + 8

    def finish(self) -> bytes:
        height = self.y + 16
        self.root.set("viewBox", f"0 0 {self.width} {height}")
        self.root.set("width", str(self.width))
        self.root.set("height", str(height))
        return ET.tostring(self.root, encoding="utf-8")


def _marked(span: ET.Element, line: str, marks: tuple[str, ...]) -> None:
    """Underline the attacker-controlled names inside one line of text."""
    if not marks:
        span.text = line
        return
    pattern = re.compile(r"(?<![\w$])(" + "|".join(re.escape(m) for m in marks) + r")(?![\w$])")
    position = 0
    previous: ET.Element | None = None
    for match in pattern.finditer(line):
        before = line[position : match.start()]
        if previous is None:
            span.text = before
        else:
            previous.tail = before
        previous = ET.SubElement(
            span,
            "tspan",
            {"data-role": "taint", "fill": _RED, "font-weight": "bold", "text-decoration": "underline"},
        )
        previous.text = match.group(1)
        position = match.end()
    if previous is None:
        span.text = line
    else:
        previous.tail = line[position:]


def _arrow(parent: ET.Element, x1, y1, x2, y2, color: str, *, dashed: bool = False, width: str = "2.2") -> None:
    attrs = {"d": f"M{x1} {y1}L{x2} {y2}", "fill": "none", "stroke": color, "stroke-width": width}
    if dashed:
        attrs["stroke-dasharray"] = "7 5"
    ET.SubElement(parent, "path", attrs)
    # Draw the head as its own path, so no marker definition is shared between diagrams.
    dx, dy = x2 - x1, y2 - y1
    length = max(1.0, (dx * dx + dy * dy) ** 0.5)
    ux, uy = dx / length, dy / length
    left = (x2 - 9 * ux + 5 * uy, y2 - 9 * uy - 5 * ux)
    right = (x2 - 9 * ux - 5 * uy, y2 - 9 * uy + 5 * ux)
    head = f"M{x2} {y2}L{left[0]:.1f} {left[1]:.1f}L{right[0]:.1f} {right[1]:.1f}Z"
    ET.SubElement(parent, "path", {"d": head, "fill": color})


# ---------------------------------------------------------------- data flow


def _severity(finding: dict) -> str:
    value = str(finding.get("effective_severity") or finding.get("risk") or finding.get("severity") or "")
    return value if value in _SEVERITY else ""


def _lines_by_site(finding: dict) -> dict[tuple[str, int], dict]:
    rows = finding.get("source_lines")
    if not isinstance(rows, list):
        return {}
    by_site = {}
    for row in rows[:64]:
        if isinstance(row, dict) and isinstance(row.get("file"), str) and type(row.get("line")) is int:
            code = row.get("code")
            if isinstance(code, str):
                row = {**row, "code": _without_comment(code, row["file"])}
            by_site[(row["file"], row["line"])] = row
    return by_site


_SLASH_COMMENTS = {"c", "cc", "cpp", "cs", "dart", "go", "h", "hpp", "java", "js", "jsx", "kt", "kts", "mjs", "cjs"}
_SLASH_COMMENTS |= {"php", "rs", "scala", "swift", "ts", "tsx"}
_HASH_COMMENTS = {"bash", "php", "pl", "py", "rb", "sh", "yaml", "yml"}


def _without_comment(code: str, file: str) -> str:
    """REQ-014: the code without the comment that ends it, which only takes room in the diagram.

    Markers inside string literals stay. A marker counts only after whitespace, so a regular
    expression such as /a\\/\\// is kept. A comment followed by more code stays, and a line
    that is only a comment stays as recorded.
    """
    suffix = file.rsplit(".", 1)[-1].lower() if "." in file else ""
    slash, hash_ = suffix in _SLASH_COMMENTS, suffix in _HASH_COMMENTS
    quote = ""
    i = 0
    while i < len(code):
        char = code[i]
        if quote:
            if char == "\\":
                i += 2
                continue
            if char == quote:
                quote = ""
        elif char in "'\"`":
            quote = char
        elif i and code[i - 1] in " \t":
            if slash and code.startswith("//", i) or hash_ and char == "#":
                return code[:i].rstrip() or code
            if slash and code.startswith("/*", i):
                end = code.find("*/", i + 2)
                if end < 0 or not code[end + 2 :].strip():
                    return code[:i].rstrip() or code
        i += 1
    return code


def _site(location: dict | None) -> tuple[str, int] | None:
    if not isinstance(location, dict) or not isinstance(location.get("file"), str):
        return None
    line = location.get("line")
    return (location["file"], line) if type(line) is int else None


def _anchor(finding: dict) -> dict | None:
    """The finding's primary evidence location: the affected code of a finding without a trace."""
    evidence = finding.get("evidence")
    row = evidence[0] if isinstance(evidence, list) and evidence else evidence
    if not isinstance(row, dict) or not isinstance(row.get("file"), str) or not row["file"].strip():
        return None
    line = row.get("line")
    keys = ("repository_id", "sha256")
    return {"file": row["file"], "line": line if type(line) is int and line > 0 else None} | {
        key: row[key] for key in keys if row.get(key) is not None
    }


def _established(finding: dict, paths: list[InputPath]) -> bool:
    """Whether the review recorded a trace or an input path with a cited location."""
    return bool(finding.get("mechanism_trace")) or any(any(path.locations) for path in paths)


def _route_by_handler(finding: dict, surface: list) -> list[finding_flow.Entry]:
    """The route whose recorded handler starts nearest above the trace input in the same file.

    The route inventory records where each handler starts. A finding that names no route can still be placed
    behind the route whose handler contains its input; that is a location match, so the diagram says so.
    """
    input_site = _site((finding.get("mechanism_trace") or {}).get("input"))
    if not input_site or not isinstance(surface, list):
        return []
    best: tuple[int, dict, str] | None = None
    for entry in surface:
        if not isinstance(entry, dict) or not entry.get("entry_point"):
            continue
        for part in str(entry.get("notes") or "").split(";"):
            match = re.fullmatch(r"handler: (\S+):(\d+)", part.strip())
            if not match or match.group(1) != input_site[0]:
                continue
            start = int(match.group(2))
            if start <= input_site[1] and (best is None or start > best[0]):
                best = start, entry, f"{match.group(1)}:{start}"
    if best is None:
        return []
    _start, entry, _handler = best
    routes = entry.get("route_ids") or [""]
    site = finding_flow._route_site(entry.get("notes"))
    access = finding_flow._access(entry.get("auth_required"), entry.get("notes"))
    return [finding_flow.Entry(entry["entry_point"], str(routes[0]), False, access, site)]


def _marks(finding: dict, parameters: list[tuple[str, str]], code: list[str]) -> tuple[str, ...]:
    """Names of the attacker-controlled value that occur in the shown code."""
    names = {name for _kind, name in parameters if re.fullmatch(r"[A-Za-z_$][\w$-]{0,40}", name)}
    for value in (finding.get("input_source") or {}).get("values") or []:
        for token in re.findall(r"[A-Za-z_$][\w$]*", str((value or {}).get("name") or "")):
            if len(token) > 1 and token.lower() not in _NOT_VALUES:
                names.add(token)
    shown = " ".join(code)
    present = [n for n in names if re.search(r"(?<![\w$])" + re.escape(n) + r"(?![\w$])", shown)]
    return tuple(sorted(present, key=len, reverse=True))[:8]


def _flow_caption(finding: dict, paths: list[InputPath], parameters: list[tuple[str, str]]) -> str:
    trace = finding.get("mechanism_trace")
    if not _established(finding, paths):
        anchor = _anchor(finding)
        file = anchor["file"].rsplit("/", 1)[-1] if anchor else ""
        site = (f"{file}:{anchor['line']}" if anchor["line"] else file) if file and len(file) <= 40 else ""
        target = site or "the affected code"
        return f"The flow to {target} is not fully established; the steps the review could not show are marked."
    if not trace:
        if len(paths) == 1:
            name = paths[0].name.strip()
            value = f"“{name}”" if 0 < len(name) <= 32 else "the input"
            return {
                "effective": f"The review found an effective safeguard for {value} on P1.",
                "ineffective": f"The safeguard on P1 does not protect {value}.",
                "absent": f"The review found no safeguard for {value} on P1.",
                "unknown": f"The review could not determine what protects {value} on P1.",
            }[paths[0].safeguard]
        return f"Follow P1–P{len(paths)} to compare the inputs and their safeguards."

    # Only name a single input when the trace has an unambiguous label.
    value = "the input"
    if len(parameters) == 1 and len(parameters[0][1]) <= 32:
        value = f"the {parameters[0][0]} “{parameters[0][1]}”"
    sink = trace["sink"]
    file = sink["file"].rsplit("/", 1)[-1]
    site = f"{file}:{sink['line']}" if file and len(file) <= 40 else "the affected code"
    if _finding_state.is_review_contradicted(finding) or _finding_state.is_discredited(finding):
        return f"The reported path from {value} to {site} remains unconfirmed."
    return {
        "absent-at-sink": f"The trace shows no safeguard for {value} at {site}.",
        "ineffective": f"The safeguard fails to protect {value} at {site}.",
        "bypassed": f"The trace shows {value} reaching {site} despite the safeguard.",
    }[trace["control"]["status"]]


class _Flow:
    """Draw one finding's data flow from the entry route down to the vulnerable code."""

    LEFT, LEFT_W, RIGHT, RIGHT_W = 46, 478, 540, 330

    def __init__(self, canvas: _Canvas, finding: dict, model: dict, parameters: list[tuple[str, str]]):
        self.c = canvas
        self.finding = finding
        self.model = model
        self.parameters = parameters
        self.lines = _lines_by_site(finding)
        self.previous = ""
        self.positions: dict[str, int] = {}
        trace = finding.get("mechanism_trace") or {}
        sites = [
            _site(trace.get("input")),
            _site((trace.get("control") or {}).get("location")),
            _site(trace.get("sink") or _anchor(finding)),
        ]
        code = [str(self.lines[s].get("code") or "") for s in sites if s in self.lines]
        self.marks = _marks(finding, parameters, code)

    def header(self) -> None:
        c, finding = self.c, self.finding
        c.y += 4
        x = 30
        badges = ET.SubElement(c.root, "g", {"data-role": "badges"})
        top = c.y - 14
        if severity := _severity(finding):
            x = c.badge(badges, x, top, severity.upper(), _SEVERITY[severity], filled=True)
        cwe = str(finding.get("cwe") or "")
        if re.fullmatch(r"CWE-[0-9]{1,6}", cwe):
            x = c.badge(badges, x, top, cwe, _RED, filled=False)
        status = finding_flow.review_status(finding)
        c.text(c.root, "review", status[0].upper() + status[1:], x=x, width=870 - x, size=12, color=_MUTED)

    def entry(self) -> None:
        c = self.c
        entries = finding_flow.entries_for(self.finding, self.model.get("attack_surface", []))
        matched = False
        if not entries:
            entries = _route_by_handler(self.finding, self.model.get("attack_surface", []))
            matched = bool(entries)
        names = [name for _kind, name in self.parameters]
        c.text(c.root, "section", "ENTRY · FROM OUTSIDE", size=12, color=_MUTED, bold=True)
        if not entries:
            c.text(c.root, "gap", "Entry point not identified in the route inventory", x=30, color=_MUTED)
            for kind, name in self.parameters:
                c.text(c.root, "parameter", f"{kind.capitalize()} {name}", x=30, color=_INK, marks=(name,))
            return
        # Alternative routes share one node. An arrow between them would imply a sequence.
        group = ET.SubElement(c.root, "g", {"id": f"{c.identifier}-entry", "data-step": "entry"})
        top = c.y - 6
        c.y += 18
        for route in entries:
            item = ET.SubElement(group, "g", {"data-entry-point": route.point, "data-route-id": route.route_id})
            if matched:
                item.set("data-match", "handler-location")
            method, _, path = route.point.partition(" ")
            baseline = c.y
            x = 48
            if path and re.fullmatch(r"[A-Z]{3,7}", method):
                c.rect(item, 44, baseline - 17, 12 + 9 * len(method), 24, fill=_INK, stroke=_INK, rx=4)
                label = ET.SubElement(item, "text", {"x": "50", "y": str(baseline), "font-size": "13"})
                label.set("font-weight", "bold")
                label.set("fill", "#ffffff")
                label.set("font-family", _MONO)
                label.text = method
                x = 62 + 9 * len(method)
            else:
                path = route.point
            query = [name for kind, name in self.parameters if kind == "query parameter" and "?" not in path]
            if query:
                path += "?" + "&".join(f"{name}=…" for name in query[:3])
            caption = path + (f" ({route.route_id})" if route.shared else "")
            c.text(
                item, "route", caption, x=x, width=560 - x, size=15, color=_INK, mono=True, limit=2, marks=tuple(names)
            )
            after = c.y
            c.y = baseline
            c.text(
                item,
                "registration",
                route.site or "Registration not recorded",
                x=856,
                width=260,
                size=11,
                color=_MUTED,
                mono=True,
                anchor="end",
            )
            c.y = max(after, c.y) + 2
            detail = route.access
            if names:
                detail = "Parameter " + ", ".join(names) + " · " + detail
            if matched:
                detail += " · route matched by the handler that contains the input"
            c.text(item, "access", detail, x=48, width=800, size=12, color=_TEXT, marks=tuple(names))
            c.y += 10
        c.rect(group, 30, top, 840, c.y - top - 8, fill="none", stroke=_TEXT, rx=8, stroke_width="1.5")
        self.previous = "entry"
        self.positions["entry"] = c.y - 8

    def boundary(self) -> None:
        c = self.c
        c.y += 10
        line = ET.SubElement(c.root, "g", {"data-role": "trust-boundary"})
        ET.SubElement(
            line,
            "path",
            {"d": f"M20 {c.y}H880", "stroke": _TEXT, "stroke-width": "2", "stroke-dasharray": "8 5", "fill": "none"},
        )
        component = _clean(self.finding.get("component_name") or self.finding.get("component") or "")
        label = "trust boundary" + (f" · into {component}" if component else "")
        y = c.y
        c.y = y + 16
        c.text(line, "boundary", label, x=866, width=400, size=11, color=_TEXT, anchor="end")
        c.y = y + 18

    def _connect(self, key: str) -> None:
        if not self.previous:
            return
        c = self.c
        origin = f"{c.identifier}-{self.previous}"
        edge = ET.SubElement(
            c.root, "g", {"id": f"{origin}-to-{key}", "data-from": origin, "data-to": f"{c.identifier}-{key}"}
        )
        top = self.positions[self.previous]
        _arrow(edge, 285, top, 285, c.y - 2, _RED, width="2.5")
        c.y += 6

    def _code(self, group: ET.Element, site: tuple[str, int] | None, x: int, width: int) -> list[str]:
        """The recorded line, or the location alone for a result without it."""
        row = self.lines.get(site) if site else None
        code = str(row.get("code") or "") if row else ""
        if code:
            self.c.text(
                group, "code", code, x=x, width=width, size=12, color=_INK, mono=True, limit=5, marks=self.marks
            )
        return [code] if code else []

    def _location(self, group: ET.Element, location: dict | None, x: int, width: int, *, same_as: str = "") -> None:
        if not location:
            self.c.text(group, "gap", "No source location recorded", x=x, width=width, size=11, color=_MUTED)
            return
        for key in ("file", "line", "repository_id", "sha256"):
            if location.get(key) is not None:
                group.set("data-" + key.replace("_", "-"), str(location[key]))
        site = location["file"] + (f":{location['line']}" if location.get("line") else "")
        repo = location.get("repository_id")
        caption = f"Same location as {same_as}" if same_as else (f"{repo} · {site}" if repo else site)
        self.c.text(group, "evidence", caption, x=x, width=width, size=11, color=_MUTED, mono=not same_as)

    def _note(self, group: ET.Element, top: int, heading: str, body: str, color: str, fill: str) -> int:
        """A note in the right column, level with the step. Returns its bottom."""
        c = self.c
        y = c.y
        c.y = top + 20
        note = ET.SubElement(group, "g", {"data-role": "note"})
        start = c.y - 20
        c.text(
            note, "note-heading", heading, x=self.RIGHT + 12, width=self.RIGHT_W - 24, size=12, color=color, bold=True
        )
        c.text(note, "explanation", body, x=self.RIGHT + 12, width=self.RIGHT_W - 24, size=12, color=_TEXT, limit=9)
        bottom = c.y
        rect = c.rect(note, self.RIGHT, start, self.RIGHT_W, bottom - start, fill=fill, stroke=color, rx=6)
        note.remove(rect)
        note.insert(0, rect)
        c.y = y
        return bottom + 4

    def _box(self, group: ET.Element, top: int, *, stroke: str, fill: str, width: str, shape: str = "rect") -> None:
        bottom = self.c.y + 2
        if shape == "hexagon":
            mid = (top + bottom) // 2
            left, right = self.LEFT, self.LEFT + self.LEFT_W
            d = f"M{left} {mid}L{left + 16} {top}H{right - 16}L{right} {mid}L{right - 16} {bottom}H{left + 16}Z"
            node = ET.Element("path", {"d": d, "fill": fill, "stroke": stroke, "stroke-width": width})
        else:
            node = ET.Element(
                "rect",
                {
                    "x": str(self.LEFT),
                    "y": str(top),
                    "width": str(self.LEFT_W),
                    "height": str(bottom - top),
                    "rx": "8",
                    "fill": fill,
                    "stroke": stroke,
                    "stroke-width": width,
                },
            )
        group.insert(0, node)

    def step(
        self, key: str, label: str, location: dict | None, *, kind: str, same_as: str = ""
    ) -> tuple[ET.Element, int]:
        c = self.c
        self._connect(key)
        group = ET.SubElement(c.root, "g", {"id": f"{c.identifier}-{key}", "data-step": key})
        top = c.y
        c.y += 18
        heading_color = {"vulnerability": _RED, "safeguard": _RED}.get(kind, _MUTED)
        site = location["file"] + f":{location['line']}" if location and location.get("line") else ""
        y = c.y
        c.text(
            group,
            "step",
            label,
            x=self.LEFT + 14 + (16 if kind == "safeguard" else 0),
            width=330,
            size=11,
            color=heading_color,
            bold=True,
        )
        if site:
            c.y = y
            c.text(
                group,
                "line",
                ":" + str(location["line"]),
                x=self.LEFT + self.LEFT_W - 14,
                width=80,
                size=11,
                color=_MUTED,
                mono=True,
                anchor="end",
            )
        c.y += 4
        inner = self.LEFT + 14 + (16 if kind == "safeguard" else 0)
        if not same_as:
            self._code(group, _site(location), inner, self.LEFT_W - 28 - (32 if kind == "safeguard" else 0))
        self._location(group, location, inner, self.LEFT_W - 28, same_as=same_as)
        return group, top

    def end(self, key: str, group: ET.Element, top: int, note_bottom: int, kind: str) -> None:
        c = self.c
        c.y = max(c.y, note_bottom - 6)
        style = {
            "read": (_TEXT, "#ffffff", "1.5", "rect"),
            "safeguard": (_RED, _RED_BG, "2", "hexagon"),
            "vulnerability": (_RED, "#fffbfa", "3", "rect"),
        }[kind]
        self._box(group, top, stroke=style[0], fill=style[1], width=style[2], shape=style[3])
        self.previous = key
        self.positions[key] = c.y + 2
        c.y += 14

    def frame(self, start: int, name: str, file: str) -> None:
        """A function frame behind the steps that run in it."""
        c = self.c
        frame = ET.Element("g", {"data-role": "function", "data-function": name})
        ET.SubElement(
            frame,
            "rect",
            {
                "x": "30",
                "y": str(start),
                "width": "840",
                "height": str(c.y - start),
                "rx": "10",
                "fill": "#f5f8ff",
                "stroke": "#b2ccff",
                "stroke-width": "1.5",
            },
        )
        label = ET.SubElement(
            frame, "text", {"x": "46", "y": str(start + 20), "font-size": "13", "font-weight": "bold", "fill": _FRAME}
        )
        label.set("font-family", _MONO)
        label.text = f"{name}()"
        note = ET.SubElement(frame, "text", {"x": "858", "y": str(start + 20), "font-size": "11", "fill": _MUTED})
        note.set("text-anchor", "end")
        note.set("font-family", _MONO)
        note.text = file
        # Behind everything drawn after the header.
        self.c.root.insert(3, frame)
        c.y += 10

    def fix(self) -> tuple[str, str] | None:
        mitigations = {m.get("id"): m for m in self.model.get("mitigations") or [] if isinstance(m, dict)}
        for identifier in self.finding.get("mitigation_ids") or []:
            mitigation = mitigations.get(identifier)
            if not mitigation:
                continue
            priority = str(mitigation.get("priority") or "")
            heading = f"Fix · {identifier}" + (f" · {priority}" if re.fullmatch(r"P[1-3]", priority) else "")
            detail = _clean(mitigation.get("title"))
            first = (mitigation.get("steps") or [""])[0] if isinstance(mitigation.get("steps"), list) else ""
            if first:
                detail += ": " + _clean(first)
            return heading, detail
        return None

    def trace(self) -> None:
        c, trace = self.c, self.finding["mechanism_trace"]
        control = trace["control"]
        status = {"absent-at-sink": "absent at the affected code", "bypassed": "bypassed", "ineffective": "ineffective"}
        input_site, sink_site = _site(trace["input"]), _site(trace["sink"])
        control_site = _site(control["location"])
        # A safeguard is a step of the flow only where its line lies between the input and the affected code
        # of the same file; anywhere else the trace does not place it on the path, so it stays a note.
        separate = bool(
            control_site
            and input_site
            and sink_site
            and control_site[0] == input_site[0] == sink_site[0]
            and input_site[1] < control_site[1] < sink_site[1]
        )
        sites = [input_site, *([control_site] if separate else []), sink_site]
        functions = [str((self.lines.get(s) or {}).get("function") or "") if s else "" for s in sites]
        same = functions[0] and len(set(functions)) == 1 and len({s[0] for s in sites if s}) == 1
        frame_top = 0
        if same:
            c.y += 8
            frame_top = c.y
            c.y += 32

        group, top = self.step("input", "READ · INPUT", trace["input"], kind="read")
        for kind, name in self.parameters:
            c.text(
                group, "parameter", f"{kind} {name}", x=self.LEFT + 14, width=440, size=11, color=_MUTED, marks=(name,)
            )
        bottom = self._note(group, top, "How the value flows", trace["connection"], _MUTED, "#ffffff")
        self.end("input", group, top, bottom, "read")

        heading = "Why it does not protect" if control["status"] != "absent-at-sink" else "No safeguard"
        if separate:
            group, top = self.step(
                "control", "SAFEGUARD · ✕ " + status[control["status"]].upper(), control["location"], kind="safeguard"
            )
            group.set("data-status", control["status"])
            bottom = self._note(group, top, heading, control["explanation"], _RED, _RED_BG)
            self.end("control", group, top, bottom, "safeguard")

        cwe = str(self.finding.get("cwe") or "")
        label = "⚠ VULNERABILITY" + (f" · {cwe}" if re.fullmatch(r"CWE-[0-9]{1,6}", cwe) else "")
        same_input = "the input" if trace["sink"] == trace["input"] else ""
        group, top = self.step("sink", label, trace["sink"], kind="vulnerability", same_as=same_input)
        note_bottom = 0
        if not separate:
            # The safeguard sits on the input or the affected code itself; say what it is in the step.
            note = ET.SubElement(group, "g", {"id": f"{c.identifier}-control", "data-status": control["status"]})
            c.text(
                note,
                "safeguard",
                "Safeguard · " + status[control["status"]],
                x=self.LEFT + 14,
                width=440,
                size=12,
                color=_RED,
                bold=True,
            )
            c.text(
                note, "explanation", control["explanation"], x=self.LEFT + 14, width=440, size=12, color=_TEXT, limit=6
            )
            same_as = {_site(trace["sink"]): "the affected code", _site(trace["input"]): "the input"}.get(control_site)
            self._location(note, control["location"], self.LEFT + 14, 440, same_as=same_as or "")
        if fix := self.fix():
            note_bottom = self._note(group, top, fix[0], fix[1], _GREEN, _GREEN_BG)
        self.end("sink", group, top, note_bottom, "vulnerability")
        if same:
            file = sites[0][0] if sites[0] else ""
            self.frame(frame_top, functions[0], file)

    def unestablished(self) -> None:
        """The affected code of an injection finding whose input and path the review did not establish.

        Nothing connects the entry to the affected code with a solid edge: a dashed gap stands for the steps the
        review could not show, with its reason, and the safeguard is marked as not established.
        """
        c = self.c
        self.previous = ""  # The entry route is recorded, its connection to this code is not.
        self._gap_arrow()
        source = self.finding.get("input_source") or {}
        reason = _clean(source.get("reason")) or "The review did not establish where the inserted values come from."
        group = ET.SubElement(
            c.root, "g", {"id": f"{c.identifier}-gap", "data-step": "gap", "data-status": "not-established"}
        )
        top = c.y
        c.y += 18
        c.text(
            group,
            "step",
            "NOT ESTABLISHED · INPUT AND PATH",
            x=self.LEFT + 14,
            width=self.LEFT_W - 28,
            size=11,
            color=_AMBER,
            bold=True,
        )
        c.y += 2
        c.text(group, "explanation", reason, x=self.LEFT + 14, width=self.LEFT_W - 28, size=12, limit=6)
        self._box(group, top, stroke=_AMBER, fill=_AMBER_BG, width="1.5")
        group[0].set("stroke-dasharray", "6 4")
        c.y += 16
        self._gap_arrow()

        cwe = str(self.finding.get("cwe") or "")
        label = "⚠ AFFECTED CODE" + (f" · {cwe}" if re.fullmatch(r"CWE-[0-9]{1,6}", cwe) else "")
        group, top = self.step("sink", label, _anchor(self.finding), kind="vulnerability")
        note = ET.SubElement(group, "g", {"id": f"{c.identifier}-control", "data-status": "not-established"})
        c.text(
            note,
            "safeguard",
            "Safeguard · not established",
            x=self.LEFT + 14,
            width=440,
            size=12,
            color=_AMBER,
            bold=True,
        )
        note_bottom = 0
        if fix := self.fix():
            note_bottom = self._note(group, top, fix[0], fix[1], _GREEN, _GREEN_BG)
        self.end("sink", group, top, note_bottom, "vulnerability")

    def _gap_arrow(self) -> None:
        """A dashed arrow that marks a gap, not a recorded connection."""
        c = self.c
        gap = ET.SubElement(c.root, "g", {"data-role": "gap-connection"})
        _arrow(gap, 285, c.y - 8, 285, c.y + 22, _AMBER, dashed=True)
        c.y += 30

    def legend(self, paths: bool) -> None:
        c = self.c
        c.y += 8
        ET.SubElement(c.root, "path", {"d": f"M30 {c.y - 14}H870", "stroke": "#eaecf0"})
        root = c.root
        drawn = {
            "red underlined: the attacker-controlled value": root.find(".//*[@data-role='taint']") is not None,
            "blue frame: function": root.find("./*[@data-role='function']") is not None,
            "hexagon: safeguard": root.find("./*[@data-step='control']") is not None,
            "dashed line: trust boundary": root.find("./*[@data-role='trust-boundary']") is not None,
            "amber dashed: not established by the review": root.find("./*[@data-step='gap']") is not None,
            "P1, P2: reviewed input paths": paths,
        }
        parts = [label for label, shown in drawn.items() if shown]
        if not parts:
            return
        c.text(c.root, "legend", " · ".join(parts), size=11, color=_MUTED)


def _input_paths(canvas: _Canvas, flow: _Flow, paths: list[InputPath], covered: set) -> bool:
    """Draw the reviewed input paths; True when they are drawn as their own lanes."""
    # The trace and the detailed citations are independent records. Do not invent
    # an edge from the trace's sink to the first citation, or between callers.
    c = canvas
    shown = bool(covered) and all(
        location and not location.repository_id and (location.file, location.line) in covered
        for path in paths
        for location in path.locations
    )
    c.y += 15
    if shown:
        # Every path passes only the lines the trace above already shows: name the paths in one line each
        # result, instead of repeating their steps and the flow the trace already explains.
        groups: dict[tuple[str, str, str], list[int]] = {}
        for i, path in enumerate(paths, 1):
            ET.SubElement(
                c.root,
                "g",
                {
                    "id": f"{c.identifier}-path-{i}",
                    "data-path": str(i),
                    "data-name": path.name,
                    "data-source": path.kind,
                    "data-safeguard": path.safeguard,
                },
            )
            groups.setdefault((path.name, path.kind, path.safeguard), []).append(i)
        for (name, kind, safeguard), indices in groups.items():
            label = ", ".join(f"P{i}" for i in indices)
            line = f"Reviewed input {'paths' if len(indices) > 1 else 'path'} {label} · {name} · {kind} · "
            line += f"safeguard {safeguard} · {'each passes' if len(indices) > 1 else 'passes'} only the lines shown"
            c.text(c.root, "paths-shown", line, size=12, color=_MUTED)
        return False
    c.text(c.root, "paths", "Reviewed input paths", size=15, color=_INK, bold=True)
    sequences: dict[int, list[str]] = {}
    legends = {}
    for i, path in enumerate(paths, 1):
        sequences[i] = []
        c.y += 4
        legend = ET.SubElement(
            c.root,
            "g",
            {
                "id": " ".join([f"{c.identifier}-path-{i}"]),
                "data-path": str(i),
                "data-name": path.name,
                "data-source": path.kind,
                "data-safeguard": path.safeguard,
            },
        )
        legends[i] = legend
        heading = f"P{i} · {path.name} · {path.kind} · safeguard {path.safeguard}"
        c.text(legend, "value", heading, color=_color(i), bold=True)
        c.text(legend, "flow", path.flow, color=_TEXT)
    c.width += (len(paths) - 1) * _LANE
    positions: dict[str, tuple[int, int]] = {}
    offset = c.width - _WIDTH
    for step in steps(paths):
        heading = " · ".join(f"P{i}" for i in step.paths)
        if not step.location:
            heading += " · Gap"
        color = _color(step.paths[0]) if step.location else _MUTED
        node = _path_step(c, step, heading, color, positions)
        if step.location:
            location = asdict(step.location)
            row = flow.lines.get((step.location.file, step.location.line)) if not step.location.repository_id else None
            if row and row.get("function"):
                c.text(
                    node,
                    "function",
                    f"in {row['function']}()",
                    x=offset + 68,
                    width=700,
                    size=12,
                    color=_FRAME,
                    mono=True,
                )
            if row and row.get("code"):
                c.text(
                    node,
                    "code",
                    str(row["code"]),
                    x=offset + 68,
                    width=760,
                    size=12,
                    color=_INK,
                    mono=True,
                    limit=3,
                    marks=flow.marks,
                )
            flow._location(node, location, offset + 68, 760)
        else:
            node.set("data-gap", "true")
            c.text(node, "gap", "No usable source location recorded", x=offset + 68, width=760, color=_MUTED)
        for i in step.paths:
            sequences[i].append(node.attrib["id"])
    for i, legend in legends.items():
        legend.set("data-steps", " ".join(sequences[i]))
    return True


def _path_ids(identifier: str, indices: list[int]) -> str:
    return " ".join(f"{identifier}-path-{i}" for i in indices)


def _path_step(c: _Canvas, citation: Step, heading: str, color: str, positions: dict) -> ET.Element:
    key = citation.key
    identifier = f"{c.identifier}-{key}"
    c.y += 30
    x = 36 + _LANE * (citation.paths[0] - 1)
    for start, paths in citation.incoming.items():
        origin = f"{c.identifier}-{start}"
        edge = ET.SubElement(c.root, "g", {"id": f"{origin}-to-{key}", "data-from": origin, "data-to": identifier})
        left, top = positions[start]
        top += 10
        end = c.y - 23
        edge.set("data-paths", _path_ids(c.identifier, paths))
        lane = 36 + _LANE * (paths[0] - 1)
        # Stay in the path's lane past unrelated steps, bending only at a fork or join.
        d = f"M{left} {top} L{lane} {top + 11} V{end - 11} L{x} {end}"
        ET.SubElement(
            edge,
            "path",
            d=d + "m-5 -6 5 6 5 -6",
            fill="none",
            stroke=_color(paths[0]),
            **{"stroke-width": "1.7", "stroke-linejoin": "round"},
        )
    group = ET.SubElement(c.root, "g", {"id": identifier, "data-step": key})
    group.set("data-paths", _path_ids(c.identifier, citation.paths))
    cy = c.y - 5
    ET.SubElement(group, "circle", cx=str(x), cy=str(cy), r="10", fill="#ffffff", stroke=color, **{"stroke-width": "2"})
    ET.SubElement(group, "circle", cx=str(x), cy=str(cy), r="4", fill=color)
    positions[key] = x, cy
    c.text(group, "step", heading, x=c.width - _WIDTH + 68, width=760, size=14, color=color, bold=True)
    return group


def _flow(identifier: str, finding: dict, model: dict, paths: list[InputPath]) -> bytes:
    parameters = finding_flow.parameters(finding) if finding.get("mechanism_trace") else []
    caption = _flow_caption(finding, paths, parameters)
    canvas = _Canvas("data-flow", identifier, strip_trailing_locator(finding["title"]), caption)
    flow = _Flow(canvas, finding, model, parameters)
    flow.header()
    canvas.close_header()
    covered: set = set()
    if trace := finding.get("mechanism_trace"):
        flow.entry()
        flow.boundary()
        flow.trace()
        covered = {_site(trace["input"]), _site(trace["sink"]), _site(trace["control"]["location"])} - {None}
    elif not _established(finding, paths):
        # Paths without a valid citation show nothing the gap does not already say.
        flow.entry()
        flow.boundary()
        flow.unestablished()
        paths = []
    lanes = bool(paths) and _input_paths(canvas, flow, paths, covered)
    flow.legend(lanes)
    return canvas.finish()


# ---------------------------------------------------------------- abuse case

_STEP_STYLE = {
    # verdict: (colour, background, dashed, label)
    "confirmed": (_RED, _RED_BG, False, "confirmed"),
    "inconclusive": (_AMBER, _AMBER_BG, True, "not decided"),
    "blocked": (_GREEN, _GREEN_BG, False, "blocked"),
    "refuted": (_GREY, "#f9fafb", False, "refuted"),
    "unchecked": (_GREY, "#f9fafb", True, "not checked"),
}
_REASON_HEADING = {"inconclusive": "Why open", "blocked": "What blocks it", "refuted": "Why it does not hold"}
_MAX_PARTIES = 4


def _case_caption(case: dict, titles: dict[str, str]) -> tuple[str, str]:
    """Promote one short detail to the header without repeating it below."""
    if not case["verification_complete"]:
        unchecked = case["unverified_steps"]
        gap = (
            f"Step {unchecked[0]} was not checked."
            if len(unchecked) == 1
            else f"{len(unchecked)} steps were not checked."
        )
        return f"{gap} The verdict is provisional.", ""
    if case["chain_verdict"] == "fully_viable" and len(case["steps"]) == 1:
        finding = case["steps"][0]["finding_id"]
        if titles.get(finding):
            return f"{finding} · {titles[finding]}", "finding"
    goal = " ".join(case["goal"].split())
    if goal and len(goal) <= 120:
        return f"Goal · {goal}", "goal"
    explanation = {
        "fully_viable": "The code review confirmed the full attack path.",
        "partially_blocked": "A safeguard limits part of the attack.",
        "mitigated": "Safeguards block the attack path.",
        "inconclusive": "The review could not establish the full attack path.",
    }[case["chain_verdict"]]
    return explanation, ""


def _summary(case: dict) -> str:
    groups: dict[str, list[int]] = {}
    for step in case["steps"]:
        key = "unchecked" if step["unverified"] else step["verdict"]
        groups.setdefault(key, []).append(step["step"])
    words = {
        "confirmed": "confirmed in the code",
        "blocked": "blocked",
        "refuted": "refuted",
        "inconclusive": "not decided",
        "unchecked": "not checked",
    }
    parts = []
    for key in ("confirmed", "blocked", "refuted", "inconclusive", "unchecked"):
        if numbers := groups.get(key):
            label = "Step" if len(numbers) == 1 else "Steps"
            parts.append(f"{label} {', '.join(map(str, numbers))} {words[key]}")
    risk = case.get("combined_risk")
    return " · ".join(parts + ([f"Risk {risk}"] if risk else []))


def _parties(case: dict) -> list[str]:
    """Attacker first, then every other party in the order the steps reach it."""
    seen = ["Attacker"]
    for step in case["steps"]:
        for key in ("from", "to"):
            name = _clean(step.get(key))
            if name and name.lower() not in {s.lower() for s in seen}:
                seen.append(name)
    if len(seen) == 1:
        seen.append("System")
    if len(seen) > _MAX_PARTIES:
        seen = [*seen[: _MAX_PARTIES - 1], "Other parts"]
    return seen


def _column(parties: list[str], name: str) -> int:
    lowered = [p.lower() for p in parties]
    name = _clean(name).lower()
    if name in lowered:
        return lowered.index(name)
    return len(parties) - 1 if parties[-1] == "Other parts" else min(1, len(parties) - 1)


def _breaking_fixes(case: dict, model: dict) -> dict[int, list[dict]]:
    """REQ-014: the first confirmed step whose finding a chain-breaking mitigation fixes, as the report places it."""
    blocking = set(case.get("blocking_mitigation_ids") or [])
    by_finding: dict[str, list[dict]] = {}
    for mitigation in model.get("mitigations") or []:
        if isinstance(mitigation, dict) and mitigation.get("id") in blocking:
            for threat in mitigation.get("threat_ids") or []:
                by_finding.setdefault(display_id(str(threat)), []).append(mitigation)
    placed: dict[int, list[dict]] = {}
    used: set[str] = set()
    for step in case["steps"]:
        if step["verdict"] != "confirmed" or step["unverified"]:
            continue
        for mitigation in by_finding.get(step.get("finding_id") or "", []):
            if mitigation["id"] not in used:
                used.add(mitigation["id"])
                placed.setdefault(step["step"], []).append(mitigation)
    return placed


class _Sequence:
    """Draw an abuse case as a sequence of attacker steps between parties."""

    NOTE_X, NOTE_W = 540, 340

    def __init__(
        self, canvas: _Canvas, case: dict, model: dict, titles: dict[str, str], severities: dict, promoted: str
    ):
        self.c = canvas
        self.case = case
        self.promoted = promoted
        self.model = model
        self.titles = titles
        self.severities = severities
        self.parties = _parties(case)
        span = 470 // max(1, len(self.parties))
        self.columns = [30 + span // 2 + span * i for i in range(len(self.parties))]
        self.fixes = _breaking_fixes(case, model)

    def heads(self) -> int:
        c = self.c
        top = c.y
        span = 470 // max(1, len(self.parties))
        for index, (name, x) in enumerate(zip(self.parties, self.columns)):
            head = ET.SubElement(c.root, "g", {"data-participant": name})
            attacker = index == 0
            c.rect(
                head,
                x - span // 2 + 6,
                top,
                span - 12,
                40,
                fill=_INK if attacker else "#ffffff",
                stroke=_INK,
                rx=6,
                stroke_width="1.5",
            )
            c.y = top + 25
            c.text(
                head,
                "participant",
                name,
                x=x,
                width=span - 20,
                size=12,
                color="#ffffff" if attacker else _INK,
                bold=True,
                anchor="middle",
                limit=1,
            )
        c.y = top + 40
        return c.y

    def step(self, step: dict) -> None:
        c = self.c
        number = step["step"]
        unchecked = step["unverified"]
        verdict = "unchecked" if unchecked else step["verdict"]
        color, fill, dashed, label = _STEP_STYLE.get(verdict, _STEP_STYLE["inconclusive"])
        group = ET.SubElement(c.root, "g", {"id": f"{c.identifier}-step-{number}", "data-step": f"step-{number}"})
        group.set("data-verdict", step["verdict"])
        group.set("data-unverified", str(unchecked).lower())
        if finding := step["finding_id"]:
            group.set("data-finding-id", finding)
        top = c.y + 14

        # The note on the right.
        c.y = top + 22
        note = ET.SubElement(group, "g", {"data-role": "note"})
        action = _clean(step.get("action"))
        heading = action or _clean(step["outcome"]) or "No outcome recorded"
        c.text(
            note,
            "step",
            f"{number} · {heading}",
            x=self.NOTE_X + 14,
            width=self.NOTE_W - 28,
            size=14,
            color=_INK,
            bold=True,
            limit=3 if action else 5,
        )
        pill = ET.SubElement(note, "g", {"data-role": "verdict-label"})
        c.rect(pill, self.NOTE_X + 14, c.y - 12, int(len(label) * 6.6) + 16, 17, fill=fill, stroke=color, rx=8)
        text = ET.SubElement(pill, "text", {"x": str(self.NOTE_X + 22), "y": str(c.y + 1), "font-size": "11"})
        text.set("fill", color)
        text.text = label
        c.y += 20
        if finding and self.promoted == "finding":
            pass  # The header already names this step's finding.
        elif finding and self.titles.get(finding):
            severity = self.severities.get(finding, "")
            because = f"Works because: {finding}" + (f" · {severity}" if severity else "")
            c.text(
                note,
                "finding",
                f"{because} · {self.titles[finding]}",
                x=self.NOTE_X + 14,
                width=self.NOTE_W - 28,
                size=12,
                color=_TEXT,
                limit=3,
            )
        elif finding:
            c.text(
                note,
                "finding",
                f"Works because: {finding}",
                x=self.NOTE_X + 14,
                width=self.NOTE_W - 28,
                size=12,
                color=_TEXT,
            )
        if action and step["outcome"]:
            c.text(
                note,
                "outcome",
                step["outcome"],
                x=self.NOTE_X + 14,
                width=self.NOTE_W - 28,
                size=12,
                color=_TEXT,
                limit=4,
            )
        reason = _clean(step.get("reason"))
        if unchecked:
            c.text(
                note,
                "reason",
                "The review did not reach this step.",
                x=self.NOTE_X + 14,
                width=self.NOTE_W - 28,
                size=12,
                color=_MUTED,
            )
        elif reason and verdict in _REASON_HEADING:
            c.y += 2
            c.text(
                note,
                "reason-heading",
                _REASON_HEADING[verdict],
                x=self.NOTE_X + 14,
                width=self.NOTE_W - 28,
                size=12,
                color=color,
                bold=True,
            )
            c.text(note, "reason", reason, x=self.NOTE_X + 14, width=self.NOTE_W - 28, size=12, color=_TEXT, limit=6)
        for control in step["controls_found"][:4]:
            c.text(
                note,
                "control",
                f"Control · {control}",
                x=self.NOTE_X + 14,
                width=self.NOTE_W - 28,
                size=11,
                color=_MUTED,
                limit=2,
            )
        self._evidence(group, note, step["evidence"])
        note_bottom = c.y + 2
        rect = c.rect(
            note, self.NOTE_X, top, self.NOTE_W, note_bottom - top, fill=fill, stroke=color, rx=8, stroke_width="2"
        )
        if dashed:
            rect.set("stroke-dasharray", "7 5")
        note.remove(rect)
        note.insert(0, rect)

        # The arrow on the left, level with the top of the note.
        arrow = ET.SubElement(group, "g", {"data-role": "arrow"})
        source = _column(self.parties, step.get("from") or "Attacker")
        target = _column(self.parties, step.get("to") or self.parties[1])
        x1, x2 = self.columns[source], self.columns[target]
        y = top + 34
        circle = ET.SubElement(arrow, "circle", cx="16", cy=str(top + 18), r="11", fill=color)
        if dashed or verdict == "inconclusive":
            circle.set("fill", "#ffffff")
            circle.set("stroke", color)
            circle.set("stroke-width", "2")
        num = ET.SubElement(arrow, "text", {"x": "16", "y": str(top + 23), "font-size": "13", "font-weight": "bold"})
        num.set("text-anchor", "middle")
        num.set("fill", color if (dashed or verdict == "inconclusive") else "#ffffff")
        num.text = str(number)
        if x1 == x2:
            # A step inside one party: a short loop back to the same lifeline.
            d = f"M{x1} {y}H{x1 + 40}V{y + 22}H{x1 + 8}"
            attrs = {"d": d, "fill": "none", "stroke": color, "stroke-width": "2.2"}
            if dashed:
                attrs["stroke-dasharray"] = "7 5"
            ET.SubElement(arrow, "path", attrs)
            _arrow(arrow, x1 + 14, y + 22, x1 + 6, y + 22, color)
            label_x, label_y = x1 + 46, y + 14
            anchor = "start"
        else:
            _arrow(arrow, x1, y, x2 + (-8 if x2 > x1 else 8), y, color, dashed=dashed, width="2.5")
            label_x, label_y = (x1 + x2) // 2, y - 7
            anchor = "middle"
        saved = c.y
        width = max(150, abs(x2 - x1) + 30) if x1 != x2 else 180
        if anchor == "middle":
            # Keep a centred label inside the diagram's left area.
            label_x = min(max(label_x, 30 + width // 2), 505 - width // 2)
        lines = len(_wrap(action or f"Step {number}", width, 11, limit=2))
        c.y = label_y - (lines - 1) * 16
        c.text(
            arrow,
            "action",
            action or f"Step {number}",
            x=label_x,
            width=width,
            size=11,
            color=_INK,
            anchor=anchor,
            limit=2,
        )
        c.y = max(saved, y + 40)

        for mitigation in self.fixes.get(number, []):
            self._fix(group, mitigation)
        c.y += 6

    def _evidence(self, group: ET.Element, note: ET.Element, location: dict | None) -> None:
        c = self.c
        if not location:
            c.text(
                note,
                "gap",
                "No source location recorded",
                x=self.NOTE_X + 14,
                width=self.NOTE_W - 28,
                size=11,
                color=_MUTED,
            )
            return
        for key in ("file", "line", "repository_id", "sha256"):
            if location.get(key) is not None:
                group.set("data-" + key.replace("_", "-"), str(location[key]))
        site = location["file"] + (f":{location['line']}" if location.get("line") else "")
        repo = location.get("repository_id")
        c.text(
            note,
            "evidence",
            f"{repo} · {site}" if repo else site,
            x=self.NOTE_X + 14,
            width=self.NOTE_W - 28,
            size=11,
            color=_MUTED,
            mono=True,
        )

    def _fix(self, group: ET.Element, mitigation: dict) -> None:
        c = self.c
        top = c.y + 4
        box = ET.SubElement(group, "g", {"data-role": "fix", "data-mitigation-id": str(mitigation["id"])})
        c.y = top + 18
        c.text(
            box,
            "fix-heading",
            "✕ Fix breaks the chain here",
            x=self.NOTE_X + 14,
            width=self.NOTE_W - 28,
            size=12,
            color=_GREEN,
            bold=True,
        )
        priority = str(mitigation.get("priority") or "")
        label = mitigation["id"] + (f" · {priority}" if re.fullmatch(r"P[1-3]", priority) else "")
        c.text(
            box,
            "fix",
            f"{label} · {_clean(mitigation.get('title'))}",
            x=self.NOTE_X + 14,
            width=self.NOTE_W - 28,
            size=12,
            color=_INK,
            limit=3,
        )
        bottom = c.y
        rect = c.rect(box, self.NOTE_X, top, self.NOTE_W, bottom - top, fill=_GREEN_BG, stroke=_GREEN, rx=6)
        box.remove(rect)
        box.insert(0, rect)
        c.y = bottom + 4

    def lifelines(self, top: int, bottom: int) -> None:
        lines = ET.Element("g", {"data-role": "lifelines"})
        for x in self.columns:
            ET.SubElement(
                lines,
                "path",
                {"d": f"M{x} {top}V{bottom}", "stroke": _GREY, "stroke-dasharray": "4 4", "fill": "none"},
            )
        self.c.root.insert(3, lines)

    def goal(self) -> None:
        c = self.c
        goal = _clean(self.case.get("goal"))
        if not goal:
            return
        c.y += 8
        top = c.y
        box = ET.SubElement(c.root, "g", {"data-role": "goal-box"})
        c.y = top + 20
        reached = {"fully_viable": "GOAL · REACHED IN THE CODE"}.get(
            self.case["chain_verdict"], "GOAL IF EVERY STEP HOLDS"
        )
        c.text(box, "goal-label", reached, x=46, width=440, size=11, color="#d0d5dd", bold=True)
        c.text(box, "goal-text", goal, x=46, width=440, size=13, color="#ffffff", bold=True, limit=4)
        rect = c.rect(box, 30, top, 470, c.y - top, fill=_INK, stroke=_INK, rx=8)
        box.remove(rect)
        box.insert(0, rect)
        c.y += 10


def _case(case: dict, model: dict, titles: dict[str, str], severities: dict[str, str]) -> bytes:
    caption, promoted = _case_caption(case, titles)
    canvas = _Canvas("abuse-case", case["id"], case["title"], caption)
    canvas.root.set("data-verdict", case["chain_verdict"])
    canvas.root.set("data-verification-complete", str(case["verification_complete"]).lower())
    verdict = case["chain_verdict"].replace("_", " ")
    verification = "Verification complete" if case["verification_complete"] else "Verification incomplete"
    canvas.y += 4
    canvas.text(
        canvas.root,
        "verdict",
        f"{verdict.capitalize()} · {verification} · {_summary(case)}",
        size=12,
        color=_BLUE,
        bold=True,
    )
    for field in ("actor", "goal", "prerequisite"):
        if case[field] and field != promoted:
            canvas.text(canvas.root, field, f"{field.capitalize()} · {case[field]}", size=12, color=_TEXT, limit=4)
    canvas.close_header()
    canvas.text(
        canvas.root,
        "hint",
        "Read top to bottom. Each arrow is one attacker step; the box on the right says what it achieves and why.",
        size=12,
        color=_MUTED,
    )
    canvas.y += 8
    sequence = _Sequence(canvas, case, model, titles, severities, promoted)
    top = sequence.heads()
    for step in case["steps"]:
        sequence.step(step)
    sequence.lifelines(top, canvas.y)
    sequence.goal()
    canvas.y += 12
    ET.SubElement(canvas.root, "path", {"d": f"M30 {canvas.y - 14}H870", "stroke": "#eaecf0"})
    canvas.text(
        canvas.root,
        "legend",
        "Red: confirmed in the code · amber dashed: not decided, reason given · grey: refuted or not checked · "
        "green: blocked, or the fix that breaks the chain · checked in the code, not against a running system",
        size=11,
        color=_MUTED,
    )
    return canvas.finish()


def case_findings(case: dict) -> list[str]:
    """The distinct findings of a case's steps, in step order."""
    found = []
    for step in case.get("steps") or []:
        identifier = step.get("finding_id") if isinstance(step, dict) else None
        if isinstance(identifier, str) and _FINDING_ID.fullmatch(identifier) and identifier not in found:
            found.append(identifier)
    return found


def case_file_name(case: dict) -> str:
    """``abuse-case-<case-id>_<finding-id>….svg``; the case ID is the part before the first underscore.

    A name that would reach the length bound keeps the leading finding IDs and counts the rest.
    """
    base, findings = f"abuse-case-{case['id']}", case_findings(case)
    full = base + "".join(f"_{f}" for f in findings) + ".svg"
    if len(full) <= _MAX_NAME:
        return full
    for kept in range(len(findings) - 1, -1, -1):
        name = base + "".join(f"_{f}" for f in findings[:kept]) + f"_and-{len(findings) - kept}-more.svg"
        if len(name) <= _MAX_NAME:
            return name
    raise ValueError("invalid SVG abuse case ID")


def abuse_case_findings(model: dict) -> dict[str, list[str]]:
    """Every finding ID of each abuse-case diagram, by its file name, for the export result."""
    return {case_file_name(case): case_findings(case) for case in model.get("abuse_case_analysis", {}).get("cases", [])}


def diagrams(model: dict) -> Iterator[tuple[str, bytes]]:
    """Every injection finding, other findings with traces and recorded cases get files. Never use titles as paths."""
    qualified = model.get("meta", {}).get("schema_version") == 2
    findings = register_threats(model)
    for finding in findings:
        paths = reviewed_paths(finding, qualified)
        if not _established(finding, paths) and not (is_injection(finding) and _anchor(finding)):
            continue
        identifier = display_id(finding["id"])
        if not re.fullmatch(r"F-[0-9]{3,100}", identifier):
            raise ValueError("invalid SVG finding ID")
        yield f"data-flow-{identifier}.svg", _flow(identifier, finding, model, paths)
    titles = {display_id(t["id"]): strip_trailing_locator(t["title"]) for t in findings}
    severities = {display_id(t["id"]): _severity(t) for t in findings}
    for case in model.get("abuse_case_analysis", {}).get("cases", []):
        identifier = case["id"]
        if not re.fullmatch(r"(?:AC-T|AC-B|AC|ORG-AC|REPO-AC|MODEL-AC)-[0-9]{3,100}", identifier):
            raise ValueError("invalid SVG abuse case ID")
        yield case_file_name(case), _case(case, model, titles, severities)


__all__ = ["Location", "abuse_case_findings", "case_file_name", "diagrams"]
