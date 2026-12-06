"""Draw the Mermaid diagrams of a report as plain SVG, without a browser (REQ-014).

The HTML report draws its Mermaid blocks with the Mermaid CLI when it runs. Where it
does not, as in the container image or in `appsec-analyzer export`, this module
draws the part of Mermaid that reports use:

- sequenceDiagram: participant and actor (with `as` labels), autonumber, messages
  (->> -->> -> --> -x --x -) --)), notes, and alt/else, opt, loop, par/and,
  critical/option and break blocks;
- flowchart and graph, LR or TB/TD: nodes in the common shapes, --> -.-> ==> ---
  and "-- text -->" edges with labels, subgraphs, and classDef, class, style and
  linkStyle colours.

Any other statement returns None, and the caller keeps that block as text. The
output holds only shapes, paths and text: labels are encoded, colours pass an
allow-list, and there is no script, link or foreignObject, so a drawing passes the
saved-report SVG check (appsec_analyzer.export_assets.validate_svg).
"""

from __future__ import annotations

import hashlib
import html
import re

FONT = "Helvetica, Arial, sans-serif"
FONT_PX = 14
SMALL_PX = 12
LINE_H = 18
INK = "#0f172a"
LINE = "#475569"
MUTED = "#64748b"

# Bounds for text that a model or an analyzed repository may have written.
MAX_SOURCE = 64_000
MAX_LABEL = 600
MAX_LABEL_LINES = 12
MAX_ITEMS = 400


class Unsupported(Exception):
    """The diagram uses Mermaid syntax this renderer does not draw."""


def render_svg(source: str) -> str | None:
    """One Mermaid diagram as an SVG document, or None when it uses syntax this module does not draw."""
    if len(source) > MAX_SOURCE:
        return None
    lines = [_statement(line) for line in source.splitlines()]
    lines = [line for line in lines if line and not line.startswith("%%")]
    if not lines:
        return None
    head = lines[0].split()
    prefix = "m" + hashlib.sha256(source.encode("utf-8", "replace")).hexdigest()[:10]
    try:
        if head == ["sequenceDiagram"]:
            return _Sequence(lines[1:]).svg(prefix)
        if head[0] in ("flowchart", "graph") and len(head) <= 2:
            direction = head[1].upper() if len(head) == 2 else "TB"
            if direction not in ("LR", "TB", "TD"):
                return None
            return _Flowchart(lines[1:], horizontal=direction == "LR").svg(prefix)
    except (Unsupported, RecursionError):
        return None
    return None


# ---------------------------------------------------------------------------
# Text
# ---------------------------------------------------------------------------

_INVALID_XML_RE = re.compile(
    "[\x00-\x08\x0b\x0c\x0e-\x1f\x7f%s-%s%s%s]" % (chr(0xD800), chr(0xDFFF), chr(0xFFFE), chr(0xFFFF))
)
_BREAK_RE = re.compile(r"<br\s*/?>", re.IGNORECASE)
_FORMAT_TAG_RE = re.compile(r"</?(?:b|i|u|em|strong|small|code|span|sub|sup)\b[^<>]*>", re.IGNORECASE)
_MERMAID_ENTITY_RE = re.compile(r"#(\d{1,7}|[A-Za-z]{2,10});")


def _statement(line: str) -> str:
    """A source line without the optional ';' that ends a statement; an entity code such as #gt; keeps it."""
    line = line.strip()
    if line.endswith(";") and not re.search(r"#\w+;$", line):
        line = line[:-1].rstrip()
    return line


def _entity(match: re.Match[str]) -> str:
    code = match[1]
    if code.isdigit():
        value = int(code)
        return chr(value) if value <= 0x10FFFF else ""
    return html.unescape(f"&{code};")


def _text_lines(raw: str) -> list[str]:
    """A Mermaid label as plain lines: <br> breaks, entity codes decoded, formatting tags dropped."""
    text = raw.strip()
    if len(text) >= 2 and text[0] == text[-1] == '"':
        text = text[1:-1]
    if len(text) > MAX_LABEL:
        text = text[: MAX_LABEL - 1] + "…"
    text = _MERMAID_ENTITY_RE.sub(_entity, text)
    text = html.unescape(_FORMAT_TAG_RE.sub("", _BREAK_RE.sub("\n", text)))
    text = _INVALID_XML_RE.sub("", text)
    return [" ".join(part.split()) for part in text.split("\n")]


def _char_em(ch: str) -> float:
    if ch in "iljI.,:;!|'`":
        return 0.28
    if ch in 'ftr()[]{}/\\- "*':
        return 0.36
    if ch in "mwMW@%":
        return 0.86
    if ch.isupper():
        return 0.68
    if ch.isdigit() or ch.islower():
        return 0.56
    return 0.62 if ord(ch) < 0x2000 else 1.0


def _width(text: str, px: float = FONT_PX) -> float:
    """Estimated rendered width; a little generous, so text stays inside its shape."""
    return sum(_char_em(ch) for ch in text) * px


def _wrap(lines: list[str], max_w: float, px: float = FONT_PX) -> list[str]:
    """Greedy word wrap; a word longer than a line, such as a path, breaks where it fits."""
    out: list[str] = []
    for line in lines:
        current = ""
        for word in line.split(" "):
            while _width(word, px) > max_w and len(word) > 1:
                if current:
                    out.append(current)
                    current = ""
                total, cut = 0.0, len(word)
                for index, ch in enumerate(word):
                    total += _char_em(ch) * px
                    if total > max_w:
                        cut = max(1, index)
                        break
                out.append(word[:cut])
                word = word[cut:]
            candidate = f"{current} {word}" if current else word
            if current and _width(candidate, px) > max_w:
                out.append(current)
                current = word
            else:
                current = candidate
        out.append(current)
    if len(out) > MAX_LABEL_LINES:
        out = out[: MAX_LABEL_LINES - 1] + [out[MAX_LABEL_LINES - 1] + " …"]
    return out or [""]


def _esc(text: str) -> str:
    return html.escape(text, quote=True)


def _line_h(px: float) -> float:
    return LINE_H if px >= FONT_PX else px + 5


def _text(x: float, top: float, lines: list[str], *, anchor="middle", px=FONT_PX, fill=INK, weight="", halo="") -> str:
    """Lines of text whose first line box starts at *top*; a halo keeps it legible over lines."""
    bold = f' font-weight="{_esc(weight)}"' if weight else ""
    if halo:
        bold += f' stroke="{_esc(halo)}" stroke-width="4" stroke-linejoin="round" paint-order="stroke"'
    step = _line_h(px)
    return "".join(
        f'<text x="{x:.1f}" y="{top + index * step + step * 0.74:.1f}" font-size="{px}" fill="{_esc(fill)}"'
        f' text-anchor="{anchor}"{bold}>{_esc(line)}</text>'
        for index, line in enumerate(lines)
    )


def _block_width(lines: list[str], px: float = FONT_PX) -> float:
    return max((_width(line, px) for line in lines), default=0.0)


# ---------------------------------------------------------------------------
# Colours and markers
# ---------------------------------------------------------------------------

_COLOUR_RE = re.compile(r"#[0-9A-Fa-f]{3,8}|[A-Za-z]{3,20}|rgba?\(\s*[\d.]+%?(?:\s*,\s*[\d.]+%?){2,3}\s*\)")
_LENGTH_RE = re.compile(r"\d{1,3}(?:\.\d{1,2})?(?:px)?")
_DASH_RE = re.compile(r"\d{1,3}(?:\.\d{1,2})?(?:[ ,]+\d{1,3}(?:\.\d{1,2})?){0,5}")
_STYLE_KEYS = {
    "fill": _COLOUR_RE,
    "stroke": _COLOUR_RE,
    "color": _COLOUR_RE,
    "stroke-width": _LENGTH_RE,
    "stroke-dasharray": _DASH_RE,
    "font-weight": re.compile(r"bold|normal|[1-9]00"),
}


def _style(text: str) -> dict[str, str]:
    """Mermaid style properties; only the allow-listed keys with plain values survive."""
    out: dict[str, str] = {}
    for part in re.split(r",(?![^()]*\))", text):
        key, _, value = part.partition(":")
        key, value = key.strip().lower(), value.strip()
        pattern = _STYLE_KEYS.get(key)
        if pattern and pattern.fullmatch(value):
            out[key] = value.removesuffix("px") if key == "stroke-width" else value
    return out


def _paint(style: dict[str, str], fill: str, stroke: str, width: str = "1.5") -> str:
    attributes = (
        f' fill="{_esc(style.get("fill", fill))}" stroke="{_esc(style.get("stroke", stroke))}"'
        f' stroke-width="{_esc(style.get("stroke-width", width))}"'
    )
    if "stroke-dasharray" in style:
        attributes += f' stroke-dasharray="{_esc(style["stroke-dasharray"])}"'
    return attributes


class _Markers:
    """Arrow heads, one per kind and colour, with ids unique to this drawing."""

    def __init__(self, prefix: str) -> None:
        self.prefix = prefix
        self.ids: dict[tuple[str, str], str] = {}
        self.defs: list[str] = []

    def get(self, kind: str, colour: str) -> str:
        key = (kind, colour)
        if key not in self.ids:
            ident = f"{self.prefix}-{kind}-{len(self.ids)}"
            paint = _esc(colour)
            shape = {
                "arrow": f'<path d="M0,0 L10,5 L0,10 z" fill="{paint}"/>',
                "open": f'<path d="M1,1 L9,5 L1,9" fill="none" stroke="{paint}" stroke-width="1.6"/>',
                "cross": f'<path d="M1,1 L9,9 M9,1 L1,9" fill="none" stroke="{paint}" stroke-width="1.6"/>',
            }[kind]
            self.ids[key] = ident
            self.defs.append(
                f'<marker id="{ident}" viewBox="0 0 10 10" refX="{5 if kind == "cross" else 9.5}" refY="5"'
                f' markerWidth="9" markerHeight="9" markerUnits="userSpaceOnUse" orient="auto">{shape}</marker>'
            )
        return self.ids[key]

    def svg(self) -> str:
        return "<defs>" + "".join(self.defs) + "</defs>" if self.defs else ""


def _document(bounds: tuple[float, float, float, float], parts: list[str], markers: _Markers, title: str) -> str:
    left, top, right, bottom = bounds
    left, top = left - 12, top - 12
    width, height = right - left + 12, bottom - top + 12
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="{left:.0f} {top:.0f} {width:.0f} {height:.0f}"'
        f' width="{width:.0f}" height="{height:.0f}" style="max-width:100%;height:auto"'
        f' font-family="{FONT}" role="img" aria-label="{title}">'
        f"<title>{title}</title>{markers.svg()}"
        f'<rect x="{left:.0f}" y="{top:.0f}" width="{width:.0f}" height="{height:.0f}" fill="#ffffff"/>'
        + "".join(parts)
        + "</svg>"
    )


# ---------------------------------------------------------------------------
# Sequence diagrams
# ---------------------------------------------------------------------------

_PARTICIPANT_RE = re.compile(r"(participant|actor)\s+(\S+?)(?:\s+as\s+(.+))?")
_MESSAGE_RE = re.compile(
    r"(?P<a>[^:<>]+?)\s*(?P<op>-->>|->>|--x|-x|--\)|-\)|-->|->)(?P<act>[+-]?)\s*(?P<b>[^:<>]+?)\s*:(?P<text>.*)"
)
_NOTE_RE = re.compile(r"note\s+(over|left of|right of)\s+([^:]+?)\s*:(.*)", re.IGNORECASE)
_AUTONUMBER_RE = re.compile(r"autonumber(?:\s+(\d{1,6}))?(?:\s+(\d{1,6}))?")
_OPENERS = ("alt", "opt", "loop", "par", "critical", "break")
_SEPARATORS = ("else", "and", "option")
_MESSAGE_MAX_W = 260
_NOTE_MAX_W = 200
_NOTE_PX = SMALL_PX + 1


class _Sequence:
    def __init__(self, lines: list[str]) -> None:
        self.order: list[str] = []
        self.label: dict[str, list[str]] = {}
        self.actor: dict[str, bool] = {}
        self.events: list[tuple] = []
        self.number: tuple[int, int] | None = None
        depth = 0
        for line in lines:
            word = line.split()[0]
            if match := _PARTICIPANT_RE.fullmatch(line):
                ident = self._participant(match[2])
                self.actor[ident] = match[1] == "actor"
                self.label[ident] = _wrap(_text_lines(match[3] or ident), 150)
            elif match := _AUTONUMBER_RE.fullmatch(line):
                self.number = (int(match[1] or 1), int(match[2] or 1))
            elif word in ("activate", "deactivate"):
                continue
            elif match := _NOTE_RE.fullmatch(line):
                who = [self._participant(name.strip()) for name in match[2].split(",")]
                if not 1 <= len(who) <= 2 or (len(who) == 2 and match[1].lower() != "over"):
                    raise Unsupported(line)
                self.events.append(("note", match[1].lower(), who, _text_lines(match[3])))
            elif word in _OPENERS:
                depth += 1
                self.events.append(("open", word, _text_lines(line[len(word) :])))
            elif word in _SEPARATORS:
                if not depth:
                    raise Unsupported(line)
                self.events.append(("separator", _text_lines(line[len(word) :])))
            elif line == "end":
                if not depth:
                    raise Unsupported(line)
                depth -= 1
                self.events.append(("end",))
            elif match := _MESSAGE_RE.fullmatch(line):
                a, b = self._participant(match["a"].strip()), self._participant(match["b"].strip())
                self.events.append(("message", a, b, match["op"], _text_lines(match["text"])))
            else:
                raise Unsupported(line)
            if len(self.order) > 40 or len(self.events) > MAX_ITEMS:
                raise Unsupported("diagram too large")
        if depth or not self.order:
            raise Unsupported("unbalanced blocks")

    def _participant(self, ident: str) -> str:
        if not ident or any(ch.isspace() for ch in ident):
            raise Unsupported(ident)
        if ident not in self.label:
            self.order.append(ident)
            self.label[ident] = _wrap(_text_lines(ident), 150)
            self.actor[ident] = False
        return ident

    def _columns(self) -> tuple[dict[str, float], dict[str, float]]:
        """Lifeline positions: far enough apart for every label, note and box between them."""
        index = {ident: i for i, ident in enumerate(self.order)}
        width = {ident: max(90.0, _block_width(self.label[ident]) + 24) for ident in self.order}
        need: list[dict[int, float]] = [{} for _ in self.order]

        def at_least(i: int, k: int, distance: float) -> None:
            i, k = min(i, k), max(i, k)
            if 0 <= i < k < len(self.order):
                need[k][i] = max(need[k].get(i, 0.0), distance)

        for k in range(1, len(self.order)):
            at_least(k - 1, k, (width[self.order[k - 1]] + width[self.order[k]]) / 2 + 30)
        numbered = 22 if self.number else 0
        for event in self.events:
            if event[0] == "message":
                _, a, b, _, text = event
                label_w = _block_width(_wrap(text, _MESSAGE_MAX_W))
                if a == b:
                    at_least(index[a], index[a] + 1, label_w + 56 + numbered)
                else:
                    at_least(index[a], index[b], label_w + 30 + numbered)
            elif event[0] == "note":
                _, place, who, text = event
                note_w = _block_width(_wrap(text, _NOTE_MAX_W, _NOTE_PX), _NOTE_PX) + 20
                i = index[who[0]]
                if len(who) == 2:
                    at_least(i, index[who[1]], note_w - 50)
                elif place == "over":
                    at_least(i - 1, i, note_w / 2 + 16)
                    at_least(i, i + 1, note_w / 2 + 16)
                elif place == "left of":
                    at_least(i - 1, i, note_w + 24)
                else:
                    at_least(i, i + 1, note_w + 24)
        x: dict[str, float] = {}
        for k, ident in enumerate(self.order):
            x[ident] = max((x[self.order[i]] + d for i, d in need[k].items()), default=0.0)
        return x, width

    def _note_box(self, event: tuple, x: dict[str, float]) -> tuple[float, float, list[str]]:
        _, place, who, text = event
        lines = _wrap(text, _NOTE_MAX_W, _NOTE_PX)
        note_w = _block_width(lines, _NOTE_PX) + 20
        if len(who) == 2:
            low, high = sorted((x[who[0]], x[who[1]]))
            low, high = low - 25, high + 25
            if high - low < note_w:
                middle = (low + high) / 2
                low, high = middle - note_w / 2, middle + note_w / 2
            return low, high, lines
        centre = x[who[0]]
        if place == "left of":
            return centre - 12 - note_w, centre - 12, lines
        if place == "right of":
            return centre + 12, centre + 12 + note_w, lines
        return centre - note_w / 2, centre + note_w / 2, lines

    def _reach(self, event: tuple, x: dict[str, float]) -> tuple[float, float] | None:
        """The horizontal extent of a message or note."""
        if event[0] == "message":
            _, a, b, _, text = event
            if a == b:
                return x[a], x[a] + 44 + _block_width(_wrap(text, _MESSAGE_MAX_W))
            low, high = sorted((x[a], x[b]))
            return low, high
        if event[0] == "note":
            return self._note_box(event, x)[:2]
        return None

    def _frames(self, x: dict[str, float]) -> list[tuple[float, float]]:
        """The horizontal extent of each block, in the order the blocks open."""
        spans: list[list[float]] = []
        stack: list[int] = []
        for event in self.events:
            if event[0] == "open":
                spans.append([float("inf"), float("-inf"), 0.0])
                stack.append(len(spans) - 1)
            elif event[0] == "end":
                inner = stack.pop()
                for outer in stack:
                    spans[outer][2] = max(spans[outer][2], spans[inner][2] + 1)
            elif reach := self._reach(event, x):
                for frame in stack:
                    spans[frame][0] = min(spans[frame][0], reach[0])
                    spans[frame][1] = max(spans[frame][1], reach[1])
        extents = []
        for low, high, nested in spans:
            if low == float("inf"):
                low, high = min(x.values()), max(x.values())
            pad = 18 + 10 * nested
            extents.append((low - pad, max(high + pad, low - pad + 180)))
        return extents

    def svg(self, prefix: str) -> str:
        x, width = self._columns()
        extents = self._frames(x)
        markers = _Markers(prefix)
        frames_drawn: list[str] = []
        back: list[str] = []
        front: list[str] = []
        number = self.number[0] if self.number else 0

        def head_h(ident: str) -> float:
            return len(self.label[ident]) * LINE_H + (40 if self.actor[ident] else 16)

        header = max(head_h(ident) for ident in self.order)
        y = header + 22
        open_frames: list[tuple[int, float]] = []
        opened = 0
        for event in self.events:
            kind = event[0]
            if kind == "message":
                _, a, b, op, text = event
                label = _wrap(text, _MESSAGE_MAX_W)
                marker = {">>": "arrow", "x": "cross", ")": "open", ">": None}[op.lstrip("-")]
                if a == b:
                    front.append(_text(x[a] + 10, y, label, anchor="start"))
                    y += len(label) * LINE_H + 4
                    path = f"M{x[a]:.1f},{y:.1f} H{x[a] + 34:.1f} V{y + 20:.1f} H{x[a] + 2:.1f}"
                    after = y + 20
                else:
                    front.append(_text((x[a] + x[b]) / 2 + (6 if self.number and x[b] > x[a] else 0), y, label))
                    y += len(label) * LINE_H + 6
                    path = f"M{x[a]:.1f},{y:.1f} H{x[b]:.1f}"
                    after = y
                dash = ' stroke-dasharray="5 4"' if op.startswith("--") else ""
                end = f' marker-end="url(#{markers.get(marker, LINE)})"' if marker else ""
                front.append(f'<path d="{path}" fill="none" stroke="{LINE}" stroke-width="1.5"{dash}{end}/>')
                if self.number:
                    front.append(f'<circle cx="{x[a]:.1f}" cy="{y:.1f}" r="9" fill="{LINE}"/>')
                    front.append(_text(x[a], y - 7.5, [str(number)], px=10, fill="#ffffff", weight="bold"))
                    number += self.number[1]
                y = after + 16
            elif kind == "note":
                low, high, lines = self._note_box(event, x)
                box_h = len(lines) * _line_h(_NOTE_PX) + 12
                front.append(
                    f'<rect x="{low:.1f}" y="{y:.1f}" width="{high - low:.1f}" height="{box_h:.1f}" rx="3"'
                    f' fill="#fff8db" stroke="#d4a72c" stroke-width="1"/>'
                    + _text((low + high) / 2, y + 6, lines, px=_NOTE_PX)
                )
                y += box_h + 12
            elif kind == "open":
                left, right = extents[opened]
                tab = _width(event[1], SMALL_PX) + 18
                text = [f"[{line}]" for line in event[2] if line]
                label = _wrap(text, max(right - left - tab - 16, 100), _NOTE_PX) if text else []
                open_frames.append((opened, y))
                opened += 1
                back.append(
                    f'<path d="M{left:.1f},{y:.1f} H{left + tab:.1f} V{y + 14:.1f} L{left + tab - 6:.1f},{y + 20:.1f}'
                    f' H{left:.1f} Z" fill="#e2e8f0" stroke="#94a3b8" stroke-width="1"/>'
                    + _text(left + 8, y + 2, [event[1]], anchor="start", px=SMALL_PX, weight="bold")
                    + _text(left + tab + 8, y + 2, label, anchor="start", px=_NOTE_PX, fill=MUTED)
                )
                y += max(22.0, len(label) * _line_h(_NOTE_PX) + 6) + 10
            elif kind == "separator":
                left, right = extents[open_frames[-1][0]]
                text = [f"[{line}]" for line in event[1] if line]
                label = _wrap(text, right - left - 16, _NOTE_PX) if text else []
                back.append(
                    f'<path d="M{left:.1f},{y:.1f} H{right:.1f}" fill="none" stroke="#94a3b8" stroke-width="1"'
                    f' stroke-dasharray="3 3"/>' + _text((left + right) / 2, y + 3, label, px=_NOTE_PX, fill=MUTED)
                )
                y += len(label) * _line_h(_NOTE_PX) + 14
            elif kind == "end":
                index, top = open_frames.pop()
                left, right = extents[index]
                y += 2
                frames_drawn.append(
                    f'<rect x="{left:.1f}" y="{top:.1f}" width="{right - left:.1f}" height="{y - top:.1f}"'
                    f' fill="none" stroke="#94a3b8" stroke-width="1"/>'
                )
                y += 14
        bottom = y + 6
        lifelines, heads = [], []
        for ident in self.order:
            lifelines.append(
                f'<path d="M{x[ident]:.1f},{header:.1f} V{bottom:.1f}" fill="none" stroke="#94a3b8"'
                f' stroke-width="1" stroke-dasharray="4 4"/>'
            )
            heads.append(self._head(ident, x[ident], width[ident], header - head_h(ident), head_h(ident)))
            heads.append(self._head(ident, x[ident], width[ident], bottom, head_h(ident)))
        reaches = [r for r in (self._reach(e, x) for e in self.events) if r]
        lows = [x[i] - width[i] / 2 for i in self.order] + [e[0] for e in extents] + [r[0] for r in reaches]
        highs = [x[i] + width[i] / 2 for i in self.order] + [e[1] for e in extents] + [r[1] for r in reaches]
        bounds = (min(lows), 0.0, max(highs), bottom + header)
        parts = lifelines + frames_drawn + back + heads + front
        return _document(bounds, parts, markers, "Sequence diagram")

    def _head(self, ident: str, cx: float, width: float, top: float, height: float) -> str:
        label = self.label[ident]
        if self.actor[ident]:
            return (
                f'<circle cx="{cx:.1f}" cy="{top + 7:.1f}" r="6" fill="#eef2f7" stroke="{LINE}" stroke-width="1.5"/>'
                f'<path d="M{cx:.1f},{top + 13:.1f} V{top + 25:.1f} M{cx - 9:.1f},{top + 17:.1f} H{cx + 9:.1f}'
                f" M{cx:.1f},{top + 25:.1f} L{cx - 7:.1f},{top + 34:.1f} M{cx:.1f},{top + 25:.1f}"
                f' L{cx + 7:.1f},{top + 34:.1f}" fill="none" stroke="{LINE}" stroke-width="1.5"/>'
                + _text(cx, top + 38, label)
            )
        return (
            f'<rect x="{cx - width / 2:.1f}" y="{top:.1f}" width="{width:.1f}" height="{height:.1f}" rx="4"'
            f' fill="#eef2f7" stroke="{MUTED}" stroke-width="1.2"/>'
            + _text(cx, top + (height - len(label) * LINE_H) / 2, label)
        )


# ---------------------------------------------------------------------------
# Flowcharts
# ---------------------------------------------------------------------------

_ID_RE = re.compile(r"\w+")
_SHAPES = (
    ("[[", ("]]",), "subroutine"),
    ("[(", (")]",), "cylinder"),
    ("([", ("])",), "stadium"),
    ("((", ("))",), "circle"),
    ("{{", ("}}",), "hexagon"),
    ("[/", ("/]", "\\]"), "rect"),
    ("[\\", ("\\]", "/]"), "rect"),
    ("[", ("]",), "rect"),
    ("(", (")",), "round"),
    ("{", ("}",), "diamond"),
    (">", ("]",), "rect"),
)
_EDGE_RE = re.compile(
    r"\s*(?:(?P<op>-{2,}>|-\.+->|={2,}>|-{3,}|-\.+-|={3,})"
    r"|(?P<open>--|-\.|==)\s+(?P<text>[^|]+?)\s+(?P<close>-{2,}>|\.+->|={2,}>|-{2,}|\.+-|={2,}))"
    r"\s*(?:\|(?P<label>[^|]*)\|)?\s*"
)
_SUBGRAPH_RE = re.compile(r"subgraph\s+(?:(\w+)\s*\[(.*)\]|(\w+)|(.+))")
_CLASSDEF_RE = re.compile(r"classDef\s+([\w,]+)\s+(.+)")
_CLASS_RE = re.compile(r"class\s+([\w,\s]+?)\s+(\w+)")
_STYLE_RE = re.compile(r"style\s+(\w+)\s+(.+)")
_LINKSTYLE_RE = re.compile(r"linkStyle\s+(default|\d+(?:\s*,\s*\d+)*)\s+(.+)")
_ROW_MAX = 4
_PAD = 14
_CROSS_GAP = 22
_LINE_GAP = 18
_TITLE_PX = 13
_EDGE_LABEL_W = 200


class _Item:
    """A node or a subgraph; positions are relative to the parent until placed."""

    def __init__(self, ident: str, seq: int, parent: _Item | None, sub: bool) -> None:
        self.ident, self.seq, self.parent, self.sub = ident, seq, parent, sub
        self.label = _text_lines(ident)
        self.shape = "rect"
        self.classes: list[str] = []
        self.style: dict[str, str] = {}
        self.children: list[_Item] = []
        self.lines: list[str] = []
        self.x = self.y = self.w = self.h = 0.0
        self.title_h = 0.0

    def chain(self) -> list[_Item]:
        out, item = [], self
        while item is not None:
            out.append(item)
            item = item.parent
        return out


class _Edge:
    def __init__(self, src: _Item, dst: _Item, op: str, label: list[str]) -> None:
        self.src, self.dst = src, dst
        self.dotted, self.thick, self.arrow = "." in op, "=" in op, op.endswith(">")
        self.lines = _wrap(label, _EDGE_LABEL_W, SMALL_PX) if any(label) else []
        self.style: dict[str, str] = {}


class _Flowchart:
    def __init__(self, lines: list[str], horizontal: bool) -> None:
        self.horizontal = horizontal
        self.root = _Item("", 0, None, True)
        self.nodes: dict[str, _Item] = {}
        self.subgraphs: dict[str, _Item] = {}
        self.edges: list[_Edge] = []
        self.classdefs: dict[str, dict[str, str]] = {}
        self.stack: list[_Item] = [self.root]
        self.seq = 0
        link_styles: list[tuple[str, dict[str, str]]] = []
        for line in lines:
            word = line.split()[0]
            if word == "subgraph":
                self._subgraph(line)
            elif line == "end":
                if len(self.stack) == 1:
                    raise Unsupported(line)
                self.stack.pop()
            elif word == "direction":
                continue
            elif match := _CLASSDEF_RE.fullmatch(line):
                for name in match[1].split(","):
                    self.classdefs[name] = _style(match[2])
            elif match := _CLASS_RE.fullmatch(line):
                for ident in re.split(r"[\s,]+", match[1].strip()):
                    if item := self.nodes.get(ident) or self.subgraphs.get(ident):
                        item.classes.append(match[2])
            elif match := _STYLE_RE.fullmatch(line):
                if item := self.nodes.get(match[1]) or self.subgraphs.get(match[1]):
                    item.style.update(_style(match[2]))
            elif match := _LINKSTYLE_RE.fullmatch(line):
                link_styles.append((match[1], _style(match[2])))
            elif word in ("click", "linkStyle", "classDef", "class", "style", "accTitle", "accDescr"):
                raise Unsupported(line)
            else:
                self._statement(line)
            if len(self.nodes) + len(self.subgraphs) > MAX_ITEMS or len(self.edges) > MAX_ITEMS:
                raise Unsupported("diagram too large")
            if len(self.stack) > 12:
                raise Unsupported("subgraphs nested too deeply")
        if len(self.stack) != 1 or not self.nodes:
            raise Unsupported("unbalanced subgraphs")
        for which, style in link_styles:
            targets = (
                self.edges
                if which == "default"
                else [self.edges[int(i)] for i in which.split(",") if int(i) < len(self.edges)]
            )
            for edge in targets:
                edge.style.update(style)
        for item in sorted([*self.nodes.values(), *self.subgraphs.values()], key=lambda item: item.seq):
            item.parent.children.append(item)

    # -- parsing ----------------------------------------------------------------

    def _next(self) -> int:
        self.seq += 1
        return self.seq

    def _subgraph(self, line: str) -> None:
        match = _SUBGRAPH_RE.fullmatch(line)
        if not match:
            raise Unsupported(line)
        ident = match[1] or match[3] or f"_subgraph{len(self.subgraphs)}"
        if ident in self.subgraphs or ident in self.nodes:
            raise Unsupported(line)
        item = _Item(ident, self._next(), self.stack[-1], True)
        if match[2] is not None:
            item.label = _text_lines(match[2])
        elif match[4]:
            item.label = _text_lines(match[4])
        self.subgraphs[ident] = item
        self.stack.append(item)

    def _node(self, line: str, pos: int) -> tuple[_Item, int]:
        match = _ID_RE.match(line, pos)
        if not match:
            raise Unsupported(line)
        ident, pos = match[0], match.end()
        label = shape = None
        for opener, closers, kind in _SHAPES:
            if not line.startswith(opener, pos):
                continue
            start = pos + len(opener)
            inner = len(line[start:]) - len(line[start:].lstrip(" ")) + start
            if line.startswith('"', inner):
                quote = line.find('"', inner + 1)
                if quote < 0:
                    raise Unsupported(line)
                after = len(line[quote + 1 :]) - len(line[quote + 1 :].lstrip(" ")) + quote + 1
                closer = next((c for c in closers if line.startswith(c, after)), None)
                if closer is None:
                    raise Unsupported(line)
                label, pos = line[inner : quote + 1], after + len(closer)
            else:
                found = [(line.find(c, start), c) for c in closers]
                found = [(index, c) for index, c in found if index >= 0]
                if not found:
                    raise Unsupported(line)
                index, closer = min(found)
                label, pos = line[start:index], index + len(closer)
            shape = kind
            break
        classes = []
        while line.startswith(":::", pos):
            match = _ID_RE.match(line, pos + 3)
            if not match:
                raise Unsupported(line)
            classes.append(match[0])
            pos = match.end()
        if ident in self.subgraphs and label is None and not classes:
            return self.subgraphs[ident], pos
        if ident in self.subgraphs:
            raise Unsupported(line)
        item = self.nodes.get(ident)
        if item is None:
            item = self.nodes[ident] = _Item(ident, self._next(), self.stack[-1], False)
        elif item.parent is self.root and len(self.stack) > 1:
            item.parent = self.stack[-1]
        if label is not None:
            item.label, item.shape = _text_lines(label), shape
        item.classes += classes
        return item, pos

    def _group(self, line: str, pos: int) -> tuple[list[_Item], int]:
        items = []
        while True:
            pos = len(line[:pos]) + len(line[pos:]) - len(line[pos:].lstrip(" "))
            item, pos = self._node(line, pos)
            items.append(item)
            rest = pos + len(line[pos:]) - len(line[pos:].lstrip(" "))
            if not line.startswith("&", rest):
                return items, pos
            pos = rest + 1

    def _statement(self, line: str) -> None:
        groups, ops = [], []
        group, pos = self._group(line, 0)
        groups.append(group)
        while pos < len(line):
            match = _EDGE_RE.match(line, pos)
            if not match or not (match["op"] or match["open"]):
                raise Unsupported(line)
            ops.append(match)
            group, pos = self._group(line, match.end())
            groups.append(group)
        for index, match in enumerate(ops):
            op = match["op"] or (match["open"] + match["close"])
            label = _text_lines(match["text"] or match["label"] or "")
            for src in groups[index]:
                for dst in groups[index + 1]:
                    if src is dst or src in dst.chain() or dst in src.chain():
                        raise Unsupported(line)
                    self.edges.append(_Edge(src, dst, op, label))

    # -- layout -----------------------------------------------------------------

    def _measure(self, node: _Item) -> None:
        node.lines = _wrap(node.label, 210 if self.horizontal else 170)
        text_w, text_h = _block_width(node.lines), len(node.lines) * LINE_H
        w, h = text_w + 28, text_h + 18
        if node.shape == "stadium":
            w += h / 2
        elif node.shape == "cylinder":
            h += 16
        elif node.shape == "circle":
            w = h = max(w, h)
        elif node.shape == "diamond":
            w, h = text_w * 1.4 + 40, text_h * 1.4 + 36
        elif node.shape == "hexagon":
            w += 28
        node.w, node.h = max(w, 70.0), max(h, 38.0)

    def _split(self, edge: _Edge) -> tuple[_Item, _Item, _Item]:
        """The innermost container that holds both ends, and the two children of it that do."""
        upper = edge.src.chain()
        lower = edge.dst.chain()
        for i, container in enumerate(upper):
            if container in lower:
                return container, upper[i - 1], lower[lower.index(container) - 1]
        raise Unsupported("edge outside the diagram")

    def _ranks(self, box: _Item, links: list[tuple[_Item, _Item]]) -> dict[int, int]:
        items = box.children
        index = {id(item): n for n, item in enumerate(items)}
        succ: dict[int, set[int]] = {n: set() for n in range(len(items))}
        for a, b in links:
            succ[index[id(a)]].add(index[id(b)])
        # Drop the edges that close a cycle, then rank by the longest path.
        state: dict[int, int] = {}
        acyclic: dict[int, set[int]] = {n: set() for n in succ}
        for start in range(len(items)):
            if start in state:
                continue
            state[start] = 1
            path = [(start, iter(sorted(succ[start])))]
            while path:
                node, following = path[-1]
                step = next(following, None)
                if step is None:
                    state[node] = 2
                    path.pop()
                elif state.get(step) != 1:
                    acyclic[node].add(step)
                    if step not in state:
                        state[step] = 1
                        path.append((step, iter(sorted(succ[step]))))
        rank = {n: 0 for n in succ}
        indegree = {n: 0 for n in succ}
        for n in acyclic:
            for m in acyclic[n]:
                indegree[m] += 1
        ready = [n for n in succ if not indegree[n]]
        while ready:
            n = ready.pop(0)
            for m in sorted(acyclic[n]):
                rank[m] = max(rank[m], rank[n] + 1)
                indegree[m] -= 1
                if not indegree[m]:
                    ready.append(m)
        linked = {n for n in succ if succ[n]} | {m for n in succ for m in succ[n]}
        # A subgraph without links here follows the items declared before it.
        for n, item in enumerate(items):
            if item.sub and n not in linked and n:
                rank[n] = max(rank[m] for m in range(n)) + 1
        return rank

    def _arrange(self, box: _Item, touched: set[int]) -> None:
        for child in box.children:
            self._arrange(child, touched) if child.sub else self._measure(child)
        items = box.children
        links, labels = [], []
        for edge in self.edges:
            container, a, b = self._split(edge)
            if container is box:
                links.append((a, b))
                labels.append((a, b, edge))
        rank = self._ranks(box, links) if items else {}
        last = max(rank.values(), default=-1)
        groups: list[list[_Item]] = [[] for _ in range(last + 1)]
        for n, item in enumerate(items):
            groups[rank[n]].append(item)
        position = {id(item): (r, i) for r, group in enumerate(groups) for i, item in enumerate(group)}
        preds: dict[int, list[_Item]] = {id(item): [] for item in items}
        succs: dict[int, list[_Item]] = {id(item): [] for item in items}
        for a, b in links:
            succs[id(a)].append(b)
            preds[id(b)].append(a)

        def centre(item: _Item) -> float:
            r, i = position[id(item)]
            return (i + 0.5) / len(groups[r])

        for _ in range(2):
            for order, neighbours in ((range(1, len(groups)), preds), (range(len(groups) - 2, -1, -1), succs)):
                for r in order:
                    keyed = []
                    for i, item in enumerate(groups[r]):
                        near = [centre(other) for other in neighbours[id(item)] if position[id(other)][0] != r]
                        keyed.append((sum(near) / len(near) if near else (i + 0.5) / len(groups[r]), i, item))
                    groups[r] = [item for _, _, item in sorted(keyed, key=lambda k: (k[0], k[1]))]
                    for i, item in enumerate(groups[r]):
                        position[id(item)] = (r, i)

        def main(item: _Item) -> float:
            return item.w if self.horizontal else item.h

        def cross(item: _Item) -> float:
            return item.h if self.horizontal else item.w

        # Long ranks of a top-to-bottom chart wrap into rows; linked items take the first row.
        rows: list[list[list[_Item]]] = []
        for group in groups:
            if self.horizontal or len(group) <= _ROW_MAX:
                rows.append([group])
                continue
            linked = [item for item in group if id(item) in touched]
            rest = [item for item in group if id(item) not in touched]
            if linked and rest and len(linked) <= _ROW_MAX:
                rows.append([linked] + [rest[i : i + _ROW_MAX] for i in range(0, len(rest), _ROW_MAX)])
                continue
            count = -(-len(group) // _ROW_MAX)
            size = -(-len(group) // count)
            group = linked + rest
            rows.append([group[i : i + size] for i in range(0, len(group), size)])
        rank_of = {id(item): r for r, group in enumerate(groups) for item in group}
        gaps = []
        for r in range(len(groups) - 1):
            gap = 52.0 if self.horizontal else 40.0
            for a, b, edge in labels:
                low, high = sorted((rank_of[id(a)], rank_of[id(b)]))
                if edge.lines and low <= r < high:
                    need = (
                        _block_width(edge.lines, SMALL_PX) + 36
                        if self.horizontal
                        else len(edge.lines) * _line_h(SMALL_PX) + 26
                    )
                    gap = max(gap, need)
            gaps.append(gap)
        widths = [
            max((sum(cross(i) for i in line) + _CROSS_GAP * (len(line) - 1) for line in lines), default=0)
            for lines in rows
        ]
        content_cross = max(widths, default=0.0)
        along = 0.0
        for r, lines in enumerate(rows):
            for k, line in enumerate(lines):
                depth = max(main(item) for item in line)
                spread = sum(cross(i) for i in line) + _CROSS_GAP * (len(line) - 1)
                offset = (content_cross - spread) / 2
                for item in line:
                    m, c = along + (depth - main(item)) / 2, offset
                    item.x, item.y = (m, c) if self.horizontal else (c, m)
                    offset += cross(item) + _CROSS_GAP
                along += depth + (_LINE_GAP if k < len(lines) - 1 else 0)
            along += gaps[r] if r < len(gaps) else 0
        content_w, content_h = (along, content_cross) if self.horizontal else (content_cross, along)
        if not items:
            content_w, content_h = 120.0, 24.0
        if box is self.root:
            box.w, box.h = content_w, content_h
            return
        box.lines = _wrap(box.label, max(content_w, 240), _TITLE_PX) if any(box.label) else []
        title_w = _block_width(box.lines, _TITLE_PX)
        box.title_h = len(box.lines) * _line_h(_TITLE_PX) + (8 if box.lines else 0)
        box.w = max(content_w, title_w) + 2 * _PAD
        box.h = content_h + box.title_h + 2 * _PAD
        shift_x, shift_y = _PAD + (box.w - 2 * _PAD - content_w) / 2, _PAD + box.title_h
        for item in items:
            item.x += shift_x
            item.y += shift_y

    def _place(self, box: _Item) -> None:
        for child in box.children:
            child.x += box.x
            child.y += box.y
            if child.sub:
                self._place(child)

    # -- drawing ----------------------------------------------------------------

    def _style_of(self, item: _Item) -> dict[str, str]:
        style = {} if item.sub else dict(self.classdefs.get("default", {}))
        for name in item.classes:
            style.update(self.classdefs.get(name, {}))
        style.update(item.style)
        return style

    def _side(self, a: _Item, b: _Item) -> tuple[str, str]:
        """Which sides of *a* and *b* an edge between them leaves and enters."""
        right_of = a.x + a.w <= b.x
        left_of = b.x + b.w <= a.x
        above = a.y + a.h <= b.y
        below = b.y + b.h <= a.y
        options = (
            [
                (right_of, ("right", "left")),
                (left_of, ("left", "right")),
                (above, ("bottom", "top")),
                (below, ("top", "bottom")),
            ]
            if self.horizontal
            else [
                (above, ("bottom", "top")),
                (below, ("top", "bottom")),
                (right_of, ("right", "left")),
                (left_of, ("left", "right")),
            ]
        )
        return next((sides for ok, sides in options if ok), ("bottom", "top") if a.y <= b.y else ("top", "bottom"))

    def _ports(self) -> list[tuple[tuple[float, float], str, tuple[float, float], str]]:
        """Each edge's end points, spread along the side they share with other edges."""
        sides = [self._side(edge.src, edge.dst) for edge in self.edges]
        at: dict[tuple[int, str], list[tuple[float, int, int]]] = {}
        for n, (edge, (out, into)) in enumerate(zip(self.edges, sides)):
            for item, side, other, end in ((edge.src, out, edge.dst, 0), (edge.dst, into, edge.src, 1)):
                along = other.y + other.h / 2 if side in ("left", "right") else other.x + other.w / 2
                at.setdefault((id(item), side), []).append((along, n, end))
        point: dict[tuple[int, int], tuple[float, float]] = {}
        items = {id(edge.src): edge.src for edge in self.edges} | {id(edge.dst): edge.dst for edge in self.edges}
        for (key, side), entries in at.items():
            item = items[key]
            length = item.h if side in ("left", "right") else item.w
            step = min(18.0, length * 0.7 / max(len(entries) - 1, 1))
            for k, (_, n, end) in enumerate(sorted(entries)):
                shift = (k - (len(entries) - 1) / 2) * step
                if side == "left":
                    point[(n, end)] = (item.x, item.y + item.h / 2 + shift)
                elif side == "right":
                    point[(n, end)] = (item.x + item.w, item.y + item.h / 2 + shift)
                elif side == "top":
                    point[(n, end)] = (item.x + item.w / 2 + shift, item.y)
                else:
                    point[(n, end)] = (item.x + item.w / 2 + shift, item.y + item.h)
        return [(point[(n, 0)], out, point[(n, 1)], into) for n, (out, into) in enumerate(sides)]

    def svg(self, prefix: str) -> str:
        touched: set[int] = set()
        for edge in self.edges:
            touched.update(id(item) for item in edge.src.chain() + edge.dst.chain())
        self._arrange(self.root, touched)
        self._place(self.root)
        markers = _Markers(prefix)
        boxes, titles, lines, shapes, captions = [], [], [], [], []
        obstacles: list[tuple[float, float, float, float]] = []

        def walk(box: _Item, depth: int) -> None:
            for item in box.children:
                style = self._style_of(item)
                if item.sub:
                    fill = ("#f8fafc", "#f1f5f9", "#e9eef5")[min(depth, 2)]
                    boxes.append(
                        f'<rect x="{item.x:.1f}" y="{item.y:.1f}" width="{item.w:.1f}" height="{item.h:.1f}" rx="6"'
                        + _paint(style, fill, "#94a3b8", "1.2")
                        + "/>"
                    )
                    if item.lines:
                        top = item.y + _PAD * 0.6
                        titles.append(
                            _text(
                                item.x + _PAD,
                                top,
                                item.lines,
                                anchor="start",
                                px=_TITLE_PX,
                                fill=style.get("color", "#334155"),
                                weight="bold",
                                halo=style.get("fill", fill),
                            )
                        )
                        step = _line_h(_TITLE_PX)
                        obstacles.extend(
                            (
                                item.x + _PAD,
                                top + k * step,
                                item.x + _PAD + _width(line, _TITLE_PX),
                                top + (k + 1) * step,
                            )
                            for k, line in enumerate(item.lines)
                        )
                    walk(item, depth + 1)
                else:
                    shapes.append(self._shape(item, style))
                    obstacles.append((item.x, item.y, item.x + item.w, item.y + item.h))

        walk(self.root, 0)
        out_degree: dict[int, int] = {}
        in_degree: dict[int, int] = {}
        for edge in self.edges:
            out_degree[id(edge.src)] = out_degree.get(id(edge.src), 0) + 1
            in_degree[id(edge.dst)] = in_degree.get(id(edge.dst), 0) + 1
        normal = {"left": (-1, 0), "right": (1, 0), "top": (0, -1), "bottom": (0, 1)}
        extra: list[tuple[float, float, float, float]] = []
        for edge, (start, out, end, into) in zip(self.edges, self._ports()):
            reach = max(abs(end[0] - start[0]), abs(end[1] - start[1])) / 2
            reach = max(24.0, reach)
            c1 = (start[0] + normal[out][0] * reach, start[1] + normal[out][1] * reach)
            c2 = (end[0] + normal[into][0] * reach, end[1] + normal[into][1] * reach)
            colour = edge.style.get("stroke", LINE)
            width = edge.style.get("stroke-width", "3" if edge.thick else "1.5")
            dash = edge.style.get("stroke-dasharray", "5 4" if edge.dotted else "")
            attributes = f' fill="none" stroke="{_esc(colour)}" stroke-width="{_esc(width)}"'
            if dash:
                attributes += f' stroke-dasharray="{_esc(dash)}"'
            if edge.arrow:
                attributes += f' marker-end="url(#{markers.get("arrow", colour)})"'
            lines.append(
                f'<path d="M{start[0]:.1f},{start[1]:.1f} C{c1[0]:.1f},{c1[1]:.1f} {c2[0]:.1f},{c2[1]:.1f}'
                f' {end[0]:.1f},{end[1]:.1f}"{attributes}/>'
            )
            if not edge.lines:
                continue
            label_w = _block_width(edge.lines, SMALL_PX) + 10
            label_h = len(edge.lines) * _line_h(SMALL_PX) + 4
            fans_out = out_degree[id(edge.src)] > 1 and in_degree[id(edge.dst)] == 1
            fans_in = in_degree[id(edge.dst)] > 1 and out_degree[id(edge.src)] == 1
            steps = (
                (0.62, 0.72, 0.8, 0.52, 0.86, 0.42, 0.34)
                if fans_out
                else (0.38, 0.28, 0.2, 0.48, 0.14, 0.58, 0.66)
                if fans_in
                else (0.5, 0.4, 0.6, 0.3, 0.7, 0.22, 0.78)
            )
            # The first free place along the edge, or else the one that covers least.
            chosen, least = None, float("inf")
            for t in steps:
                u = 1 - t
                cx = u**3 * start[0] + 3 * u * u * t * c1[0] + 3 * u * t * t * c2[0] + t**3 * end[0]
                cy = u**3 * start[1] + 3 * u * u * t * c1[1] + 3 * u * t * t * c2[1] + t**3 * end[1]
                rect = (cx - label_w / 2, cy - label_h / 2, cx + label_w / 2, cy + label_h / 2)
                covered = sum(_overlap(rect, other) for other in obstacles)
                if covered < least:
                    chosen, least = rect, covered
                if not covered:
                    break
            obstacles.append(chosen)
            extra.append(chosen)
            captions.append(
                f'<rect x="{chosen[0]:.1f}" y="{chosen[1]:.1f}" width="{label_w:.1f}" height="{label_h:.1f}" rx="3"'
                f' fill="#ffffff" fill-opacity="0.92"/>'
                + _text((chosen[0] + chosen[2]) / 2, chosen[1] + 2, edge.lines, px=SMALL_PX, fill="#334155")
            )
        left = min([0.0] + [r[0] for r in extra])
        top = min([0.0] + [r[1] for r in extra])
        right = max([self.root.w] + [r[2] for r in extra])
        bottom = max([self.root.h] + [r[3] for r in extra])
        parts = boxes + lines + titles + shapes + captions
        return _document((left, top, right, bottom), parts, markers, "Flowchart")

    def _shape(self, node: _Item, style: dict[str, str]) -> str:
        x, y, w, h = node.x, node.y, node.w, node.h
        cx, cy = x + w / 2, y + h / 2
        paint = _paint(style, "#f8fafc", MUTED)
        shift = 0.0
        if node.shape == "circle":
            shape = f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="{w / 2:.1f}"{paint}/>'
        elif node.shape == "diamond":
            shape = f'<polygon points="{cx:.1f},{y:.1f} {x + w:.1f},{cy:.1f} {cx:.1f},{y + h:.1f} {x:.1f},{cy:.1f}"{paint}/>'
        elif node.shape == "hexagon":
            shape = (
                f'<polygon points="{x + 14:.1f},{y:.1f} {x + w - 14:.1f},{y:.1f} {x + w:.1f},{cy:.1f}'
                f' {x + w - 14:.1f},{y + h:.1f} {x + 14:.1f},{y + h:.1f} {x:.1f},{cy:.1f}"{paint}/>'
            )
        elif node.shape == "cylinder":
            ry = 7.0
            shape = (
                f'<path d="M{x:.1f},{y + ry:.1f} V{y + h - ry:.1f} A{w / 2:.1f},{ry} 0 0 0 {x + w:.1f},{y + h - ry:.1f}'
                f' V{y + ry:.1f} A{w / 2:.1f},{ry} 0 0 0 {x:.1f},{y + ry:.1f} Z"{paint}/>'
                f'<ellipse cx="{cx:.1f}" cy="{y + ry:.1f}" rx="{w / 2:.1f}" ry="{ry}"{paint}/>'
            )
            shift = ry / 2
        else:
            radius = {"round": 10.0, "stadium": h / 2}.get(node.shape, 4.0)
            shape = f'<rect x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{h:.1f}" rx="{radius:.1f}"{paint}/>'
            if node.shape == "subroutine":
                shape += (
                    f'<path d="M{x + 8:.1f},{y:.1f} V{y + h:.1f} M{x + w - 8:.1f},{y:.1f} V{y + h:.1f}" fill="none"'
                    + _paint(style, "none", MUTED)[len(' fill="none"') :]
                    + "/>"
                )
        top = cy + shift - len(node.lines) * LINE_H / 2
        return shape + _text(cx, top, node.lines, fill=style.get("color", INK), weight=style.get("font-weight", ""))


def _overlap(a: tuple[float, float, float, float], b: tuple[float, float, float, float]) -> float:
    """The area two rectangles share, with a margin of 2 around each."""
    width = min(a[2], b[2]) - max(a[0], b[0]) + 4
    height = min(a[3], b[3]) - max(a[1], b[1]) + 4
    return width * height if width > 0 and height > 0 else 0.0
