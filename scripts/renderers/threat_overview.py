"""Threat Overview: the main types of threat by component, each with an example finding and its fix (REQ-012).

``build_view`` selects what the overview shows, ``render`` draws it as an SVG and ``render_table`` is the
Markdown form the report falls back to when a drawing fails its own check. Everything derives from the
model with fixed rules, so the same model always gives the same picture.

Selection: a type is one row of the Top Threats table. Every type with a Critical finding is shown; types
with High findings fill up to ``FILL_TO`` in table order. Critical and High findings that belong to no row
form a type of their own, so none is left uncounted. A type stands at the component of its example finding.

Layout: one lane per component with its types to the right, all in fixed columns. Text wraps and is never
cut, so only the number of shown types and the length of their texts set the height, not the size of the system.
"""

from __future__ import annotations

import html
import re
import unicodedata
import xml.etree.ElementTree as ET
from collections import Counter
from collections.abc import Callable, Iterable
from typing import Any

from renderers.compact_tables import plain_text

FILL_TO = 5
LISTED = 4  # names a summary box lists before it counts the rest
OTHER_LABEL = "Other findings"
SYSTEM_WIDE = "Whole system"
SEVERITIES = ("Critical", "High", "Medium", "Low")
_CHECKS = ("verified", "verified-with-condition", "weakness-only", "not-decided")
_TIERS = ("client", "application", "data")


def _count(n: int, word: str) -> str:
    return f"{n} {word}" + ("" if n == 1 else "s")


def _listed(names: Iterable[str], limit: int) -> str:
    """The first names, and how many more there are."""
    names = list(dict.fromkeys(names))
    text = ", ".join(names[:limit])
    return text + (f" and {len(names) - limit} more" if len(names) > limit else "")


def _rank(value: Any, order: tuple[str, ...]) -> int:
    return order.index(value) if value in order else len(order)


def tally(counts: dict[str, int]) -> str:
    """``3 critical, 12 high`` in order of severity, or "" without rated findings."""
    return ", ".join(f"{counts[s]} {s.lower()}" for s in SEVERITIES if counts.get(s))


# ---------------------------------------------------------------------------
# Selection
# ---------------------------------------------------------------------------


def build_view(
    types: list[dict[str, Any]],
    findings: dict[str, dict[str, Any]],
    components: list[dict[str, Any]],
    flows: list[dict[str, Any]],
    externals: list[dict[str, Any]],
    fix_title: Callable[[str], str],
) -> dict[str, Any] | None:
    """What the overview shows, or None when the model has no Critical or High finding.

    ``types`` are the threat rows in table order (``number``, ``label``, ``findings`` as visible IDs).
    ``findings`` maps a visible ID to ``title``, ``severity``, ``elevated``, ``check``, ``component`` and
    ``has_fix``. ``fix_title`` names the measure of a finding, or "".
    """
    by_id = {c["id"]: c for c in components}
    severe = {fid for fid, f in findings.items() if f["severity"] in SEVERITIES[:2]}
    if not severe:
        return None
    grouped = {fid for t in types for fid in t["findings"]}
    types = [*types, {"number": "", "label": OTHER_LABEL, "findings": sorted(severe - grouped)}]
    shown: list[dict[str, Any]] = []
    hidden: list[dict[str, Any]] = []
    for order, kind in enumerate(types):
        members = [fid for fid in dict.fromkeys(kind["findings"]) if fid in findings]
        if not members:
            continue
        entry = {
            "order": order,
            "number": kind["number"],
            "label": kind["label"],
            "counts": Counter(findings[fid]["severity"] for fid in members),
            "members": members,
        }
        (shown if severe.intersection(members) else hidden).append(entry)
    critical = [e for e in shown if e["counts"]["Critical"]]
    fill = [e for e in shown if not e["counts"]["Critical"]][: max(0, FILL_TO - len(critical))]
    chosen = sorted([*critical, *fill], key=lambda e: e["order"])
    hidden = sorted([*(e for e in shown if e not in chosen), *hidden], key=lambda e: e["order"])

    def preference(fid: str) -> tuple[Any, ...]:
        f = findings[fid]
        number = re.search(r"\d+", fid)
        return (
            _rank(f["severity"], SEVERITIES),
            _rank(f.get("elevated"), SEVERITIES),
            _rank(f.get("check"), _CHECKS),
            not f.get("has_fix"),
            int(number[0]) if number else 0,
            fid,
        )

    lanes: dict[str, dict[str, Any]] = {}
    for entry in chosen:
        example = min((fid for fid in entry["members"] if fid in severe), key=preference)
        home = findings[example]["component"] if findings[example]["component"] in by_id else ""
        elsewhere = Counter(
            findings[fid]["component"]
            for fid in entry["members"]
            if findings[fid]["severity"] == "Critical" and findings[fid]["component"] in by_id
        )
        elsewhere.pop(home, None)
        entry.update(
            example=example,
            title=findings[example]["title"] or example,
            fix=fix_title(example) or f"No fix is recorded. See {example}.",
            also=_listed([by_id[c]["name"] for c in sorted(elsewhere, key=lambda c: (-elsewhere[c], c))], 2),
        )
        lanes.setdefault(home, {"types": []})["types"].append(entry)

    external_names = {e["id"]: e["name"] for e in externals if e.get("kind") != "legitimate-role"}
    for cid, lane in lanes.items():
        component = by_id.get(cid) or {"name": SYSTEM_WIDE, "tier": "", "tech": "", "id": ""}
        out = [f for f in flows if cid and f.get("from") == cid]
        stores = [by_id[f["to"]]["name"] for f in out if (by_id.get(f.get("to")) or {}).get("tier") == "data"]
        services = [external_names[f["to_entity"]] for f in out if f.get("to_entity") in external_names]
        lane.update(
            name=component["name"],
            tier=component["tier"],
            facts=[
                fact
                for fact in (
                    component["tech"] if cid else "Findings without a single component",
                    f"Stores data in {_listed(stores, 2)}" if stores else "",
                    f"Uses {_listed(services, 2)}" if services else "",
                )
                if fact
            ],
        )
    ordered = [lanes[c] for c in sorted(lanes, key=lambda c: (not c, _rank(by_id.get(c, {}).get("tier"), _TIERS)))]

    criticals = Counter(f["component"] for f in findings.values() if f["severity"] == "Critical")
    rest = [c for c in components if c["id"] not in lanes]
    clients = [c for c in rest if c["tier"] == "client" and not criticals[c["id"]]][:2]
    application = {c["id"] for c in components if c["tier"] != "client"}
    stores = [c for c in rest if c["tier"] == "data"]
    others = [c for c in rest if c["tier"] != "data" and c not in clients]
    totals = Counter(f["severity"] for f in findings.values())
    return {
        "counts": totals,
        "components": len(components),
        "callers": _listed([e["name"] for e in externals if e.get("kind") == "legitimate-role"], 2) or "Any caller",
        "clients": [
            {
                "name": c["name"],
                "tech": c["tech"],
                "called": any(f.get("to") == c["id"] and f.get("from") == "external" for f in flows),
                "calls": any(f.get("from") == c["id"] and f.get("to") in application for f in flows),
            }
            for c in clients
        ],
        "lanes": ordered,
        "others": _summary(others, criticals, {}),
        "stores": _summary(stores, criticals, {c["id"]: _users(c["id"], flows, by_id) for c in stores}),
        "hidden": hidden,
    }


def _users(store: str, flows: list[dict[str, Any]], by_id: dict[str, dict[str, Any]]) -> str:
    return _listed([by_id[f["from"]]["name"] for f in flows if f.get("to") == store and f.get("from") in by_id], 2)


def _summary(components: list[dict[str, Any]], criticals: dict[str, int], users: dict[str, str]) -> dict[str, Any]:
    """Count, names and Critical findings of the components that share one box."""
    worst = [c for c in components if criticals[c["id"]]]
    return {
        "count": len(components),
        "critical": sum(criticals[c["id"]] for c in worst),
        "critical_in": _listed([c["name"] for c in worst], LISTED),
        "names": _listed(
            [c["name"] + (f" (used by {users[c['id']]})" if users.get(c["id"]) else "") for c in components], LISTED
        ),
    }


def _box_text(box: dict[str, Any], stores: bool) -> tuple[str, str]:
    """The Critical count of a summary box and the text after it."""
    if box["critical"]:
        return _count(box["critical"], "critical finding"), f" in {box['critical_in']}"
    return "", box["names"] + ("" if stores else ". No critical findings here.")


def hidden_text(view: dict[str, Any]) -> str:
    """The types the overview leaves out with their numbers, or ""."""
    return "; ".join(
        f"{e['label']} ({tally(e['counts']) or _count(len(e['members']), 'finding')})" for e in view["hidden"]
    )


def counts_text(view: dict[str, Any]) -> tuple[str, str]:
    """``3 critical`` and the rest of the sentence that opens the overview."""
    counts = view["counts"]
    critical, high = counts["Critical"], counts["High"]
    where = f"in {_count(view['components'], 'component')}, grouped by type"
    if not critical:
        return "", f"{_count(high, 'high finding')} {where}"
    if not high:
        return f"{critical} critical", f" {'finding' if critical == 1 else 'findings'} {where}"
    return f"{critical} critical", f" and {_count(high, 'high finding')} {where}"


# ---------------------------------------------------------------------------
# Text measuring
# ---------------------------------------------------------------------------

# Advance widths of Helvetica Bold for U+0020 to U+007E in 1/1000 em. The regular face is narrower, so text
# measured with them fits in both, and Arial and Liberation Sans share the metrics.
_WIDTHS = [
    int(w)
    for w in (
        "278 333 474 556 556 889 722 238 333 333 389 584 278 333 278 278 556 556 556 556 556 556 556 556 556 556 333 "
        "333 584 584 584 611 975 722 722 722 722 667 611 778 722 278 556 722 611 833 722 778 667 778 722 667 611 722 "
        "667 944 667 667 611 333 278 333 584 556 333 556 611 556 611 556 333 611 611 278 278 556 278 889 611 611 611 "
        "611 389 556 333 611 556 778 556 556 500 389 280 389 584"
    ).split()
]


def _char_width(ch: str) -> int:
    code = ord(ch)
    if 0x20 <= code <= 0x7E:
        return _WIDTHS[code - 0x20]
    if unicodedata.combining(ch):
        return 0
    return 1000 if unicodedata.east_asian_width(ch) in "WFA" or code > 0xFFFF else 722


def text_width(text: str, size: float) -> float:
    return sum(map(_char_width, text)) * size / 1000


def wrap(text: str, width: float, size: float) -> list[str]:
    """Lines that fit ``width``; a word longer than a line breaks after a separator, else anywhere."""
    lines: list[str] = []
    line = ""
    for word in text.split():
        joined = f"{line} {word}" if line else word
        if text_width(joined, size) <= width:
            line = joined
            continue
        if line:
            lines.append(line)
        while text_width(word, size) > width:
            fits = next(i for i in range(len(word), 0, -1) if i == 1 or text_width(word[:i], size) <= width)
            at = max((word.rfind(sep, 1, fits) + 1 for sep in "/._-:"), default=0)
            at = at if at > fits // 2 else fits
            lines.append(word[:at])
            word = word[at:]
        line = word
    return [*lines, line] if line else lines


# ---------------------------------------------------------------------------
# Drawing
# ---------------------------------------------------------------------------

WIDTH = 1164
LANE_X, LANE_W, CARD_W, FIX_W = 14, 1136, 298, 304
INK, MUTED, LINE, FACTS = "#18212f", "#5b6676", "#33415a", "#4b5a70"
RED, GREEN, CARD, CARD_INK = "#b42318", "#14613b", "#e6edf6", "#14263f"
BORDER, RULE, SYSTEM = "#d5dbe4", "#e6eaf0", "#f5f7fa"
CHIPS = {"Critical": (RED, "#ffffff"), "High": ("#fdebd3", "#8a4100")}
ICONS = {
    "user": '<circle cx="12" cy="8" r="4"/><path d="M4 21c0-4.5 3.6-7 8-7s8 2.5 8 7"/>',
    "client": '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 9h18M6.5 6.5h.01M9.5 6.5h.01"/>',
    "application": '<rect x="3" y="4" width="18" height="7" rx="1.5"/><rect x="3" y="13" width="18" height="7" rx="1.5"/>'
    '<path d="M7 7.5h.01M7 16.5h.01"/>',
    "data": '<ellipse cx="12" cy="5.5" rx="8" ry="2.8"/><path d="M4 5.5v13c0 1.5 3.6 2.8 8 2.8s8-1.3 8-2.8v-13M4 12c0 1.5 '
    '3.6 2.8 8 2.8s8-1.3 8-2.8"/>',
    "more": '<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/>'
    '<rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
}


def _escape(text: str) -> str:
    return html.escape(
        "".join(ch for ch in text if ch >= " " and not 0xD800 <= ord(ch) <= 0xDFFF and ch not in "\ufffe\uffff")
    )


class _Canvas:
    """Collects shapes and texts; texts keep their extent and their column for the self-check."""

    def __init__(self) -> None:
        self.parts: list[str] = []
        self.texts: list[tuple[float, float, float, float, float, str]] = []

    def text(self, x: float, y: float, text: str, size: float, fill: str, limit: float, *, bold: bool = False) -> float:
        """Draw one line on baseline ``y`` and return where it ends."""
        weight = ' font-weight="700"' if bold else ""
        self.parts.append(
            f'<text x="{x:g}" y="{y:g}" font-size="{size:g}"{weight} fill="{fill}">{_escape(text)}</text>'
        )
        end = x + text_width(text, size)
        self.texts.append((x, y - size * 0.8, end, y + size * 0.22, limit, text))
        return end

    def lines(
        self, x: float, y: float, lines: list[str], size: float, step: float, fill: str, limit: float, **kw: Any
    ) -> float:
        """Draw lines from baseline ``y`` down and return the baseline after the last one."""
        for line in lines:
            self.text(x, y, line, size, fill, limit, **kw)
            y += step
        return y

    def rect(self, x: float, y: float, w: float, h: float, fill: str, *, stroke: str = "", rx: float = 0) -> None:
        line = f' stroke="{stroke}"' if stroke else ""
        radius = f' rx="{rx:g}"' if rx else ""
        self.parts.append(f'<rect x="{x:g}" y="{y:g}" width="{w:g}" height="{h:g}"{radius} fill="{fill}"{line}/>')

    def path(self, d: str, stroke: str, width: float = 1) -> None:
        self.parts.append(f'<path d="{d}" fill="none" stroke="{stroke}" stroke-width="{width:g}"/>')

    def icon(self, name: str, x: float, y: float, colour: str) -> None:
        self.parts.append(
            f'<g transform="translate({x:g} {y:g}) scale(0.875)" fill="none" stroke="{colour}" stroke-width="1.7" '
            f'stroke-linecap="round" stroke-linejoin="round">{ICONS[name]}</g>'
        )

    def problems(self, height: float) -> list[str]:
        found = [f"text leaves its column: {t[5][:40]!r}" for t in self.texts if t[2] > t[4] + 0.5]
        found += [f"text leaves the canvas: {t[5][:40]!r}" for t in self.texts if t[0] < 0 or t[1] < 0 or t[3] > height]
        boxes = sorted(self.texts, key=lambda t: t[1])
        for i, a in enumerate(boxes):
            for b in boxes[i + 1 :]:
                if b[1] >= a[3]:
                    break
                if a[0] < b[2] and b[0] < a[2]:
                    found.append(f"texts overlap: {a[5][:30]!r} and {b[5][:30]!r}")
        return found


def _card(canvas: _Canvas, y: float, name: str, icon: str, facts: list[str], *, draw: bool, size: float = 17) -> float:
    """The left part of a lane; returns the height it needs."""
    x, limit = LANE_X + 50, LANE_X + CARD_W - 16
    names = wrap(name, limit - x, size)
    fact_lines = [line for fact in facts for line in wrap(fact, limit - x, 13)]
    if draw:
        canvas.icon(icon, LANE_X + 18, y + 17, CARD_INK)
        end = canvas.lines(x, y + 34, names, size, 22, CARD_INK, limit, bold=True)
        canvas.lines(x, end - 1, fact_lines, 13, 19, FACTS, limit)
    return 34 + 22 * len(names) + 19 * len(fact_lines) - 1


def _type(canvas: _Canvas, y: float, entry: dict[str, Any], *, draw: bool) -> float:
    """One type of threat with its fix; returns the height it needs."""
    left, limit = LANE_X + CARD_W + 26, LANE_X + LANE_W - FIX_W - 24
    fix_x, fix_limit = LANE_X + LANE_W - FIX_W + 14, LANE_X + LANE_W - 20
    label = wrap(" ".join(p for p in (entry["number"], entry["label"]) if p), limit - left, 13)
    title = wrap(entry["title"], limit - left, 17)
    fix = wrap(entry["fix"], fix_limit - fix_x, 16)
    at = y + 28
    if draw:
        canvas.lines(left, at, label, 13, 18, MUTED, limit)
    at += 18 * len(label) + 4
    fix_y = at
    if draw:
        canvas.lines(left, at, title, 17, 22, INK, limit, bold=True)
        canvas.lines(fix_x, fix_y, fix, 16, 22, GREEN, fix_limit, bold=True)
    at += 22 * len(title) + 4
    x = float(left)
    for severity, (fill, ink) in CHIPS.items():
        if n := entry["counts"][severity]:
            text = f"{n} {severity.lower()}"
            width = text_width(text, 13) + 14
            if draw:
                canvas.rect(x, at - 14, round(width, 1), 19, fill, rx=4)
                canvas.text(x + 7, at, text, 13, ink, limit, bold=True)
            x += round(width, 1) + 9
    for note in (f"Example: {entry['example']}", f"Also in {entry['also']}" if entry["also"] else ""):
        if note and x + text_width(note, 13) <= limit:
            if draw:
                canvas.text(x, at, note, 13, MUTED, limit)
            x += text_width(note, 13) + 12
        elif note:
            for line in wrap(note, limit - left, 13):
                at += 19
                x = left + text_width(line, 13) + 12
                if draw:
                    canvas.text(left, at, line, 13, MUTED, limit)
    return max(at + 20, fix_y + 22 * len(fix)) - y


def _lane_frame(canvas: _Canvas, y: float, height: float, card: str) -> None:
    canvas.rect(LANE_X, y, LANE_W, height, "#ffffff", stroke=BORDER, rx=9)
    right = LANE_X + CARD_W
    canvas.parts.append(
        f'<path d="M{right} {y + 0.5:g}H{LANE_X + 9}a8.5 8.5 0 0 0 -8.5 8.5V{y + height - 9:g}a8.5 8.5 0 0 0 8.5 8.5H{right}Z" '
        f'fill="{card}"/>'
    )
    canvas.path(f"M{right} {y:g}v{height:g}", BORDER)


def _strip(canvas: _Canvas, y: float, view: dict[str, Any]) -> float:
    """Who reaches the system and through which client; returns the y of the system frame."""
    boxes = [("user", "Users and attackers", view["callers"], True, True)]
    boxes += [
        (
            "client",
            c["name"],
            f"{c['tech']}, runs at the client" if c["tech"] else "Runs at the client",
            c["called"],
            c["calls"],
        )
        for c in view["clients"]
    ]
    gap, room = 48, (WIDTH - 2 - 48 * (len(boxes) - 1)) / len(boxes)
    x, sized = 1.0, []
    for icon, name, sub, called, calls in boxes:
        names, subs = wrap(name, room - 62, 15), wrap(sub, room - 62, 13)
        width = round(62 + max([text_width(t, 15) for t in names] + [text_width(t, 13) for t in subs]), 1)
        sized.append((icon, names, subs, called, calls, width))
    height = max(18 + 19 * len(names) + 17 * len(subs) for _, names, subs, *_ in sized)
    for i, (icon, names, subs, called, calls, width) in enumerate(sized):
        canvas.rect(x, y, width, height, "#ffffff", stroke="#c9d0da", rx=8)
        canvas.icon(icon, x + 13, y + height / 2 - 10.5, LINE)
        end = canvas.lines(x + 46, y + 24, names, 15, 19, INK, x + width, bold=True)
        canvas.lines(x + 46, end - 1, subs, 13, 17, MUTED, x + width)
        if i and called:
            canvas.path(f"M{x - 42:g} {y + 26:g}h34m-5 -4.5l5.5 4.5l-5.5 4.5", LINE, 1.6)
        if calls:
            canvas.path(f"M{x + 36:g} {y + height + 4:g}v22m-4.5 -5.5l4.5 5.5l4.5 -5.5", LINE, 1.6)
        x += width + gap
    return y + height + 32


def render(view: dict[str, Any]) -> tuple[str, list[str]]:
    """The overview as SVG and the problems its self-check found."""
    canvas = _Canvas()
    critical, rest = counts_text(view)
    x = canvas.text(1, 19, critical, 16, RED, WIDTH, bold=True) if critical else 1
    canvas.text(x + (4 if critical else 0), 19, rest.strip(), 16, MUTED, WIDTH)
    for column, name in (
        (1, "Where"),
        (LANE_X + CARD_W + 26, "What can go wrong"),
        (LANE_X + LANE_W - FIX_W + 14, "How to fix it"),
    ):
        canvas.text(column, 59, name, 14, INK, WIDTH, bold=True)
    canvas.path(f"M0 73.5H{WIDTH}", INK)

    top = _strip(canvas, 92, view)
    frame_at = len(canvas.parts)
    canvas.text(18, top + 23, "Your system", 13, MUTED, 400)
    note = "Everything above this frame is untrusted"
    canvas.parts.append(
        f'<text x="{WIDTH - 18}" y="{top + 23:g}" font-size="13" text-anchor="end" fill="{MUTED}">{note}</text>'
    )
    y = top + 35
    for lane in view["lanes"]:
        icon = lane["tier"] if lane["tier"] in _TIERS else "more" if not lane["tier"] else "application"
        heights = [_type(canvas, 0, entry, draw=False) for entry in lane["types"]]
        height = max(sum(heights), _card(canvas, 0, lane["name"], icon, lane["facts"], draw=False))
        _lane_frame(canvas, y, height, CARD)
        _card(canvas, y, lane["name"], icon, lane["facts"], draw=True)
        at = y
        for i, (entry, needed) in enumerate(zip(lane["types"], heights, strict=True)):
            if i:
                canvas.path(f"M{LANE_X + CARD_W + 1} {at:g}H{LANE_X + LANE_W - 1}", RULE)
            _type(canvas, at, entry, draw=True)
            at += needed
        y += height + 10
    for box, icon, word in ((view["others"], "more", "more component"), (view["stores"], "data", "data store")):
        if not box["count"]:
            continue
        if word == "more component" and not view["lanes"]:
            word = "component"
        bold, text = _box_text(box, word == "data store")
        left, limit = LANE_X + CARD_W + 26, LANE_X + LANE_W - 24
        lines = wrap(bold + text, limit - left, 14.5)
        height = max(49, 29 + 20 * len(lines))
        _lane_frame(canvas, y, height, SYSTEM)
        canvas.icon(icon, LANE_X + 18, y + 14, CARD_INK)
        canvas.text(LANE_X + 50, y + 30, _count(box["count"], word), 15.5, CARD_INK, LANE_X + CARD_W, bold=True)
        at = y + 30
        if bold and lines[0].startswith(bold):
            end = canvas.text(left, at, bold, 14.5, RED, limit, bold=True)
            canvas.text(end + 4, at, lines[0][len(bold) :].strip(), 14.5, LINE, limit + 8)
            lines, at = lines[1:], at + 20
        canvas.lines(left, at, lines, 14.5, 20, LINE, limit)
        y += height + 10
    bottom = y + 4
    frame = _Canvas()
    frame.rect(0.5, top, WIDTH - 1, bottom - top, SYSTEM, stroke=BORDER, rx=12)
    canvas.parts.insert(frame_at, frame.parts[0])
    y = bottom + 24
    if text := hidden_text(view):
        y = canvas.lines(1, y, wrap(f"Not shown: {text}", WIDTH - 10, 13.5), 13.5, 19, MUTED, WIDTH)
    height = round(y - 8)

    title = "Threat Overview: " + "".join(counts_text(view))
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{height}" viewBox="0 0 {WIDTH} {height}" '
        f'role="img" font-family="Helvetica, Arial, sans-serif"><title>{_escape(title)}</title>'
        f'<rect width="{WIDTH}" height="{height}" fill="#ffffff"/>' + "\n".join(canvas.parts) + "</svg>\n"
    )
    problems = canvas.problems(height)
    try:
        ET.fromstring(svg)
    except ET.ParseError as exc:
        problems.append(f"not well-formed: {exc}")
    return svg, problems


def render_table(view: dict[str, Any]) -> str:
    """The same content as a Markdown table, for a report whose figure failed its check."""

    lines = [
        "".join(counts_text(view)) + ".",
        "",
        "| Where | What can go wrong | How to fix it |",
        "| --- | --- | --- |",
    ]
    for lane in view["lanes"]:
        for e in lane["types"]:
            notes = f"{tally({s: e['counts'][s] for s in CHIPS})} · Example: [{e['example']}](#{e['example'].lower()})"
            notes += f" · Also in {plain_text(e['also'])}" if e["also"] else ""
            kind = plain_text(" ".join(p for p in (e["number"], e["label"]) if p))
            lines.append(
                f"| {plain_text(lane['name'])} | {kind}<br/>**{plain_text(e['title'])}**<br/>{notes} | {plain_text(e['fix'])} |"
            )
    if text := hidden_text(view):
        lines += ["", f"Not shown: {plain_text(text)}"]
    return "\n".join(lines)
