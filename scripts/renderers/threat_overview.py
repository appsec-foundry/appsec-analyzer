"""Threat Overview: the few dangers that matter most, with their cause and the fix to start with (REQ-012).

``build_view`` selects what the picture shows, ``render`` draws it as an SVG for a light or a dark page, and
``render_table`` is the Markdown form the report falls back to when a drawing fails its own check. Everything
derives from the saved findings and the verdict with fixed rules, without a model call, so the same model
always gives the same picture.

Selection: the concerns of the verdict are the dangers. A Critical or High finding that none of them names joins
the danger with the same effect; what is left forms dangers of its own, named by the fixed list of effects. Every
danger with a Critical finding is shown, and High ones fill up to ``DANGERS``. A finding counts as Critical when
it is registered as Critical, or when its evidence is established and it was raised to Critical for its priority.

Layout: the attacker on the left, one tile per danger on the right, grouped by the component of its first finding.
The picture grows with the number of shown dangers, not with the size of the system.
"""

from __future__ import annotations

import html
import re
import unicodedata
import xml.etree.ElementTree as ET
from typing import Any

from shared._register_titles import leading_clauses

from renderers.compact_tables import plain_text

DANGERS = 5  # High dangers fill up to this number; dangers with a Critical finding are always shown
WEAKNESSES = 2  # weaknesses a danger names before it counts the others
WHOLE_SYSTEM = "Whole application"
SEVERITIES = ("Critical", "High", "Medium", "Low")
# In these classes the findings of one class lead to the same harm by different means, so a Critical one joins
# a danger of its class even when its own effect is worded differently.
_JOINED_CLASSES = ("auth-bypass", "secrets-and-cryptography")
_ACCESS_CLASSES = ("auth-bypass", "privilege-escalation")


def _rank(severity: Any) -> int:
    return SEVERITIES.index(severity) if severity in SEVERITIES else len(SEVERITIES)


def _count(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


# ---------------------------------------------------------------------------
# Selection
# ---------------------------------------------------------------------------


def _select(findings: dict[str, dict[str, Any]], concerns: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Dangers as ``title``, ``reason``, ``findings`` and ``concern`` (position in the verdict, or None)."""

    def registered(fid: str) -> int:
        return _rank(findings[fid]["severity"])

    def shown(fid: str) -> int:
        return 0 if findings[fid]["raised"] else registered(fid)

    def same_for_most(danger: dict[str, Any], key: str, value: str) -> bool:
        named = danger["named"]
        return bool(value) and 2 * sum(findings[fid][key] == value for fid in named) >= len(named)

    severe = [fid for fid in findings if registered(fid) < 2]
    dangers: list[dict[str, Any]] = []
    used: set[str] = set()
    for place, concern in enumerate(concerns):
        named = [
            fid for fid in dict.fromkeys(concern["findings"]) if fid in findings and shown(fid) < 2 and fid not in used
        ]
        if named and concern["title"]:
            used.update(named)
            dangers.append(
                {"title": concern["title"], "reason": "", "named": named, "findings": [*named], "concern": place}
            )

    for fid in sorted((f for f in severe if f not in used), key=registered):
        finding = findings[fid]
        home = None
        if not finding["means"]:
            home = next((d for d in dangers if same_for_most(d, "effect_group", finding["effect_group"])), None)
        if home is None and registered(fid) == 0 and finding["class"] in _JOINED_CLASSES:
            home = next((d for d in dangers if same_for_most(d, "class", finding["class"])), None)
        if home is not None:
            home["findings"].append(fid)
            used.add(fid)

    def by_effect(fids: list[str]) -> list[dict[str, Any]]:
        groups: dict[str, list[str]] = {}
        for fid in fids:
            groups.setdefault(findings[fid]["effect"] or findings[fid]["title"] or fid, []).append(fid)
        return [
            {"title": title, "reason": findings[g[0]]["reason"], "named": g, "findings": [*g], "concern": None}
            for title, g in groups.items()
        ]

    others = by_effect(sorted((f for f in severe if f not in used), key=registered))
    others.sort(
        key=lambda d: (
            registered(d["named"][0]),
            len(d["named"]) < 3,  # several findings weigh more than the kind of harm
            findings[d["named"][0]]["class"] not in _ACCESS_CLASSES,
            -len(d["named"]),
        )
    )
    for danger in others:
        if registered(danger["named"][0]) == 0 or len(dangers) < DANGERS:
            dangers.append(danger)

    covered = {fid for d in dangers for fid in d["findings"]}
    raised = sorted((f for f in findings if shown(f) == 0 and f not in covered), key=registered)
    for group in by_effect(raised):
        same = next((d for d in dangers if d["concern"] is None and d["title"] == group["title"]), None)
        if same:
            same["findings"] += group["findings"]
        else:
            dangers.append(group)
    for danger in dangers:
        danger["findings"].sort(key=lambda fid: (shown(fid), registered(fid)))
        danger["severity"] = SEVERITIES[shown(danger["findings"][0])]
        danger["critical"] = [fid for fid in danger["findings"] if shown(fid) == 0]
    dangers.sort(key=lambda d: _rank(d["severity"]))
    critical = sum(d["severity"] == "Critical" for d in dangers)
    return dangers[: max(critical, DANGERS)]


def _place(path: str, files: set[str]) -> list[str]:
    """Ways to name a file, longest first: with its folder, as short as it stays unique, and its name alone."""
    parts = [p for p in path.split("/") if p]
    if not parts:
        return []
    others = [f.split("/") for f in files if f != path]
    unique = next((n for n in range(1, len(parts) + 1) if all(f[-n:] != parts[-n:] for f in others)), len(parts))
    return list(dict.fromkeys("/".join(parts[-n:]) for n in (max(2, unique), unique, 1)))


def build_view(
    findings: dict[str, dict[str, Any]],
    concerns: list[dict[str, Any]],
    components: dict[str, dict[str, Any]],
    project: str = "",
) -> dict[str, Any] | None:
    """What the overview shows, or None when the model has no Critical or High finding.

    ``findings`` maps a visible ID to ``title``, ``severity`` (as registered), ``raised`` (whether established
    evidence and its priority make it Critical), ``established``, ``class``, ``component``, ``cause`` and ``icon`` of its
    weakness, ``effect`` with ``effect_group``, ``means`` and ``reason``, ``file``, ``places``, and ``fix`` with
    ``id``, ``title`` and ``priority`` of its measure. ``concerns`` are the verdict's, with ``title`` and ``findings``.
    """
    dangers = _select(findings, concerns)
    if not dangers:
        return None
    files = {f["file"] for f in findings.values() if f["file"]}

    def shown(fid: str) -> int:
        return 0 if findings[fid]["raised"] else _rank(findings[fid]["severity"])

    for danger in dangers:
        fids = danger["findings"]
        homes = [findings[fid]["component"] for fid in fids if findings[fid]["component"] in components]
        danger["component"] = homes[0] if homes else ""
        danger["components"] = len(set(homes))
        first = fids[0]
        alike = [
            fid
            for fid in fids
            if findings[fid]["component"] == danger["component"]
            and findings[fid]["cause"] == findings[first]["cause"]
            and shown(fid) == shown(first)
        ] or [first]
        lead = next((fid for fid in alike if findings[fid]["established"]), alike[0])
        danger["lead"], danger["icon"] = lead, findings[lead]["icon"]

        causes: dict[str, list[str]] = {}
        for fid in fids:
            causes.setdefault(findings[fid]["cause"], []).append(fid)
        names = sorted(
            causes, key=lambda c: (c != findings[lead]["cause"], min(map(shown, causes[c])), -len(causes[c]))
        )
        danger["weaknesses"] = []
        for name in names:
            group = causes[name]  # already worst first
            best = lead if lead in group else next((f for f in group if findings[f]["established"]), group[0])
            danger["weaknesses"].append(
                {
                    "name": name,
                    "finding": best,
                    "more": len(group) - 1,
                    "severity": "Critical" if min(map(shown, group)) == 0 else "High",
                }
            )

        sure = [fid for fid in fids if findings[fid]["established"]] or fids
        urgent = min(findings[fid]["fix"]["priority"] for fid in sure)
        source = next(fid for fid in [lead, *sure] if fid in sure and findings[fid]["fix"]["priority"] == urgent)
        danger["fix"] = {
            "finding": source,
            "label": "First fix:" if len(fids) > 1 or findings[source]["places"] > 1 else "Fix:",
            "title": findings[source]["fix"]["title"],
            "id": findings[source]["fix"]["id"],
            "file": findings[source]["file"],
            "places": _place(findings[source]["file"], files),
        }

    groups: dict[str, list[dict[str, Any]]] = {}
    for danger in dangers:
        groups.setdefault(danger["component"], []).append(danger)
    covered = {fid for d in dangers for fid in d["findings"]}
    return {
        "project": project,
        "groups": [
            {
                "name": components[cid]["name"] if cid else WHOLE_SYSTEM,
                "tier": components[cid]["tier"] if cid else "",
                "dangers": members,
            }
            for cid, members in groups.items()
        ],
        "other_high": sum(f["severity"] == "High" and fid not in covered for fid, f in findings.items()),
        "raised": next(
            (
                d["lead"]
                for d in dangers
                if d["severity"] == "Critical" and all(findings[f]["severity"] != "Critical" for f in d["findings"])
            ),
            "",
        ),
    }


def dangers(view: dict[str, Any]) -> list[dict[str, Any]]:
    """The shown dangers from top to bottom."""
    return [danger for group in view["groups"] for danger in group["dangers"]]


def summary(view: dict[str, Any]) -> str:
    """The dangers in one line, for readers who do not see the picture."""
    return "What an attacker can do: " + "; ".join(f"{d['title']} ({d['severity']})" for d in dangers(view))


def footer(view: dict[str, Any]) -> str:
    """What the overview leaves out, and why a shown Critical can stand as High in the register."""
    parts = []
    if view["other_high"]:
        parts.append(
            f"{_count(view['other_high'], 'more high finding', 'more high findings')} in the Findings Register."
        )
    if view["raised"]:
        parts.append(f"Critical includes findings raised for priority, see {view['raised']}.")
    return " ".join(parts)


# ---------------------------------------------------------------------------
# Text measuring
# ---------------------------------------------------------------------------

# Advance widths of Helvetica for U+0020 to U+007E in 1/1000 em. Arial and Liberation Sans share the metrics.
_REGULAR = [
    int(w)
    for w in (
        "278 278 355 556 556 889 667 191 333 333 389 584 278 333 278 278 556 556 556 556 556 556 556 556 556 "
        "556 278 278 584 584 584 556 1015 667 667 722 722 667 611 778 722 278 500 667 556 833 722 778 667 "
        "778 722 667 611 722 667 944 667 667 611 278 278 278 469 556 333 556 556 500 556 556 278 556 556 222 "
        "222 500 222 833 556 556 556 556 333 500 278 556 500 722 500 500 500 334 260 334 584"
    ).split()
]
_BOLD = [
    int(w)
    for w in (
        "278 333 474 556 556 889 722 238 333 333 389 584 278 333 278 278 556 556 556 556 556 556 556 556 556 "
        "556 333 333 584 584 584 611 975 722 722 722 722 667 611 778 722 278 556 722 611 833 722 778 667 778 "
        "722 667 611 722 667 944 667 667 611 333 278 333 584 556 333 556 611 556 611 556 333 611 611 278 278 "
        "556 278 889 611 611 611 611 389 556 333 611 556 778 556 556 500 389 280 389 584"
    ).split()
]


def text_width(text: str, size: float, *, bold: bool = True) -> float:
    total = 0
    for ch in text:
        code = ord(ch)
        if 0x20 <= code <= 0x7E:
            total += (_BOLD if bold else _REGULAR)[code - 0x20]
        elif ch in "\u00b7\u2026":  # the separator and the ellipsis this module sets
            total += 1000 if ch == "\u2026" else 278
        elif not unicodedata.combining(ch):
            total += 1000 if unicodedata.east_asian_width(ch) in "WFA" or code > 0xFFFF else 722
    return total * size / 1000


_DANGLING = re.compile(
    r"(?:[\s,;:(\u2013\u2014-]+(?:a|an|the|with|and|or|of|for|to|in|on|at|by|from|through|via))*[\s,;:(\u2013\u2014-]*$",
    re.I,
)


def shorten(text: str, width: float, size: float, *, bold: bool = True) -> str:
    """``text`` when it fits, else its first words and an ellipsis; a single long word is cut inside."""
    if text_width(text, size, bold=bold) <= width:
        return text
    words = text.split(" ")
    while len(words) > 1:
        words.pop()
        head = _DANGLING.sub("", " ".join(words))
        if head and text_width(head + "\u2026", size, bold=bold) <= width:
            return head + "\u2026"
    word = words[0]
    while word and text_width(word + "\u2026", size, bold=bold) > width:
        word = word[:-1]
    return word + "\u2026"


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

WIDTH = 1000
ZONE_X, ZONE_W = 196, 782
TILE_X, TILE_W, TILE_H, TILE_STEP = ZONE_X + 12, ZONE_W - 24, 68, 76
TEXT_X, TEXT_END = TILE_X + 57, TILE_X + TILE_W - 12
TITLE, BODY = 16.5, 13.5
THEMES = {
    "light": {
        "page": ("#ffffff", "#f6f8fc"),
        "zone": "#f3f6fb",
        "line": "#dde4ef",
        "tile": "#ffffff",
        "edge": "#e3e8f1",
        "ink": "#111a2c",
        "muted": "#5d6b82",
        "fix": "#1b6e44",
        "Critical": {"main": "#d92d20", "soft": "#fdecea", "ink": "#b42318", "pill": "#d92d20", "on": "#ffffff"},
        "High": {"main": "#ea8a1e", "soft": "#fff1de", "ink": "#a04e00", "pill": "#fff1de", "on": "#a04e00"},
    },
    "dark": {
        "page": ("#0d1424", "#131d33"),
        "zone": "#151f36",
        "line": "#26334f",
        "tile": "#1c2843",
        "edge": "#2c3a5a",
        "ink": "#f2f5fb",
        "muted": "#a3b1ca",
        "fix": "#7fd6a8",
        "Critical": {"main": "#ff5a4f", "soft": "#4a1f26", "ink": "#ff9c94", "pill": "#ff5a4f", "on": "#2a0907"},
        "High": {"main": "#ffa63d", "soft": "#47321b", "ink": "#ffc680", "pill": "#47321b", "on": "#ffc680"},
    },
}
ICONS = {
    "key": '<circle cx="8" cy="15.5" r="4.2"/><path d="M11 12.5L19.5 4M16 7.5l3 3M13.6 9.9l2 2"/>',
    "users": '<circle cx="9" cy="8.5" r="3.6"/>'
    '<path d="M2.8 19.5c0-3.8 2.7-6 6.2-6s6.2 2.2 6.2 6M15.5 5.2a3.6 3.6 0 010 6.6M17.8 14.2c2.1.8 3.4 2.6 3.4 5.3"/>',
    "lock": '<rect x="4.5" y="10.5" width="15" height="10" rx="2.5"/>'
    '<path d="M8 10.5V7.3a4 4 0 017.6-1.7M12 14.5v2.3"/>',
    "ai": '<path d="M11 4l1.7 5.3L18 11l-5.3 1.7L11 18l-1.7-5.3L4 11l5.3-1.7zM18.5 15l.8 2.2 '
    '2.2.8-2.2.8-.8 2.2-.8-2.2-2.2-.8 2.2-.8z"/>',
    "globe": '<circle cx="12" cy="12" r="8.5"/><path d="M3.5 12h17M12 3.5c5 5 5 12 0 17M12 3.5c-5 5-5 12 0 17"/>',
    "file": '<path d="M6 3h8l5 5v13H6zM14 3v5h5M12.5 18v-6M10 14.3l2.5-2.5 2.5 2.5"/>',
    "server": '<rect x="3.5" y="4" width="17" height="6.8" rx="1.8"/>'
    '<rect x="3.5" y="13.2" width="17" height="6.8" rx="1.8"/><path d="M7.5 7.4h.01M7.5 16.6h.01"/>',
    "client": '<rect x="3" y="4.5" width="18" height="15" rx="2.5"/><path d="M3 9.3h18"/>',
    "data": '<ellipse cx="12" cy="6" rx="7" ry="2.7"/>'
    '<path d="M5 6v12c0 1.5 3.1 2.7 7 2.7s7-1.2 7-2.7V6M5 12c0 1.5 3.1 2.7 7 2.7s7-1.2 7-2.7"/>',
    "warning": '<path d="M12 3.5l9 16H3zM12 10v4.5M12 17.2v.1"/>',
    "terminal": '<rect x="3" y="4.5" width="18" height="15" rx="2.5"/><path d="M7 9.5l3 2.7-3 2.7M12.5 15.2h4"/>',
}
_SHIELD = "M6.5 .8l5.3 2v4c0 3-2.2 5-5.3 6.2C3.4 11.8 1.2 9.8 1.2 6.8v-4zM4 6.7l1.9 1.9 3.3-3.6"
_HOOD = (
    "M0-22c-9 0-13 7-13 14 0 3 .6 5 1.6 7-5 2.5-8.6 7-9.6 14 6 5.5 13 8 21 8s15-2.5 21-8c-1-7-4.6-11.5"
    "-9.6-14 1-2 1.6-4 1.6-7 0-7-4-14-13-14z"
)
_FACE = "M0-14c-5.5 0-8 4-8 8s3.5 8.5 8 8.5 8-4.5 8-8.5-2.5-8-8-8z"


def _escape(text: str) -> str:
    return html.escape(
        "".join(ch for ch in text if ch >= " " and not 0xD800 <= ord(ch) <= 0xDFFF and ch not in "\ufffe\uffff")
    )


Run = tuple[str, bool, str]  # a piece of a line: its text, whether it is bold, and its colour
GAP = 7  # between two runs of a line


class _Canvas:
    """Collects shapes and texts; texts keep their extent and the end of their column for the self-check."""

    def __init__(self) -> None:
        self.parts: list[str] = []
        self.texts: list[tuple[float, float, float, float, float, str]] = []

    def line(self, x: float, y: float, runs: list[Run], size: float, limit: float, *, anchor: str = "start") -> None:
        """Draw runs of text one after the other on baseline ``y``."""
        width = sum(text_width(t, size, bold=b) for t, b, _ in runs) + GAP * (len(runs) - 1)
        spans = "".join(
            f'<tspan{f' dx="{GAP}"' if i else ""}{' font-weight="700"' if bold else ""} fill="{fill}">{_escape(text)}</tspan>'
            for i, (text, bold, fill) in enumerate(runs)
        )
        align = "" if anchor == "start" else f' text-anchor="{anchor}"'
        self.parts.append(f'<text x="{x:g}" y="{y:g}" font-size="{size:g}"{align}>{spans}</text>')
        left = x - width * {"start": 0, "middle": 0.5, "end": 1}[anchor]
        self.texts.append((left, y - size * 0.8, left + width, y + size * 0.22, limit, " ".join(r[0] for r in runs)))

    def rect(self, x: float, y: float, w: float, h: float, rx: float, fill: str, stroke: str = "") -> None:
        line = f' stroke="{stroke}"' if stroke else ""
        self.parts.append(f'<rect x="{x:g}" y="{y:g}" width="{w:g}" height="{h:g}" rx="{rx:g}" fill="{fill}"{line}/>')

    def icon(self, name: str, x: float, y: float, size: float, colour: str) -> None:
        self.parts.append(
            f'<g transform="translate({x:g} {y:g}) scale({size / 24:.3f})" fill="none" stroke="{colour}" '
            f'stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">{ICONS[name]}</g>'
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


def _pill_width(severity: str) -> float:
    return text_width(severity, 12) + 18


def _title_lines(danger: dict[str, Any]) -> tuple[list[str], float]:
    """The title in one line, slightly smaller if need be, else wrapped; no more than three lines."""
    room = TILE_X + TILE_W - 10 - _pill_width(danger["severity"]) - 14 - TEXT_X
    title = danger["title"]
    size = min(TITLE, int(TITLE * room / max(text_width(title, TITLE), 1) * 10) / 10)
    if size >= 14.5:
        return [title], size
    lines = wrap(title, room, 15)
    if len(lines) > 3:
        lines = [*lines[:2], shorten(" ".join(lines[2:]), room, 15)]
    return lines, 15


def _weakness_runs(danger: dict[str, Any], theme: dict[str, Any]) -> list[Run]:
    """As many weaknesses as fit, each with its first finding, then how many others there are."""
    muted, room = theme["muted"], TEXT_END - _pill_width(danger["severity"]) - 10 - TEXT_X
    weaknesses = danger["weaknesses"]

    def runs(named: int, where: bool, limit: float = 1e9) -> list[Run]:
        out: list[Run] = []
        for w in weaknesses[:named]:
            finding = w["finding"] + (f" and {w['more']} more" if w["more"] else "")
            out += [("\u00b7", False, muted)] if out else []
            out.append((shorten(w["name"], limit, BODY), True, theme[w["severity"]]["ink"]))
            out.append((finding, False, muted))
        tails = [_count(n, "other weakness", "other weaknesses")] if (n := len(weaknesses) - named) else []
        tails += [f"in {danger['components']} components"] if where else []
        for tail in tails:
            out += [("\u00b7", False, muted), (tail, False, muted)]
        return out

    def fits(candidate: list[Run]) -> bool:
        return sum(text_width(t, BODY, bold=b) + GAP for t, b, _ in candidate) - GAP <= room

    for named in range(min(WEAKNESSES, len(weaknesses)), 1, -1):
        if fits(runs(named, False)):
            return runs(named, False)
    for where in (True, False) if danger["components"] > 1 else (False,):
        if fits(runs(1, where)):
            return runs(1, where)
    rest = sum(text_width(t, BODY, bold=b) + GAP for t, b, _ in runs(1, False)[1:])
    return runs(1, False, room - rest)


def _fix_runs(fix: dict[str, Any], theme: dict[str, Any]) -> tuple[list[Run], float]:
    """The concrete fix, its measure and its file, and the text size; a long fix keeps its first clause."""
    green, room = theme["fix"], TEXT_END - TEXT_X - 19
    label: Run = (fix["label"], False, green)
    title = fix["title"]
    if not title:
        return [label, (f"see {fix['finding']}", False, green)], BODY

    def free(size: float) -> float:
        return room - text_width(fix["label"], size, bold=False) - GAP

    if text_width(title, BODY) > free(BODY) or len(title) > 60:
        title = leading_clauses(title, 60) or title
    # The file says where to start, so the line gets slightly smaller before it loses the file.
    for reference in [" \u00b7 ".join(p for p in (fix["id"], place) if p) for place in fix["places"]]:
        for size in (BODY, 13.0):
            if text_width(title, size) + GAP + text_width(reference, size, bold=False) <= free(size):
                return [label, (title, True, green), (reference, False, theme["muted"])], size
    if not fix["id"]:
        return [label, (shorten(title, free(BODY), BODY), True, green)], BODY
    left = free(BODY) - GAP - text_width(fix["id"], BODY, bold=False)
    return [label, (shorten(title, left, BODY), True, green), (fix["id"], False, theme["muted"])], BODY


def _tile(canvas: _Canvas, y: float, danger: dict[str, Any], theme: dict[str, Any]) -> None:
    lines, size = _title_lines(danger)
    extra = 20 * (len(lines) - 1)
    colours, pill = theme[danger["severity"]], _pill_width(danger["severity"])
    right = TILE_X + TILE_W - 10
    middle = y + (TILE_H + extra) / 2
    canvas.rect(TILE_X, y, TILE_W, TILE_H + extra, 11, theme["tile"], theme["edge"])
    canvas.rect(TILE_X + 9, middle - 18, 36, 36, 9, colours["soft"])
    canvas.icon(danger["icon"] if danger["icon"] in ICONS else "warning", TILE_X + 16, middle - 11, 22, colours["ink"])
    for i, line in enumerate(lines):
        canvas.line(TEXT_X, y + 21 + 20 * i, [(line, True, theme["ink"])], size, right - pill - 8)
    canvas.line(TEXT_X, y + 39 + extra, _weakness_runs(danger, theme), BODY, TEXT_END)
    canvas.parts.append(
        f'<path transform="translate({TEXT_X} {y + 46 + extra:g})" d="{_SHIELD}" fill="none" stroke="{theme["fix"]}" '
        'stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>'
    )
    runs, size = _fix_runs(danger["fix"], theme)
    canvas.line(TEXT_X + 19, y + 57 + extra, runs, size, TEXT_END)
    canvas.rect(right - pill, y + 8, pill, 22, 11, colours["pill"])
    canvas.line(right - pill / 2, y + 23, [(danger["severity"], True, colours["on"])], 12, right - 6, anchor="middle")


def render(view: dict[str, Any], theme_name: str = "light") -> tuple[str, list[str]]:
    """The overview as SVG and the problems its self-check found."""
    theme, canvas = THEMES[theme_name], _Canvas()
    title = "What an attacker can do"
    canvas.line(28, 42, [(title, True, theme["ink"])], 22, 320)
    if view["project"]:
        project = shorten(view["project"], WIDTH - 28 - 340, 14, bold=False)
        canvas.line(WIDTH - 28, 41, [(project, False, theme["muted"])], 14, WIDTH - 28, anchor="end")

    y, tiles = 62.0, []
    for group in view["groups"]:
        heights = [TILE_STEP + 20 * (len(_title_lines(d)[0]) - 1) for d in group["dangers"]]
        canvas.rect(ZONE_X, y, ZONE_W, 33 + sum(heights), 14, theme["zone"], theme["line"])
        canvas.icon(
            {"client": "client", "data": "data"}.get(group["tier"], "server"), ZONE_X + 14, y + 7, 17, theme["muted"]
        )
        name = shorten(group["name"], ZONE_W - 60, BODY)
        canvas.line(ZONE_X + 38, y + 20, [(name, True, theme["muted"])], BODY, ZONE_X + ZONE_W - 14)
        at = y + 30
        for danger, height in zip(group["dangers"], heights, strict=True):
            tiles.append((danger, at, at + (height - TILE_STEP + TILE_H) / 2))
            at += height
        y += 43 + sum(heights)
    note = footer(view)
    height = round(y + (34 if note else 14))
    middle = (tiles[0][2] + tiles[-1][2]) / 2

    for danger, _, at in reversed(tiles):
        colour, critical = theme[danger["severity"]]["main"], danger["severity"] == "Critical"
        canvas.parts.append(
            f'<path d="M104 {middle:g}C168 {middle:g} 150 {at:g} {TILE_X - 9} {at:g}" fill="none" stroke="{colour}" '
            f'stroke-width="{3 if critical else 2}" stroke-linecap="round"/>'
            f'<path d="M{TILE_X - 11} {at - 5:g}l7 5l-7 5z" fill="{colour}"/>'
        )
    for danger, top, _ in tiles:
        _tile(canvas, top, danger, theme)
    red = theme["Critical"]["main"]
    canvas.parts.append(
        f'<circle cx="66" cy="{middle:g}" r="52" fill="url(#threats-glow)"/>'
        f'<circle cx="66" cy="{middle:g}" r="35" fill="url(#threats-attacker)"/>'
        f'<g transform="translate(66 {middle:g})"><path d="{_HOOD}" fill="#ffffff"/><path d="{_FACE}" fill="#8f1a12"/></g>'
    )
    canvas.line(66, middle + 58, [("Attacker", True, theme["ink"])], 14.5, 130, anchor="middle")
    if note:
        canvas.line(ZONE_X + 2, height - 17, [(note, False, theme["muted"])], BODY, ZONE_X + ZONE_W)

    page, page_end = theme["page"]
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{height}" viewBox="0 0 {WIDTH} {height}" '
        f'role="img" font-family="Helvetica, Arial, sans-serif"><title>{_escape(summary(view))}</title><defs>'
        f'<linearGradient id="threats-page" x2="1" y2="1"><stop stop-color="{page}"/>'
        f'<stop offset="1" stop-color="{page_end}"/></linearGradient>'
        f'<radialGradient id="threats-glow"><stop offset=".55" stop-color="{red}" stop-opacity=".32"/>'
        f'<stop offset="1" stop-color="{red}" stop-opacity="0"/></radialGradient>'
        '<linearGradient id="threats-attacker" x2=".6" y2="1"><stop stop-color="#f0564a"/>'
        '<stop offset="1" stop-color="#b01d13"/></linearGradient></defs>'
        f'<rect x=".5" y=".5" width="{WIDTH - 1}" height="{height - 1}" rx="18" fill="url(#threats-page)" '
        f'stroke="{theme["line"]}"/>' + "\n".join(canvas.parts) + "</svg>\n"
    )
    problems = canvas.problems(height)
    try:
        ET.fromstring(svg)
    except ET.ParseError as exc:
        problems.append(f"not well-formed: {exc}")
    return svg, problems


def render_table(view: dict[str, Any]) -> str:
    """The same content as a Markdown table, for a report whose figure failed its check."""

    def link(ref: str) -> str:
        return f"[{ref}](#{ref.lower()})"

    lines = ["| What an attacker can do | Where | Weaknesses | First fix |", "| --- | --- | --- | --- |"]
    for group in view["groups"]:
        for danger in group["dangers"]:
            weaknesses = "<br/>".join(
                f"{plain_text(w['name'])}: {link(w['finding'])}" + (f" and {w['more']} more" if w["more"] else "")
                for w in danger["weaknesses"]
            )
            fix = danger["fix"]
            steps = plain_text(fix["title"]) if fix["title"] else f"See {link(fix['finding'])}"
            steps += f" ({link(fix['id'])})" if fix["id"] else ""
            steps += f"<br/>{plain_text(fix['file'])}" if fix["file"] else ""
            lines.append(
                f"| **{plain_text(danger['title'])}** ({danger['severity']}) | {plain_text(group['name'])} "
                f"| {weaknesses} | {steps} |"
            )
    if note := footer(view):
        lines += ["", note]
    return "\n".join(lines)
