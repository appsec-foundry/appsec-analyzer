"""Standalone, model-free SVGs for finding traces and abuse cases in a validated assessment."""

from __future__ import annotations

import re
import textwrap
import xml.etree.ElementTree as ET
from collections.abc import Iterator
from dataclasses import asdict

from renderers import finding_flow
from renderers._severity_rollup import display_id, register_threats
from shared._finding_locator import strip_trailing_locator

from exporters.input_paths import InputPath, Step, reviewed_paths, steps

_BLUE = "#155baa"
_INK = "#14283f"
_MUTED = "#495f77"
_RED = "#a5331c"
_WIDTH = 840
_LANE = 32
_COLORS = (_BLUE, "#067560", "#7546a4", "#985012", "#335e75")


def _color(index: int) -> str:
    return _COLORS[(index - 1) % len(_COLORS)]


class _Diagram:
    """Draw linear steps and branching paths with the same node, edge and evidence conventions."""

    def __init__(self, kind: str, identifier: str, title: str):
        self.identifier = identifier
        self.root = ET.Element(
            "svg",
            {
                "xmlns": "http://www.w3.org/2000/svg",
                "id": identifier,
                "data-kind": kind,
                "role": "img",
                "font-family": "DejaVu Sans, sans-serif",
            },
        )
        ET.SubElement(self.root, "title").text = f"{identifier} · {title}"
        ET.SubElement(self.root, "rect", width="100%", height="100%", fill="#ffffff")
        self.y = 31
        self.text(self.root, "heading", f"{identifier} · {title}", size=17, color=_INK, bold=True)
        self.previous = ""
        self.positions: dict[str, tuple[int, int]] = {}
        self.width = _WIDTH

    def text(self, group: ET.Element, role: str, value: str, *, size=14, color=_MUTED, bold=False, x=68) -> None:
        # Keep the original label intact for tools even when the visible text needs several lines.
        if len(value) > 8192:
            raise ValueError("SVG label too long")
        text = ET.SubElement(group, "text", {"data-role": role, "fill": color, "font-size": str(size)})
        if bold:
            text.set("font-weight", "bold")
        label = " ".join(value.split())
        columns = 750 // (size if any(ord(c) > 0x2FFF for c in label) else round(0.65 * size))
        for line in textwrap.wrap(label, width=columns, break_on_hyphens=False):
            if self.y > 100_000:
                raise ValueError("SVG diagram too tall")
            ET.SubElement(text, "tspan", x=str(x), y=str(self.y)).text = line
            self.y += size + 6
        if len(text) > 1:
            text.set("data-label", label)

    def path_ids(self, indices: list[int]) -> str:
        return " ".join(f"{self.identifier}-path-{i}" for i in indices)

    def step(self, key: str, heading: str, *, color=_BLUE, connection="", citation: Step | None = None) -> ET.Element:
        identifier = f"{self.identifier}-{key}"
        self.y += 30 if citation else 15
        incoming = citation.incoming if citation else ({self.previous: []} if self.previous else {})
        x = 36 + (_LANE * (citation.paths[0] - 1) if citation else 0)
        for start, paths in incoming.items():
            origin = f"{self.identifier}-{start}"
            edge = ET.SubElement(
                self.root,
                "g",
                {
                    "id": f"{origin}-to-{key}",
                    "data-from": origin,
                    "data-to": identifier,
                },
            )
            if connection:
                self.text(edge, "connection", connection, color=_INK)
                self.y += 10
            left, top = self.positions[start]
            top += 10
            end = self.y - 23
            d = f"M{left} {top}V{end}"
            if paths:
                edge.set("data-paths", self.path_ids(paths))
                lane = 36 + _LANE * (paths[0] - 1)
                # Stay in the path's lane past unrelated steps, bending only at a fork or join.
                d = f"M{left} {top} L{lane} {top + 11} V{end - 11} L{x} {end}"
            ET.SubElement(
                edge,
                "path",
                d=d + "m-5 -6 5 6 5 -6",
                fill="none",
                stroke=_color(paths[0]) if paths else color,
                **{"stroke-width": "1.7", "stroke-linejoin": "round"},
            )
        group = ET.SubElement(self.root, "g", {"id": identifier, "data-step": key})
        if citation:
            group.set("data-paths", self.path_ids(citation.paths))
        cy = self.y - 5
        ET.SubElement(
            group, "circle", cx=str(x), cy=str(cy), r="10", fill="#ffffff", stroke=color, **{"stroke-width": "2"}
        )
        ET.SubElement(group, "circle", cx=str(x), cy=str(cy), r="4", fill=color)
        self.previous = key
        self.positions[key] = x, cy
        self.text(group, "step", heading, size=15, color=color, bold=True, x=self.width - _WIDTH + 68)
        return group

    def evidence(self, group: ET.Element, location: dict | None, *, same_as: str = "") -> None:
        if not location:
            self.text(group, "gap", "No source location recorded")
            return
        for key in ("file", "line", "repository_id", "sha256"):
            if location.get(key) is not None:
                group.set("data-" + key.replace("_", "-"), str(location[key]))
        repo = location.get("repository_id")
        site = location["file"] + (f":{location['line']}" if location.get("line") else "")
        caption = f"{repo} · {site}" if repo else site
        self.text(group, "evidence", f"Same location as {same_as}" if same_as else caption, x=self.width - _WIDTH + 68)

    def finish(self) -> bytes:
        height = self.y + 12
        self.root.set("viewBox", f"0 0 {self.width} {height}")
        self.root.set("width", str(self.width))
        self.root.set("height", str(height))
        return ET.tostring(self.root, encoding="utf-8")


def _trace(diagram: _Diagram, finding: dict, surface: list) -> None:
    trace = finding["mechanism_trace"]
    entries = finding_flow.entries_for(finding, surface)
    if entries:
        # Alternative routes share a node. An arrow between them would imply a sequence.
        entry = diagram.step("entry", "Entry points" if len(entries) > 1 else "Entry point")
        for route in entries:
            item = ET.SubElement(entry, "g", {"data-entry-point": route.point, "data-route-id": route.route_id})
            caption = route.point + (f" ({route.route_id})" if route.shared else "")
            diagram.text(item, "route", caption, color=_INK, bold=True)
            diagram.text(item, "access", route.access)
            diagram.text(item, "registration", route.site or "Registration not recorded")
    else:
        diagram.text(diagram.root, "gap", "Entry point not identified in the route inventory")
    source = diagram.step("input", "Input read")
    for kind, name in finding_flow.parameters(finding):
        diagram.text(source, "parameter", f"{kind} {name}", color=_INK)
    diagram.evidence(source, trace["input"])
    sink = diagram.step("sink", "Affected code", color=_RED, connection=trace["connection"])
    diagram.evidence(sink, trace["sink"], same_as="the input" if trace["sink"] == trace["input"] else "")
    control = trace["control"]
    note = ET.SubElement(sink, "g", {"id": diagram.identifier + "-control", "data-status": control["status"]})
    status = {"absent-at-sink": "absent at the affected code", "bypassed": "bypassed", "ineffective": "ineffective"}
    diagram.y += 6
    diagram.text(note, "safeguard", "Safeguard · " + status[control["status"]], color=_RED, bold=True)
    diagram.text(note, "explanation", control["explanation"], color=_INK)
    diagram.evidence(
        note, control["location"], same_as="the affected code" if control["location"] == trace["sink"] else ""
    )


def _input_paths(diagram: _Diagram, paths: list[InputPath]) -> None:
    # The trace and the detailed citations are independent records. Do not invent
    # an edge from the trace's sink to the first citation, or between callers.
    diagram.y += 15
    diagram.text(diagram.root, "paths", "Reviewed input paths", size=16, color=_INK, bold=True)
    sequences: dict[int, list[str]] = {}
    legends = {}
    for i, path in enumerate(paths, 1):
        sequences[i] = []
        diagram.y += 8
        legend = ET.SubElement(
            diagram.root,
            "g",
            {
                "id": diagram.path_ids([i]),
                "data-path": str(i),
                "data-name": path.name,
                "data-source": path.kind,
                "data-safeguard": path.safeguard,
            },
        )
        legends[i] = legend
        heading = f"P{i} · {path.name} · {path.kind} · safeguard {path.safeguard}"
        diagram.text(legend, "value", heading, color=_color(i), bold=True)
        diagram.text(legend, "flow", path.flow)
    diagram.width += (len(paths) - 1) * _LANE
    for step in steps(paths):
        heading = " · ".join(f"P{i}" for i in step.paths)
        if not step.location:
            heading += " · Gap"
        color = _color(step.paths[0]) if step.location else _MUTED
        node = diagram.step(step.key, heading, color=color, citation=step)
        if step.location:
            diagram.evidence(node, asdict(step.location))
        else:
            node.set("data-gap", "true")
            diagram.text(node, "gap", "No usable source location recorded", x=diagram.width - _WIDTH + 68)
        for i in step.paths:
            sequences[i].append(node.attrib["id"])
    for i, legend in legends.items():
        legend.set("data-steps", " ".join(sequences[i]))


def _flow(identifier: str, finding: dict, surface: list, paths: list[InputPath]) -> bytes:
    diagram = _Diagram("data-flow", identifier, strip_trailing_locator(finding["title"]))
    diagram.text(diagram.root, "review", finding_flow.review_status(finding))
    if finding.get("mechanism_trace"):
        _trace(diagram, finding, surface)
    if paths:
        _input_paths(diagram, paths)
    return diagram.finish()


def _case(case: dict) -> bytes:
    diagram = _Diagram("abuse-case", case["id"], case["title"])
    diagram.root.set("data-verdict", case["chain_verdict"])
    diagram.root.set("data-verification-complete", str(case["verification_complete"]).lower())
    verdict = case["chain_verdict"].replace("_", " ")
    verification = "Verification complete" if case["verification_complete"] else "Verification incomplete"
    diagram.text(diagram.root, "verdict", f"{verdict.capitalize()} · {verification}", color=_BLUE, bold=True)
    for field in ("actor", "goal", "prerequisite"):
        if case[field]:
            diagram.text(diagram.root, field, f"{field.capitalize()} · {case[field]}")
    for step in case["steps"]:
        number = step["step"]
        label = "Unchecked" if step["unverified"] else step["verdict"].capitalize()
        color = _MUTED if step["unverified"] else _BLUE
        group = diagram.step(f"step-{number}", f"Step {number} · {label}", color=color)
        group.set("data-verdict", step["verdict"])
        group.set("data-unverified", str(step["unverified"]).lower())
        if finding := step["finding_id"]:
            group.set("data-finding-id", finding)
            diagram.text(group, "finding", finding, color=_BLUE)
        diagram.text(group, "outcome", step["outcome"] or "No outcome recorded", color=_INK)
        diagram.evidence(group, step["evidence"])
        for control in step["controls_found"]:
            diagram.text(group, "control", f"Control · {control}")
    return diagram.finish()


def diagrams(model: dict) -> Iterator[tuple[str, bytes]]:
    """Only recorded cases with steps and findings with traces get files. Never use titles as paths."""
    qualified = model.get("meta", {}).get("schema_version") == 2
    for finding in register_threats(model):
        paths = reviewed_paths(finding, qualified)
        if not finding.get("mechanism_trace") and not any(any(path.locations) for path in paths):
            continue
        identifier = display_id(finding["id"])
        if not re.fullmatch(r"F-[0-9]{3,100}", identifier):
            raise ValueError("invalid SVG finding ID")
        yield f"data-flow-{identifier}.svg", _flow(identifier, finding, model.get("attack_surface", []), paths)
    for case in model.get("abuse_case_analysis", {}).get("cases", []):
        identifier = case["id"]
        if not re.fullmatch(r"(?:AC-T|AC-B|AC|ORG-AC|REPO-AC|MODEL-AC)-[0-9]{3,100}", identifier):
            raise ValueError("invalid SVG abuse case ID")
        yield f"abuse-case-{identifier}.svg", _case(case)
