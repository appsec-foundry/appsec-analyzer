"""The Threat Overview: what it selects, how it draws it, and where the report shows it (REQ-012)."""

from __future__ import annotations

import re
import shutil
import xml.etree.ElementTree as ET
from collections import Counter
from pathlib import Path

import pytest
import renderers.compose_threat_model as compose
import renderers.threat_overview as overview
import yaml

FROZEN_RUN = Path(__file__).parent / "fixtures" / "e2e" / "frozen-run"
COMPONENTS = [
    {"id": "web", "name": "Web Client", "tier": "client", "tech": "TypeScript"},
    {"id": "api", "name": "Orders API", "tier": "application", "tech": "Go"},
    {"id": "jobs", "name": "Job Runner", "tier": "application", "tech": ""},
    {"id": "db", "name": "Orders Store", "tier": "data", "tech": ""},
]
FLOWS = [
    {"from": "external", "to": "web"},
    {"from": "web", "to": "api"},
    {"from": "api", "to": "db"},
    {"from": "api", "to": "external", "to_entity": "mail"},
]
EXTERNALS = [
    {"id": "mail", "name": "Mail Service", "kind": "service"},
    {"id": "clerk", "name": "Clerk", "kind": "legitimate-role"},
]


def _finding(severity: str, component: str = "api", **values) -> dict:
    return {"title": "Input reaches a query", "severity": severity, "component": component, **values}


def _types(*members: list[str]) -> list[dict]:
    return [{"number": chr(0x2460 + i), "label": f"Type {i + 1}", "findings": m} for i, m in enumerate(members)]


def _view(types, findings, components=COMPONENTS, flows=FLOWS, fix=lambda fid: f"Fix {fid}"):
    return overview.build_view(types, findings, components, flows, EXTERNALS, fix)


def _shown(view) -> dict[str, dict]:
    return {entry["label"]: entry for lane in view["lanes"] for entry in lane["types"]}


def _svg_texts(svg: str) -> list[str]:
    return [node.text or "" for node in ET.fromstring(svg).iter("{http://www.w3.org/2000/svg}text")]


@pytest.mark.parametrize(("critical", "high", "expected"), [(7, 2, 7), (2, 6, 5), (0, 8, 5), (1, 1, 2)])
def test_every_type_with_a_critical_finding_is_shown_and_high_ones_fill_up_to_five(critical, high, expected):
    # High types come first, so a cut by table order alone would drop Critical ones.
    severities = ["High"] * high + ["Critical"] * critical
    findings = {f"F-{i:03d}": _finding(s) for i, s in enumerate(severities, 1)}
    view = _view(_types(*([fid] for fid in findings)), findings)
    shown = _shown(view)
    assert len(shown) == expected
    assert sum(e["counts"]["Critical"] for e in shown.values()) == critical
    assert len(view["hidden"]) == critical + high - expected
    svg, problems = overview.render(view)
    assert problems == []
    for entry in view["hidden"]:
        assert f"{entry['label']} (1 high)" in " ".join(_svg_texts(svg))


def test_severe_findings_outside_every_type_are_still_counted():
    findings = {"F-001": _finding("High"), "F-002": _finding("Critical", "jobs"), "F-003": _finding("Medium")}
    view = _view(_types(["F-001"]), findings)
    other = _shown(view)[overview.OTHER_LABEL]
    assert other["members"] == ["F-002"] and other["number"] == ""
    total = Counter()
    for entry in [*_shown(view).values(), *view["hidden"]]:
        total += Counter({s: entry["counts"][s] for s in ("Critical", "High")})
    assert total == Counter({"Critical": view["counts"]["Critical"], "High": view["counts"]["High"]})


def test_the_example_is_the_worst_finding_with_the_best_evidence():
    def example(**findings):
        named = {k.replace("_", "-"): v for k, v in findings.items()}
        return next(iter(_shown(_view(_types(list(named)), named)).values()))["example"]

    weak, sure = {"check": "weakness-only", "has_fix": True}, {"check": "verified", "has_fix": True}
    assert example(F_001=_finding("High", **sure), F_002=_finding("Critical", **weak)) == "F-002"
    assert example(F_001=_finding("High", **sure), F_002=_finding("High", elevated="Critical", **weak)) == "F-002"
    assert example(F_001=_finding("High", **weak), F_002=_finding("High", **sure)) == "F-002"
    assert example(F_001=_finding("High", check="verified"), F_002=_finding("High", **sure)) == "F-002"
    assert example(F_1000=_finding("High", **sure), F_999=_finding("High", **sure)) == "F-999"


def test_a_finding_without_a_known_component_keeps_its_type():
    findings = {"F-001": _finding("Critical", "gone"), "F-002": _finding("High")}
    view = _view(_types(["F-001"], ["F-002"]), findings, fix=lambda fid: "")
    assert [lane["name"] for lane in view["lanes"]] == ["Orders API", overview.SYSTEM_WIDE]
    svg, problems = overview.render(view)
    assert problems == [] and "No fix is recorded. See F-001." in " ".join(_svg_texts(svg))


def test_lanes_name_their_surroundings_and_other_affected_components():
    findings = {"F-001": _finding("Critical"), "F-002": _finding("Critical", "jobs"), "F-003": _finding("Medium", "db")}
    view = _view(_types(["F-001", "F-002"]), findings)
    assert view["lanes"][0]["facts"] == ["Go", "Stores data in Orders Store", "Uses Mail Service"]
    assert _shown(view)["Type 1"]["also"] == "Job Runner"
    text = " ".join(_svg_texts(overview.render(view)[0]))
    assert "1 critical finding in Job Runner" in text
    assert "Orders Store (used by Orders API)" in text
    assert "TypeScript, runs at the client" in text and "Clerk" in text


def test_a_client_with_a_critical_finding_of_another_lane_is_not_shown_as_clean():
    findings = {"F-001": _finding("Critical"), "F-002": _finding("Critical", "web")}
    view = _view(_types(["F-001", "F-002"]), findings)
    assert view["clients"] == []
    assert view["others"]["critical_in"] == "Web Client"


def test_long_or_hostile_texts_wrap_inside_their_column():
    words = 'Unvalidated <script>alert(1)</script> & "quoted" ]]> \x07 value reaches the interpreter ' * 6
    path = "src/" + "very_long_directory_name/" * 12 + "x" * 200
    findings = {
        "F-001": _finding("Critical", title=words),
        "F-002": _finding("High", title=path),
        "F-003": _finding("High", "jobs", title="危険な入力がそのままクエリに渡される" * 6),
    }
    components = [{**c, "name": (c["name"] + " of the regional branch ") * 5, "tech": path} for c in COMPONENTS]
    view = _view(_types(["F-001"], ["F-002"], ["F-003"]), findings, components, fix=lambda fid: words + path)
    svg, problems = overview.render(view)
    assert problems == []
    drawn = "".join(_svg_texts(svg)).replace(" ", "")
    assert path in drawn and "危険な入力がそのままクエリに渡される" * 6 in drawn  # wrapped, never cut
    assert "<script" not in svg


def test_the_self_check_reports_overlapping_and_overflowing_text():
    canvas = overview._Canvas()
    canvas.text(0, 20, "first line", 16, "#000000", 30)
    canvas.text(10, 24, "second line", 16, "#000000", 400)
    problems = " ".join(canvas.problems(22))
    assert "leaves its column" in problems and "overlap" in problems and "leaves the canvas" in problems


def test_the_picture_is_deterministic_and_does_not_grow_with_the_system():
    findings = {"F-001": _finding("Critical"), "F-002": _finding("High", "jobs")}
    types = _types(["F-001"], ["F-002"])

    def height(count: int) -> float:
        extra = [{"id": f"s{i}", "name": f"Service {i}", "tier": "application", "tech": ""} for i in range(count)]
        svg, problems = overview.render(_view(types, findings, [*COMPONENTS, *extra]))
        assert problems == [] and svg == overview.render(_view(types, findings, [*COMPONENTS, *extra]))[0]
        return float(ET.fromstring(svg).get("height"))

    assert height(500) == height(5)


def test_a_model_without_components_or_flows_still_draws():
    svg, problems = overview.render(_view(_types(["F-001"]), {"F-001": _finding("High")}, [], []))
    assert problems == [] and "Any caller" not in svg and overview.SYSTEM_WIDE in svg


# ---------------------------------------------------------------------------
# In the report
# ---------------------------------------------------------------------------


@pytest.fixture
def run_dir(tmp_path):
    return Path(shutil.copytree(FROZEN_RUN, tmp_path / "run"))


def _compose(run: Path) -> str:
    assert (
        compose.main(["--output-dir", str(run), "--lenient", "--defer-mermaid-validation", "--skip-changelog-audit"])
        == 0
    )
    return (run / "threat-model.md").read_text(encoding="utf-8")


def _rate(run: Path, *severities: str) -> None:
    """Give the saved findings these severities in turn."""
    model = yaml.safe_load((run / "threat-model.yaml").read_text(encoding="utf-8"))
    for i, threat in enumerate(model["threats"]):
        threat["risk"] = threat["effective_severity"] = severities[i % len(severities)]
    (run / "threat-model.yaml").write_text(yaml.safe_dump(model, sort_keys=False), encoding="utf-8")


def _section(report: str, heading: str) -> str:
    return re.search(rf"^### {re.escape(heading)}$.*?(?=^##)", report, re.MULTILINE | re.DOTALL)[0]


def test_the_report_shows_the_overview_after_the_verdict_with_the_register_counts(run_dir):
    _rate(run_dir, "Critical", "High", "Medium")
    report = _compose(run_dir)
    headings = re.findall(r"^### (.+)$", report, re.MULTILINE)
    assert headings[headings.index("Verdict") + 1 :][:2] == ["Threat Overview", "Remediation Priorities"]
    section = _section(report, "Threat Overview")
    assert 'src="appsec-assessment.figure-threats.svg"' in section
    assert (run_dir / "appsec-assessment.figure-threats-dark.svg").is_file()
    severities = Counter(t["risk"] for t in yaml.safe_load((run_dir / "threat-model.yaml").read_text())["threats"])
    svg = (run_dir / "appsec-assessment.figure-threats.svg").read_text(encoding="utf-8")
    assert f"{severities['Critical']} critical and {severities['High']} high finding" in svg
    assert "](#security-posture--top-threats)" in section


def test_a_figure_that_fails_its_check_renders_as_a_table(run_dir, monkeypatch):
    _rate(run_dir, "Critical", "High")
    (run_dir / "appsec-assessment.figure-threats.svg").write_text("prior run")
    monkeypatch.setattr(overview, "render", lambda view: ("", ["forced geometry failure"]))
    section = _section(_compose(run_dir), "Threat Overview")
    assert "| Where | What can go wrong | How to fix it |" in section and "Example: [F-" in section.replace("🔴 ", "")
    assert not (run_dir / "appsec-assessment.figure-threats.svg").exists()


def test_without_critical_or_high_findings_there_is_no_overview(run_dir):
    _rate(run_dir, "Medium", "Low")
    assert "### Threat Overview" not in _compose(run_dir)
    assert not list(run_dir.glob("*figure-threats*"))


def test_figure_1_opens_the_architecture_chapter(run_dir, monkeypatch):
    monkeypatch.setattr(compose, "_render_figure1_svg", lambda *args: "The detailed view.")
    report = _compose(run_dir)
    chapter = report[report.index("## 2. Architecture Diagrams") : report.index("### 2.1 System Context")]
    assert "**Figure 1 " in chapter and "The detailed view." in chapter
    assert "The detailed view." not in _section(report, "Security Posture & Top Threats")
