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
    return [
        {"number": chr(0x2460 + i), "label": f"Type {i + 1}", "class": "", "findings": m} for i, m in enumerate(members)
    ]


def _view(types, findings, components=COMPONENTS, flows=FLOWS, fix=lambda fid: f"Fix {fid}"):
    def ability(fid: str, cls: str) -> str:
        return findings[fid].get("effect", "")

    return overview.build_view(types, findings, components, flows, EXTERNALS, fix, ability)


def _shown(view) -> dict[str, dict]:
    return {entry["label"]: entry for lane in view["lanes"] for entry in lane["types"]}


def _svg_texts(svg: str) -> list[str]:
    return [node.text or "" for node in ET.fromstring(svg).iter("{http://www.w3.org/2000/svg}text")]


@pytest.mark.parametrize(("critical", "high"), [(7, 2), (0, 8), (1, 1)])
def test_every_type_with_a_critical_or_high_finding_is_shown(critical, high):
    severities = ["Critical"] * critical + ["High"] * high + ["Medium"]
    findings = {f"F-{i:03d}": _finding(s) for i, s in enumerate(severities, 1)}
    view = _view(_types(*([fid] for fid in findings)), findings)
    assert len(_shown(view)) == critical + high
    svg, problems = overview.render(view)
    assert problems == []
    assert f"Not shown: Type {critical + high + 1} (1 medium)" in " ".join(_svg_texts(svg))


def test_severe_findings_outside_every_type_are_still_counted():
    findings = {"F-001": _finding("High"), "F-002": _finding("Critical", "jobs"), "F-003": _finding("Medium")}
    view = _view(_types(["F-001"]), findings)
    other = _shown(view)[overview.OTHER_LABEL]
    assert other["members"] == ["F-002"] and other["number"] == ""
    total = Counter()
    for entry in [*_shown(view).values(), *view["hidden"]]:
        total += Counter({s: entry["counts"][s] for s in ("Critical", "High")})
    assert total == Counter({"Critical": view["counts"]["Critical"], "High": view["counts"]["High"]})


def test_the_first_finding_is_the_worst_with_the_best_evidence():
    def first(**findings):
        named = {k.replace("_", "-"): v for k, v in findings.items()}
        return next(iter(_shown(_view(_types(list(named)), named)).values()))["abilities"][0]["findings"][0]

    weak, sure = {"check": "weakness-only", "has_fix": True}, {"check": "verified", "has_fix": True}
    conditional = {"check": "verified-with-condition", "has_fix": True}
    assert first(F_001=_finding("High", **sure), F_002=_finding("Critical", **weak)) == "F-002"
    assert first(F_001=_finding("High", elevated="Critical", **weak), F_002=_finding("High", **sure)) == "F-002"
    # A condition of the attack does not outweigh its reach or harm.
    assert first(F_001=_finding("High", **sure), F_002=_finding("High", central=1, **conditional)) == "F-002"
    assert first(F_001=_finding("High", **sure), F_002=_finding("High", impact="High", **conditional)) == "F-002"
    assert first(F_001=_finding("High", **sure), F_002=_finding("High", before_policy="Critical", **sure)) == "F-002"
    assert first(F_001=_finding("High", places=1, **sure), F_002=_finding("High", places=9, **sure)) == "F-002"
    assert first(F_001=_finding("High", check="verified"), F_002=_finding("High", **sure)) == "F-002"
    assert first(F_1000=_finding("High", **sure), F_999=_finding("High", **sure)) == "F-999"


def test_findings_with_the_same_effect_share_one_line():
    findings = {
        **{f"F-00{i}": _finding("High", effect="Read other orders") for i in range(1, 6)},
        "F-006": _finding("High", "jobs", effect="Change a role", central=1),
        "F-007": _finding("High", title="Retry without limit"),
        "F-008": _finding("Medium", effect="Read a header"),
    }
    view = _view(_types(list(findings)), findings)
    lines = _shown(view)["Type 1"]["abilities"]
    assert [(line["text"], line["findings"], line["fix"]) for line in lines] == [
        ("Change a role", ["F-006"], "Fix F-006"),
        ("Read other orders", ["F-001", "F-002", "F-003", "F-004", "F-005"], "Fix F-001"),
    ]
    assert "F-001, F-002, F-003 +2" in _svg_texts(overview.render(view)[0])
    assert "| [F-001](#f-001), [F-002](#f-002), [F-003](#f-003) +2 |" in overview.render_table(view).replace(
        "<br/>", "| "
    )
    # A Critical finding never hides behind the limit; without an effect its title stands there.
    findings["F-007"]["severity"] = findings["F-006"]["severity"] = findings["F-001"]["severity"] = "Critical"
    texts = [line["text"] for line in _shown(_view(_types(list(findings)), findings))["Type 1"]["abilities"]]
    assert sorted(texts) == ["Change a role", "Read other orders", "Retry without limit"]

    many = {f"F-{i:03d}": _finding("High", effect=f"Effect {i}") for i in range(1, 15)}
    shown = _shown(_view(_types(*(list(many)[i : i + 2] for i in range(0, 14, 2))), many))
    assert [len(e["abilities"]) for e in shown.values()] == [2, 2, 2, 2, 2, 1, 1]


def test_every_effect_is_short_and_every_attack_class_has_one():
    effects = yaml.safe_load((compose.PLUGIN_ROOT / "data" / "attacker-abilities.yaml").read_text(encoding="utf-8"))
    cwes = [cwe for entry in effects["abilities"] for cwe in entry["cwes"]]
    assert len(cwes) == len(set(cwes)) and all(re.fullmatch(r"CWE-\d+", cwe) for cwe in cwes)
    classes = compose._load_attack_class_taxonomy()["classes"]
    assert set(effects["class_default"]) == {cls["id"] for cls in classes}
    texts = [entry["text"] for entry in effects["abilities"]]
    assert len(texts) == len(set(texts))
    assert all(len(text) <= 52 for text in [*texts, *effects["class_default"].values()])


@pytest.mark.parametrize(
    ("title", "expected"),
    [
        (
            "Missing ownership checks on order routes (src/orders.go:19 and others)",
            "Missing ownership checks on order routes",
        ),
        ("Password hash without salt in app/models/user.rb:55 and app/models/user.rb:45", "Password hash without salt"),
        ("Token read without signature check — lib/tokens.ts:56", "Token read without signature check"),
        ("SQL injection in `/orders/{id}` lookup", "SQL injection in /orders/{id} lookup"),
        ("Unsafe parsing (pickle and YAML) of uploads", "Unsafe parsing (pickle and YAML) of uploads"),
        (
            "Missing authorization on GraphQL resolvers and /audit route",
            "Missing authorization on GraphQL resolvers and /audit route",
        ),
        ("危険なデシリアライズ", "危険なデシリアライズ"),
        ("", ""),
    ],
)
def test_titles_lose_only_their_location(title, expected):
    assert compose._title_without_location(title) == expected


def test_a_finding_without_a_known_component_keeps_its_type():
    findings = {"F-001": _finding("Critical", "gone"), "F-002": _finding("High")}
    view = _view(_types(["F-001"], ["F-002"]), findings, fix=lambda fid: "")
    assert [lane["name"] for lane in view["lanes"]] == ["Orders API", overview.SYSTEM_WIDE]
    svg, problems = overview.render(view)
    assert problems == [] and "No fix is recorded. See F-001." in " ".join(_svg_texts(svg))


def test_lanes_name_their_surroundings_and_other_affected_components():
    findings = {"F-001": _finding("Critical"), "F-002": _finding("Critical", "jobs"), "F-003": _finding("Medium", "db")}
    view = _view(_types(["F-001", "F-002"]), findings)
    assert view["lanes"][0]["tech"] == "Go"
    assert _shown(view)["Type 1"]["also"] == "Job Runner"
    text = " ".join(_svg_texts(overview.render(view)[0]))
    assert "1 critical finding in Job Runner" in text and "Also critical in Job Runner" in text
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
    assert 'src="appsec-assessment.threats.svg"' in section
    assert (run_dir / "appsec-assessment.threats-dark.svg").is_file()
    severities = Counter(t["risk"] for t in yaml.safe_load((run_dir / "threat-model.yaml").read_text())["threats"])
    svg = (run_dir / "appsec-assessment.threats.svg").read_text(encoding="utf-8")
    assert f"{severities['Critical']} critical and {severities['High']} high finding" in svg
    assert "](#security-posture--top-threats)" in section


def test_a_figure_that_fails_its_check_renders_as_a_table(run_dir, monkeypatch):
    _rate(run_dir, "Critical", "High")
    (run_dir / "appsec-assessment.threats.svg").write_text("prior run")
    monkeypatch.setattr(overview, "render", lambda view: ("", ["forced geometry failure"]))
    section = _section(_compose(run_dir), "Threat Overview")
    assert "| Where | What an attacker can do | How to fix it |" in section and "[F-" in section
    assert not (run_dir / "appsec-assessment.threats.svg").exists()


def test_without_critical_or_high_findings_there_is_no_overview(run_dir):
    _rate(run_dir, "Medium", "Low")
    assert "### Threat Overview" not in _compose(run_dir)
    assert not list(run_dir.glob("*threats*.svg"))


def test_figure_1_opens_the_architecture_chapter(run_dir, monkeypatch):
    monkeypatch.setattr(compose, "_render_figure1_svg", lambda *args: "The detailed view.")
    report = _compose(run_dir)
    chapter = report[report.index("## 2. Architecture Diagrams") : report.index("### 2.1 System Context")]
    assert "**Figure 1 " in chapter and "The detailed view." in chapter
    assert "The detailed view." not in _section(report, "Security Posture & Top Threats")
