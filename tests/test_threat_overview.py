"""The Threat Overview: what it selects, how it draws it, and where the report shows it (REQ-012)."""

from __future__ import annotations

import json
import re
import shutil
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
import renderers.compose_threat_model as compose
import renderers.threat_overview as overview
import yaml

FROZEN_RUN = Path(__file__).parent / "fixtures" / "e2e" / "frozen-run"
COMPONENTS = {
    "web": {"name": "Web Client", "tier": "client"},
    "api": {"name": "Orders API", "tier": "application"},
    "jobs": {"name": "Job Runner", "tier": "application"},
    "db": {"name": "Orders Store", "tier": "data"},
}


def _finding(severity: str, component: str = "api", **values) -> dict:
    fix = {"id": "M-001", "title": "Bind the order number as a parameter", "priority": 1, **values.pop("fix", {})}
    effect = values.pop("effect", "")
    return {
        "title": "Input reaches a query",
        "severity": severity,
        "raised": False,
        "established": True,
        "class": "",
        "component": component,
        "cause": "SQL injection",
        "icon": "data",
        "effect": effect,
        "effect_group": effect,
        "means": False,
        "reason": "",
        "file": "src/orders.go",
        "places": 1,
        "fix": fix,
        **values,
    }


def _view(findings, *concerns, components=COMPONENTS):
    return overview.build_view(findings, [{"title": t, "findings": f} for t, f in concerns], components, "Orders")


def _shown(view) -> dict[str, dict]:
    return {danger["title"]: danger for danger in overview.dangers(view)}


def _drawn(view) -> list[str]:
    svg, problems = overview.render(view)
    assert problems == []
    assert overview.render(view, "dark")[1] == []
    root = ET.fromstring(svg)
    return [" ".join("".join(t.itertext()) for t in node) for node in root.iter("{http://www.w3.org/2000/svg}text")]


@pytest.mark.parametrize(("critical", "high", "shown"), [(7, 3, 7), (0, 8, 5), (1, 1, 2), (2, 9, 5)])
def test_every_critical_danger_is_shown_and_high_ones_fill_up(critical, high, shown):
    severities = ["High"] * high + ["Critical"] * critical + ["Medium"]
    findings = {f"F-{i:03d}": _finding(s, effect=f"Effect {i}") for i, s in enumerate(severities, 1)}
    view = _view(findings)
    assert len(overview.dangers(view)) == shown
    assert {f for d in overview.dangers(view) for f in d["findings"]} >= {
        f for f, v in findings.items() if v["severity"] == "Critical"
    }
    left = high + critical - shown
    assert view["other_high"] == left
    assert (f"{left} more high findings in the Findings Register." in _drawn(view)) == (left > 1)


def test_the_concerns_of_the_verdict_name_the_dangers():
    findings = {
        "F-001": _finding("High", effect="Read orders"),
        "F-002": _finding("High", effect="Change a role"),
        "F-003": _finding("Medium", effect="Read a header"),
    }
    view = _view(findings, ("Orders of others read", ["F-001"]), ("Headers exposed", ["F-003"]), ("Gone", ["F-999"]))
    assert list(_shown(view)) == ["Orders of others read", "Change a role"]
    assert [d["concern"] for d in overview.dangers(view)] == [0, None]


def test_a_finding_the_verdict_leaves_out_joins_the_danger_with_its_effect():
    secret = {"effect": "Use a key", "means": True, "class": "secrets-and-cryptography"}
    findings = {
        "F-001": _finding("High", effect="Read orders"),
        "F-002": _finding("Critical", effect="Read orders"),
        "F-003": _finding("High", **secret),
        "F-004": _finding("High", **secret),
        "F-005": _finding("Critical", **secret),
        "F-006": _finding("Critical", effect="Read files", **{"class": "injection"}),
    }
    shown = _shown(_view(findings, ("Orders read", ["F-001"]), ("Logins forged", ["F-003"])))
    assert shown["Orders read"]["findings"] == ["F-002", "F-001"] and shown["Orders read"]["severity"] == "Critical"
    # A key is a way in, not an effect: only a Critical one joins, by its class.
    assert shown["Logins forged"]["findings"] == ["F-005", "F-003"]
    assert shown["Use a key"]["findings"] == ["F-004"] and shown["Read files"]["findings"] == ["F-006"]


def test_a_finding_raised_to_critical_is_never_left_out():
    findings = {f"F-{i:03d}": _finding("Critical", effect=f"Effect {i}") for i in range(1, 7)}
    findings["F-007"] = _finding("High", effect="Open console", raised=True)
    view = _view(findings)
    assert _shown(view)["Open console"]["severity"] == "Critical" and view["raised"] == "F-007"
    assert "Critical includes findings raised for priority, see F-007." in _drawn(view)
    assert view["other_high"] == 0
    # One raised finding with the effect of a danger already formed does not form a second one.
    findings["F-008"] = _finding("Medium", effect="Effect 1", raised=True)
    assert _shown(_view(findings))["Effect 1"]["findings"] == ["F-001", "F-008"]


def test_each_weakness_counts_only_its_own_findings():
    findings = {
        "F-001": _finding("High", effect="Read orders", cause="NoSQL injection"),
        "F-002": _finding("Critical", effect="Read orders"),
        "F-003": _finding("High", effect="Read orders"),
        "F-004": _finding("High", "jobs", effect="Read orders", cause="Debug mode"),
    }
    view = _view(findings)
    assert [(w["name"], w["finding"], w["more"], w["severity"]) for w in _shown(view)["Read orders"]["weaknesses"]] == [
        ("SQL injection", "F-002", 1, "Critical"),
        ("NoSQL injection", "F-001", 0, "High"),
        ("Debug mode", "F-004", 0, "High"),
    ]
    assert (
        "SQL injection F-002 and 1 more \u00b7 NoSQL injection F-001 \u00b7 1 other weakness · in 2 components"
        in _drawn(view)
    )


def test_a_danger_in_several_components_always_says_so():
    """The tile stands under one component, so a second weakness must not push the others out of sight."""
    findings = {
        "F-001": _finding("Critical", effect="A"),
        "F-002": _finding("High", "web", effect="A", cause="Unsafe deserialization"),
        "F-003": _finding("High", "web", effect="A", cause="A weakness with quite a long name of its own"),
    }
    for count in (2, 3):
        named = dict(list(findings.items())[:count])
        (line,) = [t for t in _drawn(_view(named, ("Server taken over", list(named)))) if "F-001" in t]
        assert "in 2 components" in line


def test_the_fix_is_the_most_urgent_one_with_its_measure_and_file():
    def line(**findings):
        return next(t for t in _drawn(_view({k.replace("_", "-"): v for k, v in findings.items()})) if "ix:" in t)

    late = {"fix": {"id": "M-002", "title": "Limit the page size", "priority": 2}, "file": "src/list.go"}
    assert line(F_001=_finding("High", effect="A", **late), F_002=_finding("High", effect="A")) == (
        "First fix: Bind the order number as a parameter M-001 \u00b7 src/orders.go"
    )
    # An open finding gives the fix only where no finding has established evidence.
    open_finding = _finding("High", effect="A", established=False)
    assert "M-002" in line(F_001=_finding("High", effect="A", **late), F_002=open_finding)
    assert line(F_002=open_finding).startswith("Fix: Bind")
    assert line(F_001=_finding("High", places=3)).startswith("First fix:")
    assert line(F_001=_finding("High", fix={"id": "", "title": "", "priority": 10})) == "Fix: see F-001"


def test_a_file_is_named_with_as_many_folders_as_it_needs():
    files = {"shop/a/views.py", "shop/b/views.py", "main.go", "x/shop/a/models.py"}
    assert overview._place("shop/a/views.py", files) == ["a/views.py", "views.py"]
    assert overview._place("x/shop/a/models.py", files) == ["a/models.py", "models.py"]
    assert overview._place("main.go", files) == ["main.go"]
    assert overview._place("", files) == []


def test_effects_and_weaknesses_are_short_and_complete():
    data = yaml.safe_load((compose.PLUGIN_ROOT / "data" / "attacker-abilities.yaml").read_text(encoding="utf-8"))
    for entries, name, limit in ((data["abilities"], "text", 52), (data["weaknesses"], "name", 36)):
        cwes = [cwe for entry in entries for cwe in entry["cwes"]]
        assert len(cwes) == len(set(cwes)) and all(re.fullmatch(r"CWE-\d+", cwe) for cwe in cwes)
        names = [entry[name] for entry in entries]
        assert len(names) == len(set(names)) and all(len(n) <= limit for n in names)
    texts = {entry["text"] for entry in data["abilities"]}
    assert all(entry.get("same_as", entry["text"]) in texts for entry in data["abilities"])
    assert all(entry["reason"].endswith(".") for entry in data["abilities"])
    assert set(data["class_default"].values()) <= texts
    assert {entry["icon"] for entry in data["weaknesses"]} <= set(overview.ICONS)
    assert set(data["class_default"]) == {cls["id"] for cls in compose._load_attack_class_taxonomy()["classes"]}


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


def test_a_finding_without_a_known_component_keeps_its_danger():
    view = _view({"F-001": _finding("Critical", "gone", effect="A"), "F-002": _finding("High", effect="B")})
    assert [group["name"] for group in view["groups"]] == [overview.WHOLE_SYSTEM, "Orders API"]
    assert overview.WHOLE_SYSTEM in _drawn(view)
    assert _drawn(_view({"F-001": _finding("High")}, components={}))


def test_long_or_hostile_texts_stay_inside_their_tile():
    words = 'Unvalidated <script>alert(1)</script> & "quoted" ]]> \x07 value reaches the interpreter ' * 6
    path = "src/" + "very_long_directory_name/" * 12 + "x" * 200
    asian = "\u5371\u967a\u306a\u5165\u529b\u304c\u305d\u306e\u307e\u307e" * 12
    fix = {"id": "M-001", "title": words, "priority": 1}
    findings = {
        "F-001": _finding("Critical", effect=words, cause=words, file=path, fix=fix),
        "F-002": _finding("High", effect=path, cause=path, fix={**fix, "title": path}),
        "F-003": _finding("High", "jobs", effect=asian, cause=asian, fix={**fix, "title": asian}),
    }
    components = {cid: {**c, "name": (c["name"] + " of the regional branch ") * 9} for cid, c in COMPONENTS.items()}
    drawn = _drawn(overview.build_view(findings, [], components, words))
    assert any(text.startswith("Unvalidated <script>") for text in drawn)
    assert "<script" not in overview.render(overview.build_view(findings, [], components, words))[0]


def test_the_self_check_reports_overlapping_and_overflowing_text():
    canvas = overview._Canvas()
    canvas.line(0, 20, [("first line", True, "#000000")], 16, 30)
    canvas.line(10, 24, [("second line", True, "#000000")], 16, 400)
    problems = " ".join(canvas.problems(22))
    assert "leaves its column" in problems and "overlap" in problems and "leaves the canvas" in problems


def test_the_picture_is_deterministic_and_does_not_grow_with_the_system():
    findings = {"F-001": _finding("Critical", effect="A"), "F-002": _finding("High", "jobs", effect="B")}

    def svg(count: int) -> str:
        extra = {f"s{i}": {"name": f"Service {i}", "tier": "application"} for i in range(count)}
        return overview.render(_view(findings, components={**COMPONENTS, **extra}))[0]

    assert svg(500) == svg(5) == svg(5)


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


def test_the_verdict_shows_the_overview_and_explains_every_danger(run_dir):
    _rate(run_dir, "Critical", "High", "Medium")
    report = _compose(run_dir)
    verdict = _section(report, "Verdict")
    picture, list_at, tally = (
        verdict.index(text) for text in ('src="appsec-assessment.threats.svg"', "<blockquote", "**Findings:**")
    )
    assert picture < list_at < tally
    svg = (run_dir / "appsec-assessment.threats.svg").read_text(encoding="utf-8")
    dark = (run_dir / "appsec-assessment.threats-dark.svg").read_text(encoding="utf-8")
    assert overview.THEMES["dark"]["tile"] in dark and overview.THEMES["dark"]["tile"] not in svg
    listed = verdict[list_at:tally]
    titles = [title.replace("`", "") for title in re.findall(r"- \*\*(.+?)\*\*", listed)]
    shown = re.search(r"What an attacker can do: ([^\"]+)", verdict)[1].split("; ")
    assert [title for title in titles[: len(shown)]] == [re.sub(r" \((Critical|High)\)$", "", s) for s in shown]
    model = yaml.safe_load((run_dir / "threat-model.yaml").read_text(encoding="utf-8"))
    for threat in model["threats"]:
        if threat["risk"] == "Critical":
            assert f"](#f-{threat['t_id'][2:]})" in listed


def test_a_figure_that_fails_its_check_renders_as_a_table(run_dir, monkeypatch):
    _rate(run_dir, "Critical", "High")
    (run_dir / "appsec-assessment.threats.svg").write_text("prior run")
    monkeypatch.setattr(overview, "render", lambda *args: ("", ["forced geometry failure"]))
    section = _section(_compose(run_dir), "Verdict")
    assert "| What an attacker can do | Where | Weaknesses | First fix |" in section and "[F-" in section
    assert not (run_dir / "appsec-assessment.threats.svg").exists()


def test_a_check_of_the_whole_application_belongs_to_no_component_and_no_type(run_dir):
    _rate(run_dir, "Medium")
    path = run_dir / "threat-model.yaml"
    model = yaml.safe_load(path.read_text(encoding="utf-8"))
    last = model["threats"][-1]
    last.update(source="dependency-check", component="dependencies", cwe="CWE-1395", risk="High")
    last.update(effective_severity="High", component_id=None)
    path.write_text(yaml.safe_dump(model, sort_keys=False), encoding="utf-8")
    report = _compose(run_dir)
    svg = (run_dir / "appsec-assessment.threats.svg").read_text(encoding="utf-8")
    assert overview.WHOLE_SYSTEM in svg and "Exploit known flaws in dependencies" in svg
    assert "Packages that the application uses have published vulnerabilities." in _section(report, "Verdict")
    number = last["t_id"][2:]
    posture = _section(report, "Security Posture & Top Threats")
    assert re.search(rf"findings outside these types:\*\* .*\[F-{number}\]\(#f-{number}\)", posture)


def test_a_raised_danger_says_why_it_is_critical(run_dir):
    _rate(run_dir, "High")
    path = run_dir / "threat-model.yaml"
    model = yaml.safe_load(path.read_text(encoding="utf-8"))
    for threat in model["threats"]:
        threat.update(effective_severity="Critical", evidence_check="verified")
    path.write_text(yaml.safe_dump(model, sort_keys=False), encoding="utf-8")
    assert "raised to Critical, see " in _section(_compose(run_dir), "Verdict")
    _rate(run_dir, "Critical")
    assert "raised to Critical, see " not in _section(_compose(run_dir), "Verdict")


def test_without_critical_or_high_findings_there_is_no_overview(run_dir):
    _rate(run_dir, "Medium", "Low")
    assert "threat-overview" not in _compose(run_dir)
    assert not list(run_dir.glob("*threats*.svg"))


def test_the_top_threats_open_the_attack_walkthroughs(run_dir):
    report = _compose(run_dir)
    chapter = report.index("\n## 3. Attack Walkthroughs")
    assert chapter < report.index("\n### Security Posture & Top Threats") < report.index("\n## 4. ")
    assert report.count("\n### Security Posture & Top Threats") == 1
    contents = report[report.index("## Table of Contents") : report.index("\n## Management Summary")]
    entry = contents.index("[Security Posture & Top Threats](#security-posture--top-threats)")
    assert contents.index("(#3-attack-walkthroughs)") < entry < contents.index("[3.1 ")
    assert report.index("This chapter starts with the [Top Threats]", chapter) < report.index("\n### ", chapter)


def test_a_report_without_walkthroughs_keeps_the_top_threats_in_the_summary(run_dir):
    config = run_dir / ".skill-config.json"
    values = json.loads(config.read_text(encoding="utf-8")) if config.is_file() else {}
    config.write_text(json.dumps({**values, "skip_attack_walkthroughs": True}), encoding="utf-8")
    report = _compose(run_dir)
    assert "\n## 3. Attack Walkthroughs" not in report
    assert report.index("\n### Security Posture & Top Threats") < report.index("\n## 1. ")


def test_figure_1_opens_the_architecture_chapter(run_dir, monkeypatch):
    monkeypatch.setattr(compose, "_render_figure1_svg", lambda *args: "The detailed view.")
    report = _compose(run_dir)
    chapter = report[report.index("## 2. Architecture Diagrams") : report.index("### 2.1 System Context")]
    assert "**Figure 1 " in chapter and "The detailed view." in chapter
    assert "The detailed view." not in _section(report, "Security Posture & Top Threats")
