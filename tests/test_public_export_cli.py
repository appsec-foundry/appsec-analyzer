"""Saved assessment exports are model-free and enforce artifact boundaries."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
import yaml

from appsec_analyzer.exports import ExportError, export_assessment
from tests.test_public_assessment_operations import _state

ROOT = Path(__file__).resolve().parents[1]


def _bundle(tmp_path, *, markdown="# Saved assessment\n\nVerified findings.\n", extra=None):
    source = tmp_path / "assessment"
    files = {
        "appsec-assessment.yaml": (ROOT / "tests/fixtures/report-anatomy/quick-run/threat-model.yaml").read_bytes(),
        **({"appsec-assessment.md": markdown.encode()} if markdown is not None else {}),
        **(extra or {}),
    }
    _state(source, deliverables={name: hashlib.sha256(body).hexdigest() for name, body in files.items()})
    source.chmod(0o700)
    for name, body in files.items():
        (source / name).write_bytes(body)
    return source


def test_public_export_runs_without_provider_and_preserves_model(tmp_path):
    source = _bundle(tmp_path)
    before = {p.name: p.read_bytes() for p in source.iterdir()}
    output = tmp_path / "export"
    env = os.environ.copy()
    for key in ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN"):
        env.pop(key, None)
    env["APPSEC_CLAUDE_EXECUTABLE"] = "/nonexistent/claude"
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "appsec_analyzer.cli",
            "export",
            "--assessment",
            str(source),
            "--output",
            str(output),
            "--formats",
            "markdown",
            "yaml",
            "sarif",
            "threatdragon",
            "pentest-tasks",
        ],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    public = json.loads(result.stdout)
    assert public["model_calls"] == 0 and public["export_status"] == "complete"
    assert {p.name: p.read_bytes() for p in source.iterdir()} == before
    assert (output / "appsec-assessment.yaml").read_bytes() == before["appsec-assessment.yaml"]
    assert json.loads((output / "appsec-assessment.sarif.json").read_text())["version"] == "2.1.0"
    assert json.loads((output / "appsec-assessment.threatdragon.json").read_text())
    assert yaml.safe_load((output / "pentest-tasks.yaml").read_text())
    assert output.stat().st_mode & 0o777 == 0o700
    for name, digest in public["deliverables"].items():
        assert hashlib.sha256((output / name).read_bytes()).hexdigest() == digest
        assert (output / name).stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize(
    "defect", ["modified", "symlink", "hardlink", "fifo", "incomplete", "invalid-model", "public-directory"]
)
def test_export_rejects_untrusted_saved_state(tmp_path, defect):
    source = _bundle(tmp_path)
    path = source / "appsec-assessment.yaml"
    if defect == "modified":
        path.write_text("changed")
    elif defect in ("symlink", "hardlink"):
        external = tmp_path / "external"
        path.rename(external)
        if defect == "symlink":
            path.symlink_to(external)
        else:
            os.link(external, path)
    elif defect == "fifo":
        path.unlink()
        os.mkfifo(path)
    elif defect == "incomplete":
        state = source / ".assessment-state.json"
        body = json.loads(state.read_text())
        body["status"] = "running"
        state.write_text(json.dumps(body))
    elif defect == "invalid-model":
        path.write_text("meta: {}\n")
        state = source / ".assessment-state.json"
        body = json.loads(state.read_text())
        body["deliverables"][path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
        state.write_text(json.dumps(body))
    else:
        source.chmod(0o755)
    output = tmp_path / "export"
    with pytest.raises(ExportError):
        export_assessment(str(source), str(output), ("yaml",))
    assert not output.exists()


def test_yaml_export_verifies_a_large_optional_pdf(tmp_path):
    source = _bundle(tmp_path, extra={"appsec-assessment.pdf": bytes(33 * 1024 * 1024)})
    output = tmp_path / "yaml"
    result = export_assessment(str(source), str(output), ("yaml",))
    assert result["export_status"] == "complete"
    assert (output / "appsec-assessment.yaml").read_bytes() == (source / "appsec-assessment.yaml").read_bytes()
    with (source / "appsec-assessment.pdf").open("r+b") as pdf:
        pdf.write(b"changed")
    with pytest.raises(ExportError, match="hashes"):
        export_assessment(str(source), str(tmp_path / "second"), ("yaml",))


def test_export_of_a_result_without_markdown_keeps_yaml_formats(tmp_path):
    """REQ-014: a result saved with --no-markdown still exports YAML formats and says why documents cannot."""
    source = _bundle(tmp_path, markdown=None)
    for format_ in ("markdown", "html", "pdf"):
        with pytest.raises(ExportError, match="need the Markdown report"):
            export_assessment(str(source), str(tmp_path / format_), (format_,))
        assert not (tmp_path / format_).exists()
    result = export_assessment(str(source), str(tmp_path / "sarif"), ("yaml", "sarif"))
    assert result["export_status"] == "complete"
    assert set(result["deliverables"]) == {"appsec-assessment.yaml", "appsec-assessment.sarif.json"}


def _visible_text(root, role):
    return " ".join(root.find(f".//{{*}}text[@data-role='{role}']").itertext())


def test_svg_export_from_yaml(tmp_path):
    """REQ-014: both kinds are independent files, with no report conversion or model needed."""
    from tests.test_full_run_fixture import REPORT

    source = _bundle(tmp_path, markdown=None, extra={"appsec-assessment.yaml": REPORT.read_bytes()})
    output = tmp_path / "export"
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "appsec_analyzer",
            "export",
            "--assessment",
            str(source),
            "--output",
            str(output),
            "--formats",
            "svg",
            "yaml",
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    public = json.loads(result.stdout)
    assert public["model_calls"] == 0 and not public["warnings"]
    assert (output / "appsec-assessment.yaml").read_bytes() == REPORT.read_bytes()
    sys.path.insert(0, str(ROOT / "scripts"))
    from renderers._severity_rollup import register_threats as _register
    from shared._injection import is_injection as _is_injection

    model = yaml.safe_load(REPORT.read_bytes())
    traced = {f"diagrams/data-flow-F-{t['id'][2:]}.svg" for t in model["threats"] if t.get("mechanism_trace")}
    # Every injection finding in the register gets a data flow, traced or not (REQ-014).
    flows = traced | {f"diagrams/data-flow-F-{t['id'][2:]}.svg" for t in _register(model) if _is_injection(t)}
    # An abuse case's file name carries the findings of its steps, in step order, each once.
    named = {}
    for c in model["abuse_case_analysis"]["cases"]:
        ids = list(dict.fromkeys(s["finding_id"] for s in c["steps"] if s.get("finding_id")))
        named[f"diagrams/abuse-case-{'_'.join([c['id'], *ids])}.svg"] = ids
    cases = set(named)
    assert len(traced) == 10 and len(flows) == 23 and len(cases) == 14
    assert set(public["deliverables"]) == flows | cases | {"appsec-assessment.yaml"}
    assert public["abuse_case_findings"] == named
    assert "diagrams/abuse-case-AC-T-005_F-020_F-019.svg" in cases and "diagrams/abuse-case-AC-T-007.svg" in cases
    for name in flows | cases:
        path = output / name
        assert path.stat().st_mode & 0o777 == 0o600
        assert public["deliverables"][name] == hashlib.sha256(path.read_bytes()).hexdigest()
        root = ET.parse(path).getroot()
        assert root.tag == "{http://www.w3.org/2000/svg}svg"
        assert name.removesuffix(".svg").split("_")[0] == f"diagrams/{root.get('data-kind')}-{root.get('id')}"
        kind = "Data flow" if name in flows else "Abuse case"
        assert _visible_text(root, "kind") == f"{kind} · {root.get('id')}"
        caption = root.find("./{*}text[@data-role='caption']")
        assert 1 <= len(caption.findall("{*}tspan")) <= 2
        assert _visible_text(root, "caption") == root.findtext("{*}desc")
        ids = [node.get("id") for node in root.iter() if node.get("id")]
        assert len(set(ids)) == len(ids)
        steps = [node.get("id") for node in root.findall("./*[@data-step]")]
        edges = [(node.get("data-from"), node.get("data-to")) for node in root.findall("./*[@data-from]")]
        if name in flows and root.find("./*[@data-step='gap']") is not None:
            # An unestablished flow: the gap and the affected code, joined by no recorded edge.
            assert not edges and name not in traced
            assert steps[-2:] == [f"{root.get('id')}-gap", f"{root.get('id')}-sink"]
            assert root.find(".//*[@id='" + root.get("id") + "-control']").get("data-status") == "not-established"
            assert "not fully established" in _visible_text(root, "caption")
        elif name in flows:
            assert edges == list(zip(steps, steps[1:]))
        else:
            # A sequence diagram: every step is one arrow between parties, never an edge between steps.
            assert not edges
            assert len(root.findall("./*[@data-step]/*[@data-role='arrow']")) == len(steps)
            assert root.find("./*[@data-participant='Attacker']") is not None
    login = ET.parse(output / "diagrams" / "data-flow-F-007.svg")
    assert _visible_text(login, "heading") == "SQL injection in login query allows authentication bypass"
    assert _visible_text(login, "caption") == "The trace shows no safeguard for the JSON field “email” at login.ts:34."
    assert "unconfirmed" in _visible_text(ET.parse(output / "diagrams" / "data-flow-F-032.svg"), "caption")
    assert login.find(".//*[@id='F-007-input']").get("data-file") == "routes/login.ts"
    assert login.find(".//*[@id='F-007-sink']").get("data-line") == "34"
    assert login.find(".//*[@id='F-007-control']").get("data-status") == "absent-at-sink"
    assert login.find(".//*[@data-entry-point='POST /rest/user/login']") is not None
    assert "not tested against a running system" in "".join(login.getroot().itertext())
    case = ET.parse(output / "diagrams" / "abuse-case-AC-T-002_F-005_F-013.svg")
    assert case.getroot().get("data-verdict") == "fully_viable"
    assert case.find(".//*[@id='AC-T-002-step-1']").get("data-finding-id") == "F-005"
    assert case.find(".//*[@id='AC-T-002-step-2']").get("data-finding-id") == "F-013"
    assert _visible_text(case, "caption").startswith("Goal · Enumerate and exfiltrate other users' records")
    assert case.find(".//*[@data-role='goal']") is None
    assert "F-005 · Critical · Missing object ownership" in _visible_text(
        case.find(".//*[@data-step='step-1']"), "finding"
    )
    registration = "F-013 · Registration lets callers set their own role"
    assert _visible_text(case.find(".//*[@data-step='step-2']"), "finding").startswith("Works because: F-013 · ")
    assert _visible_text(case.find(".//*[@data-step='step-2']"), "finding").endswith(registration[8:])
    single = ET.parse(output / "diagrams" / "abuse-case-AC-B-002_F-013.svg")
    assert _visible_text(single, "caption") == registration
    assert single.find(".//*[@data-finding-id='F-013']") is not None
    assert single.find(".//*[@data-role='finding']") is None
    unresolved = ET.parse(output / "diagrams" / "abuse-case-AC-B-004.svg")
    assert "could not establish" in _visible_text(unresolved, "caption")
    assert unresolved.find(".//*[@data-finding-id]") is None


# The injection findings of the quick-run fixture; each gets a data flow, traced or not (REQ-014).
_QUICK_FLOWS = {f"diagrams/data-flow-F-{n}.svg" for n in ("001", "002", "003", "007", "013")}


def _svg_model():
    model = yaml.safe_load((ROOT / "tests/fixtures/report-anatomy/quick-run/threat-model.yaml").read_bytes())
    location = {"file": 'src/<tag a="b">&.ts', "line": 7}
    model["threats"][0]["mechanism_trace"] = {
        "input": location,
        "sink": location,
        "connection": "The value reaches the query. </text><script>alert(1)</script>",
        "control": {"status": "ineffective", "location": location, "explanation": "The check covers another input."},
    }
    return model


@pytest.mark.parametrize(
    "options, extensions",
    [
        ([], {"html", "yaml"}),
        (["--html"], {"html", "yaml"}),
        (["--svg"], {"html", "yaml", "svg"}),
        (["--svg", "--pdf"], {"html", "yaml", "svg", "pdf"}),
        (["--formats", "svg"], {"svg"}),
        (["--formats", "markdown", "yaml"], {"md", "yaml"}),
        (["--html", "--formats", "svg", "--svg", "--html"], {"html", "svg"}),
    ],
)
def test_export_format_selection(tmp_path, capsys, options, extensions):
    """REQ-014: additive switches apply to the selected formats, independent of argument order."""
    from appsec_analyzer import cli

    source = _bundle(tmp_path, extra={"appsec-assessment.yaml": yaml.safe_dump(_svg_model()).encode()})
    output = tmp_path / "export"
    status = cli.main(["export", "--assessment", str(source), "--output", str(output), *options])
    captured = capsys.readouterr()
    if "pdf" in extensions and not shutil.which("weasyprint"):
        assert status == 2 and "weasyprint is required" in captured.err
        assert not list(output.iterdir())
        return
    assert status == 0, captured.err
    public = json.loads(captured.out)
    expected = {f"appsec-assessment.{ext}" for ext in extensions if ext != "svg"}
    expected |= _QUICK_FLOWS if "svg" in extensions else set()
    assert public["model_calls"] == 0
    written = {str(p.relative_to(output)) for p in output.rglob("*") if p.is_file()}
    assert set(public["deliverables"]) == written == expected
    if "svg" in extensions:
        assert (output / "diagrams").stat().st_mode & 0o777 == 0o700
    else:
        assert not (output / "diagrams").exists()
    if "html" in extensions:
        assert "Saved assessment" in (output / "appsec-assessment.html").read_text()
    if "pdf" in extensions:
        assert (output / "appsec-assessment.pdf").read_bytes().startswith(b"%PDF")


def test_export_document_switches_without_markdown(tmp_path, capsys):
    from appsec_analyzer import cli

    source = _bundle(tmp_path, markdown=None, extra={"appsec-assessment.yaml": yaml.safe_dump(_svg_model()).encode()})
    output = tmp_path / "export"
    command = ["export", "--assessment", str(source), "--output", str(output)]
    for options in ([], ["--svg"], ["--formats", "yaml", "--html"], ["--formats", "yaml", "--pdf"]):
        assert cli.main([*command, *options]) == 2
        assert "need the Markdown report" in capsys.readouterr().err
        assert not output.exists()
    assert cli.main([*command, "--formats", "yaml", "--svg"]) == 0
    assert set(json.loads(capsys.readouterr().out)["deliverables"]) == {"appsec-assessment.yaml", *_QUICK_FLOWS}


def test_svg_export_separates_unchecked_steps_and_keeps_labels_inert(tmp_path):
    model = _svg_model()
    model["threats"][0]["affected_parameter"] = "value</text><script>"
    step = dict(
        step=1,
        outcome="No decision",
        verdict="inconclusive",
        finding_id=None,
        evidence=None,
        controls_found=[],
        unverified=False,
    )
    model["abuse_case_analysis"] = {
        "status": "completed",
        "reason": None,
        "catalog_evaluated": [],
        "cases": [
            dict(
                id="AC-T-101",
                title="../../Case <script>",
                source="technical",
                actor="User",
                goal="Read records",
                prerequisite="",
                combined_risk="Low",
                chain_verdict="inconclusive",
                verification_complete=False,
                unverified_steps=[2],
                matched_finding_ids=[],
                blocking_mitigation_ids=[],
                steps=[step, dict(step, step=2, unverified=True)],
            )
        ],
    }
    # A linked finding can supply the caption even if it has no trace of its own.
    model["threats"][1]["title"] = "Unescaped <script> & text (server.js:12)"
    cases = model["abuse_case_analysis"]["cases"]
    cases.append(
        dict(
            cases[0],
            id="AC-T-102",
            chain_verdict="fully_viable",
            verification_complete=True,
            unverified_steps=[],
            matched_finding_ids=["F-002"],
            steps=[dict(step, verdict="confirmed", finding_id="F-002", outcome="Records are accessible")],
        )
    )
    source = _bundle(tmp_path, extra={"appsec-assessment.yaml": yaml.safe_dump(model).encode()})
    output = tmp_path / "svg"
    before = export_assessment(str(source), str(tmp_path / "plain"), ("html",))
    after = export_assessment(str(source), str(output), ("html", "svg"))
    assert after["deliverables"]["appsec-assessment.html"] == before["deliverables"]["appsec-assessment.html"]
    assert set(before["deliverables"]) == {"appsec-assessment.html"}
    flow = ET.parse(output / "diagrams" / "data-flow-F-001.svg")
    assert flow.find(".//{*}script") is None
    assert "value</text><script>" in _visible_text(flow, "caption")
    assert flow.find(".//*[@data-step='input']").get("data-file") == 'src/<tag a="b">&.ts'
    assert "</text><script>" in "".join(flow.getroot().itertext())
    assert flow.find(".//*[@data-step='entry']") is None
    assert "not identified" in "".join(flow.getroot().itertext())
    case = ET.parse(output / "diagrams" / "abuse-case-AC-T-101.svg")
    assert _visible_text(case, "caption") == "Step 2 was not checked. The verdict is provisional."
    steps = case.findall("./*[@data-step]")
    assert [s.get("data-unverified") for s in steps] == ["false", "true"]
    assert "not decided" in "".join(steps[0].itertext())
    assert "not checked" in "".join(steps[1].itertext())
    assert "did not reach this step" in _visible_text(steps[1], "reason")
    assert case.find(".//{*}script") is None
    assert after["abuse_case_findings"] == {
        "diagrams/abuse-case-AC-T-101.svg": [],
        "diagrams/abuse-case-AC-T-102_F-002.svg": ["F-002"],
    }
    linked = ET.parse(output / "diagrams" / "abuse-case-AC-T-102_F-002.svg")
    assert linked.find(".//{*}script") is None
    assert _visible_text(linked, "caption") == "F-002 · Unescaped <script> & text"
    repeated = export_assessment(str(source), str(tmp_path / "repeat"), ("svg",))
    assert repeated["deliverables"] == {k: v for k, v in after["deliverables"].items() if k.endswith(".svg")}


def _diagram_parts():
    from appsec_analyzer.engine import initialize

    initialize()
    from exporters.export_svg import diagrams

    return diagrams


def test_svg_data_flow_shows_route_functions_code_and_fix():
    """REQ-014: a data flow explains itself from the entry route down to the fix."""
    diagrams = _diagram_parts()
    model = _svg_model()
    finding = model["threats"][0]
    read, check, sink = (dict(file="routes/search.ts", line=n) for n in (21, 22, 23))
    finding["mechanism_trace"] = {
        "input": read,
        "sink": sink,
        "connection": "req.query.q becomes criteria and reaches the SQL text.",
        "control": {"status": "ineffective", "location": check, "explanation": "Truncation is not escaping."},
    }
    finding["verification_context"] = {"variants": [{"request": {"inputs": [{"name": "q", "location": "query"}]}}]}
    # The value's recorded name supplies the variable the code passes it through.
    path = [read, check, sink]
    finding["input_source"] = dict(
        kind="outside", basis="review", reason="One caller", values=[_reviewed_value("criteria (req.query.q)", path)]
    )
    finding["cwe"] = "CWE-89"
    finding["source_lines"] = [
        dict(file="routes/search.ts", line=21, code="let criteria = req.query.q ?? ''", function="searchProducts"),
        dict(file="routes/search.ts", line=22, code="criteria = criteria.substring(0, 200)", function="searchProducts"),
        dict(
            file="routes/search.ts",
            line=23,
            code="query(`... '%${criteria}%'`) // vuln-code-snippet vuln-line",
            function="searchProducts",
        ),
    ]
    model["attack_surface"] = [
        {"entry_point": "GET /rest/other", "notes": "handler: routes/search.ts:2", "route_ids": ["R-001"]},
        {"entry_point": "GET /rest/products/search", "notes": "handler: routes/search.ts:19", "route_ids": ["R-002"]},
        {"entry_point": "GET /rest/later", "notes": "handler: routes/search.ts:40", "route_ids": ["R-003"]},
    ]
    model["mitigations"] = [
        {
            "id": "M-009",
            "title": "Use bound parameters",
            "priority": "P1",
            "threat_ids": [finding["id"]],
            "steps": ["Pass the term as a replacement."],
        },
    ]
    finding["mitigation_ids"] = ["M-009"]
    root = ET.fromstring(next(diagrams(model))[1])
    route = root.find(".//*[@data-entry-point]")
    assert route.get("data-entry-point") == "GET /rest/products/search"
    assert route.get("data-match") == "handler-location"
    assert "".join(route.find("./*[@data-role='route']").itertext()) == "/rest/products/search?q=…"
    assert root.find("./*[@data-role='trust-boundary']") is not None
    assert root.find("./*[@data-role='function']").get("data-function") == "searchProducts"
    assert [n.get("data-step") for n in root.findall("./*[@data-step]")] == ["entry", "input", "control", "sink"]
    assert root.find("./*[@id='F-001-control']").get("data-status") == "ineffective"
    code = root.find("./*[@id='F-001-sink']/*[@data-role='code']")
    assert "".join(code.itertext()) == "query(`... '%${criteria}%'`)"
    assert {n.text for n in root.findall(".//{*}tspan[@data-role='taint']")} == {"criteria", "q"}
    fix = root.find("./*[@id='F-001-sink']//*[@data-role='note']")
    assert _visible_text(fix, "note-heading") == "Fix · M-009 · P1"
    assert "Use bound parameters: Pass the term as a replacement." in _visible_text(fix, "explanation")
    assert "red underlined" in _visible_text(root, "legend")
    # The path passes only the lines drawn above: one line names it instead of repeating its steps.
    assert root.find("./*[@data-role='paths']") is None
    assert root.find("./*[@data-path='1']").get("data-safeguard")
    shown = _visible_text(root, "paths-shown")
    assert shown.startswith("Reviewed input path P1 · criteria (req.query.q) · ")
    assert shown.endswith("passes only the lines shown")
    assert "P1, P2" not in _visible_text(root, "legend")
    # A result without recorded lines still names every location.
    del finding["source_lines"]
    old = ET.fromstring(next(diagrams(model))[1])
    assert old.find(".//*[@data-role='code']") is None
    assert old.find("./*[@data-role='function']") is None
    assert old.find("./*[@id='F-001-sink']").get("data-line") == "23"
    assert "blue frame" not in _visible_text(old, "legend")


@pytest.mark.parametrize(
    "file, code, drawn",
    [
        ("a.ts", "query(sql) // vuln-code-snippet vuln-line", "query(sql)"),
        ("a.ts", "fetch('http://host/x') /* note */", "fetch('http://host/x')"),
        ("a.ts", "get(`//${host}`)", "get(`//${host}`)"),
        ("a.js", r"s.replace(/a\/\//g, '')", r"s.replace(/a\/\//g, '')"),
        ("a.java", "f(/* keep */ x);", "f(/* keep */ x);"),
        ("a.py", "run(cmd)  # noqa: S602", "run(cmd)"),
        ("a.py", "q = f'#{x} %s' % y", "q = f'#{x} %s' % y"),
        ("a.ts", "// only a comment", "// only a comment"),
        ("a.ts", "x = 'it\\'s // here'", "x = 'it\\'s // here'"),
        ("a.html", "<a href='x'> // text", "<a href='x'> // text"),
    ],
)
def test_svg_code_drops_the_comment_that_ends_a_line(file, code, drawn):
    """REQ-014: a comment after the code takes room in the diagram; string contents and other files stay."""
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
    from exporters.export_svg import _without_comment

    assert _without_comment(code, file) == drawn


def test_svg_abuse_case_draws_actions_between_parties_with_reasons_and_fixes():
    """REQ-014: an abuse case shows each step as an action between parties, why it is open and what breaks it."""
    diagrams = _diagram_parts()
    model = _svg_model()
    del model["threats"][0]["mechanism_trace"]
    finding = model["threats"][1]
    finding_id = "F-" + finding["id"][2:]
    base = dict(controls_found=[], unverified=False, evidence=None, finding_id=None)
    steps = [
        dict(
            base,
            step=1,
            outcome="Script runs",
            verdict="confirmed",
            finding_id=finding_id,
            evidence=dict(file="about.ts", line=120),
            action="Run script in the victim's browser",
            reason="Input reaches the trusted HTML.",
            **{"from": "Attacker", "to": "Victim browser"},
        ),
        dict(
            base,
            step=2,
            outcome="Token sent",
            verdict="inconclusive",
            action="Reuse the token",
            reason="Whether the server accepts a replayed token is not in the sources.",
            **{"from": "attacker", "to": "API server\x07"},
        ),
        dict(base, step=3, outcome="Unreached", verdict="inconclusive", unverified=True),
    ]
    model["mitigations"] = [
        {"id": "M-004", "title": "Stop trusting HTML", "priority": "P2", "threat_ids": [finding["id"]]}
    ]
    model["abuse_case_analysis"] = {
        "status": "completed",
        "reason": None,
        "catalog_evaluated": [],
        "cases": [
            dict(
                id="AC-T-201",
                title="Account takeover",
                source="technical",
                actor="Internet attacker",
                goal="Act as another user",
                prerequisite="",
                combined_risk="High",
                chain_verdict="inconclusive",
                verification_complete=False,
                unverified_steps=[3],
                matched_finding_ids=[finding_id],
                blocking_mitigation_ids=["M-004"],
                steps=steps,
            ),
        ],
    }
    name, body = [item for item in diagrams(model) if item[0].startswith("abuse-case")][0]
    root = ET.fromstring(body)
    assert [p.get("data-participant") for p in root.findall("./*[@data-participant]")] == [
        "Attacker",
        "Victim browser",
        "API server",
    ]
    one, two, three = root.findall("./*[@data-step]")
    assert _visible_text(one, "step") == "1 · Run script in the victim's browser"
    assert _visible_text(one, "action") == "Run script in the victim's browser"
    assert one.find(".//*[@data-role='reason-heading']") is None  # A confirmed step needs no reason.
    assert one.find("./*[@data-mitigation-id='M-004']") is not None
    assert _visible_text(two, "reason-heading") == "Why open"
    assert "replayed token" in _visible_text(two, "reason")
    assert "stroke-dasharray" in ET.tostring(two.find("./*[@data-role='arrow']")).decode()
    assert _visible_text(three, "step") == "3 · Unreached"
    assert "not checked" in "".join(three.itertext())
    assert "\x07" not in body.decode()
    assert "Steps 1 confirmed" not in _visible_text(root, "verdict")
    assert "Step 1 confirmed in the code · Step 2 not decided · Step 3 not checked" in _visible_text(root, "verdict")


def _reviewed_value(name, evidence, safeguard="unknown"):
    return dict(name=name, kind="outside", safeguard=safeguard, flow=f"Path for {name}", evidence=evidence)


@pytest.mark.parametrize(
    ("safeguard", "explanation"),
    [
        ("effective", "an effective safeguard"),
        ("ineffective", "does not protect"),
        ("absent", "no safeguard"),
        ("unknown", "could not determine"),
    ],
)
def test_svg_single_input_caption(safeguard, explanation):
    from appsec_analyzer.engine import initialize

    initialize()
    from exporters.export_svg import diagrams

    model = _svg_model()
    finding = model["threats"][0]
    del finding["mechanism_trace"]
    value = _reviewed_value("email", [dict(file="login.ts", line=4)], safeguard)
    finding["input_source"] = dict(kind="outside", basis="review", reason="One caller", values=[value])
    root = ET.fromstring(next(diagrams(model))[1])
    caption = _visible_text(root, "caption")
    assert "P1" in caption and "email" in caption and explanation in caption
    assert root.find(".//*[@data-step='sink']") is None


def test_svg_reviewed_paths(tmp_path):
    """Two callers can fork, join, share another segment and retain distinct verdicts."""
    model = _svg_model()
    finding = model["threats"][0]
    del finding["mechanism_trace"]
    first, left, right, extra, join, end = [dict(file="app.py", line=n) for n in (30, 2, 15, 11, 6, 9)]
    finding["input_source"] = dict(
        kind="outside",
        reason="Two reviewed callers",
        basis="review",
        values=[
            _reviewed_value("login", [first, left, join, end], "effective"),
            _reviewed_value('import <script> & "x"', [first, right, extra, join, end], "absent"),
        ],
    )
    source = _bundle(tmp_path, markdown=None, extra={"appsec-assessment.yaml": yaml.safe_dump(model).encode()})
    output = tmp_path / "paths"
    result = export_assessment(str(source), str(output), ("svg",))
    assert set(result["deliverables"]) == _QUICK_FLOWS
    assert result["model_calls"] == 0
    root = ET.parse(output / "diagrams" / "data-flow-F-001.svg").getroot()
    assert "P1–P2" in _visible_text(root, "caption")
    paths = root.findall("./*[@data-path]")
    assert [p.get("data-safeguard") for p in paths] == ["effective", "absent"]
    assert paths[1].get("data-name") == 'import <script> & "x"'
    assert root.find(".//{*}script") is None
    nodes = {n.get("id"): n for n in root.findall("./*[@data-step]")}
    assert len(nodes) == 6
    one, two = (p.get("data-steps").split() for p in paths)
    assert one[0] == two[0] and one[-2:] == two[-2:]
    assert [nodes[k].get("data-line") for k in one] == ["30", "2", "6", "9"]
    assert [nodes[k].get("data-line") for k in two] == ["30", "15", "11", "6", "9"]
    edges = root.findall("./*[@data-from]")
    assert len(edges) == 6
    for path, sequence in zip(paths, [one, two]):
        assert [
            (e.get("data-from"), e.get("data-to")) for e in edges if path.get("id") in e.get("data-paths").split()
        ] == list(zip(sequence, sequence[1:]))
    assert nodes[one[1]].find("{*}circle").get("cx") != nodes[two[1]].find("{*}circle").get("cx")
    assert export_assessment(str(source), str(tmp_path / "again"), ("svg",))["deliverables"] == result["deliverables"]


def test_svg_path_boundaries():
    from appsec_analyzer.engine import initialize

    initialize()
    from exporters.export_svg import diagrams

    model = _svg_model()
    model["meta"]["schema_version"] = 2
    finding = model["threats"][0]
    a = dict(file="service.py", line=10, repository_id="repo-" + "1" * 16, sha256="a" * 64)
    b = dict(a, repository_id="repo-" + "2" * 16)
    source = finding["input_source"] = dict(
        kind="outside",
        basis="review",
        reason="Cross-repository callers",
        values=[
            _reviewed_value("repeat", [a, b, a]),
            _reviewed_value("incomplete", [a, dict(b, file="../outside"), b]),
            _reviewed_value("unqualified", [dict(file="service.py", line=10)]),
            _reviewed_value("empty", []),
        ],
    )
    root = ET.fromstring(next(diagrams(model))[1])
    assert root.find("./*[@id='F-001-sink']") is not None
    nodes = {n.get("id"): n for n in root.findall("./*[@data-step]")}
    repeat, incomplete, unqualified, empty = [p.get("data-steps").split() for p in root.findall("./*[@data-path]")]
    assert len(set(repeat)) == 3
    assert [nodes[k].get("data-repository-id") for k in repeat] == [
        a["repository_id"],
        b["repository_id"],
        a["repository_id"],
    ]
    assert all(nodes[k].get("data-gap") == "true" for k in (incomplete[1], unqualified[0], empty[0]))
    assert b"../outside" not in ET.tostring(root)
    assert [(e.get("data-from"), e.get("data-to")) for e in root.findall("./*[@data-from]")] == [
        ("F-001-input", "F-001-sink"),
        *zip(repeat, repeat[1:]),
    ]
    del finding["mechanism_trace"]

    def unestablished():
        """No path is built: the injection finding keeps only its gap and affected code."""
        name, body = next(diagrams(model))
        root = ET.fromstring(body)
        return (
            name == "data-flow-F-001.svg"
            and root.find("./*[@data-path]") is None
            and bool(root.find("./*[@data-step='gap']") is not None)
        )

    source["basis"] = "scanner"
    assert unestablished()
    source["basis"] = "review"
    finding["evidence_review_contradicted"] = {"reason": "The review contradicted this finding."}
    # REQ-040: a finding the evidence review contradicted gets no diagram.
    assert not any(name == "data-flow-F-001.svg" for name, _ in diagrams(model))
    del finding["evidence_review_contradicted"]
    source["values"] = [_reviewed_value("bad", [None, dict(a, line=True), dict(a, file="https://invalid")])]
    assert unestablished()
    source["values"] = [_reviewed_value("oversized", [a] * 2049)]
    with pytest.raises(ValueError, match="too many reviewed inputs"):
        list(diagrams(model))


def test_svg_export_rejects_collisions(tmp_path):
    extra = {
        "appsec-assessment.yaml": yaml.safe_dump(_svg_model()).encode(),
        "data-flow-F-001.svg": b'<svg xmlns="http://www.w3.org/2000/svg"/>',
    }
    source = _bundle(tmp_path, extra=extra)
    output = tmp_path / "export"
    with pytest.raises(ExportError, match="ambiguous SVG"):
        export_assessment(str(source), str(output), ("markdown", "svg"))
    assert not list(output.iterdir())


def test_svg_export_without_diagrams(tmp_path):
    """Findings of other classes without a trace get no data flow; the export says there is nothing to draw."""
    model = yaml.safe_load((ROOT / "tests/fixtures/report-anatomy/quick-run/threat-model.yaml").read_bytes())
    model["threats"] = [t for t in model["threats"] if t["cwe"] not in ("CWE-78", "CWE-89", "CWE-918")]
    source = _bundle(tmp_path, extra={"appsec-assessment.yaml": yaml.safe_dump(model).encode()})
    public = export_assessment(str(source), str(tmp_path / "svg"), ("svg",))
    assert public["deliverables"] == {} and "abuse_case_findings" not in public
    assert public["warnings"] == ["No injection findings, traced data flows or recorded abuse cases to export as SVG."]


def test_svg_injection_flow_without_trace_marks_the_gaps():
    """REQ-014: an injection finding without trace or cited paths shows the affected code and never bridges the gap."""
    from appsec_analyzer.engine import initialize

    initialize()
    from exporters.export_svg import diagrams

    model = _svg_model()  # T-001 carries a trace
    finding = model["threats"][1]  # T-002, CWE-78, no trace and no reviewed paths
    finding["input_source"] = {"kind": "unknown", "reason": "The caller of runReport could not be read."}
    finding["source_lines"] = [
        {"file": "server.js", "line": 23, "code": "exec(`report ${name}`)", "function": "runReport"}
    ]
    flows = dict(diagrams(model))
    root = ET.fromstring(flows["data-flow-F-002.svg"])
    assert _visible_text(root, "caption") == (
        "The flow to server.js:23 is not fully established; the steps the review could not show are marked."
    )
    assert [n.get("id") for n in root.findall("./*[@data-step]")][-2:] == ["F-002-gap", "F-002-sink"]
    gap = root.find("./*[@id='F-002-gap']")
    assert gap.get("data-status") == "not-established"
    assert "caller of runReport could not be read" in "".join(gap.itertext())
    sink = root.find("./*[@id='F-002-sink']")
    assert (sink.get("data-file"), sink.get("data-line")) == ("server.js", "23")
    assert "exec(`report ${name}`)" in _visible_text(sink, "code")
    assert "AFFECTED CODE · CWE-78" in _visible_text(sink, "step")
    assert root.find(".//*[@id='F-002-control']").get("data-status") == "not-established"
    # Only dashed gap markers stand between the entry and the affected code, never a recorded edge.
    assert not root.findall("./*[@data-from]")
    assert root.findall("./*[@data-role='gap-connection']")
    assert all(p.get("stroke-dasharray") for g in root.findall("./*[@data-role='gap-connection']") for p in g[:1])
    assert "not established by the review" in _visible_text(root, "legend")

    # A non-injection finding without a trace, and a refuted injection finding, get no data flow.
    assert "data-flow-F-004.svg" not in flows
    model["threats"][1]["evidence_check"] = model["threats"][1]["evidence_basis"] = "refuted"
    assert "data-flow-F-002.svg" not in dict(diagrams(model))
    # A trace keeps its diagram as before.
    assert "F-001-gap" not in flows["data-flow-F-001.svg"].decode()


def test_svg_abuse_case_names_carry_their_findings():
    """REQ-014: the case ID, then each distinct finding of its steps in step order; long lists are counted."""
    from appsec_analyzer.engine import initialize

    initialize()
    from exporters.export_svg import abuse_case_findings, case_file_name

    steps = [{"finding_id": f} for f in ("F-020", None, "F-019", "F-020")]
    assert case_file_name({"id": "AC-T-005", "steps": steps}) == "abuse-case-AC-T-005_F-020_F-019.svg"
    assert case_file_name({"id": "AC-B-004", "steps": [{"finding_id": None}]}) == "abuse-case-AC-B-004.svg"
    many = {"id": "AC-T-001", "steps": [{"finding_id": f"F-{n:03d}"} for n in range(1, 60)]}
    name = case_file_name(many)
    assert len(name) <= 199 and name.endswith("-more.svg")
    kept = name.removesuffix(".svg").split("_")
    assert kept[0] == "abuse-case-AC-T-001" and kept[1:-1] == [f"F-{n:03d}" for n in range(1, len(kept) - 1)]
    assert kept[-1] == f"and-{59 - (len(kept) - 2)}-more"
    findings = abuse_case_findings({"abuse_case_analysis": {"cases": [many]}})
    assert findings == {name: [f"F-{n:03d}" for n in range(1, 60)]}


def test_export_preserves_existing_destination(tmp_path):
    source = _bundle(tmp_path)
    output = tmp_path / "export"
    output.mkdir()
    (output / "sentinel").write_text("owned by someone else")
    with pytest.raises(ExportError, match="already exists"):
        export_assessment(str(source), str(output), ("yaml",))
    assert [p.name for p in output.iterdir()] == ["sentinel"]


def test_export_secret_rejection_does_not_disclose_input(tmp_path):
    marker = "AKIA" + "A" * 16
    source = _bundle(tmp_path, markdown=f"# Saved report\n\n{marker}\n")
    output = tmp_path / "export"
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "appsec_analyzer.cli",
            "export",
            "--assessment",
            str(source),
            "--output",
            str(output),
            "--formats",
            "yaml",
        ],
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert result.returncode == 2 and "unmasked secret" in result.stderr
    assert marker not in result.stdout + result.stderr
    assert not output.exists()


@pytest.mark.parametrize(
    "markdown",
    [
        "![outside](../outside.svg)",
        "- item\n\n  ![outside](../outside.svg)",
        "![remote](https://example.invalid/private.png)",
        '<img src="file:///etc/passwd">',
        '<div style="background: url(https://example.invalid/x)">x</div>',
        "<script>alert(1)</script>",
        '<wbr onclick="alert(1)">',
        "[bad](javascript:alert%281%29)",
    ],
)
def test_document_export_rejects_external_resources_before_embedding(tmp_path, monkeypatch, markdown):
    """Decision RE-1: the check reads the converter's own tokens and refuses before any converter runs."""
    from appsec_analyzer import exports

    source = _bundle(tmp_path, markdown=markdown)
    calls = []
    monkeypatch.setattr(exports, "_run", lambda arguments, work: calls.append(arguments))
    output = tmp_path / "export"
    with pytest.raises(ExportError):
        export_assessment(str(source), str(output), ("html",))
    assert calls == []
    assert not list(output.glob("*.html"))


@pytest.mark.parametrize(
    "svg",
    [
        b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>',
        b'<svg xmlns="http://www.w3.org/2000/svg"><use href="file:///etc/passwd"/></svg>',
        b'<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>',
    ],
)
def test_export_rejects_active_svg(tmp_path, svg):
    source = _bundle(tmp_path, extra={"figure.svg": svg})
    with pytest.raises(ExportError):
        export_assessment(str(source), str(tmp_path / "export"), ("markdown",))


@pytest.mark.parametrize("format_", ["html", "pdf"])
def test_document_export_with_recorded_svg(tmp_path, format_):
    if format_ == "pdf" and not shutil.which("weasyprint"):
        pytest.skip("WeasyPrint is not installed")
    svg = b'<svg xmlns="http://www.w3.org/2000/svg" width="200" height="100"><text x="10" y="20">Saved diagram</text></svg>'
    source = _bundle(tmp_path, markdown="# Saved assessment\n\n![Figure](figure.svg)\n", extra={"figure.svg": svg})
    output = tmp_path / "export"
    public = export_assessment(str(source), str(output), (format_,))
    body = (output / ("appsec-assessment." + format_)).read_bytes()
    assert public["model_calls"] == 0
    assert body.startswith(b"%PDF") if format_ == "pdf" else b"data:image/svg+xml" in body


# Report text that looks like an image, from findings of different technologies.
_IMAGE_EXAMPLES = (
    "Inline `![logo](docs/logo.png)` and `![x](javascript:alert(1))`.\n\n"
    '```html\n<iframe src="javascript:alert(`xss`)"></iframe>\n<script src="/vendor/app.min.js"></script>\n```\n\n'
    "```diff\n-![outside](../outside.svg)\n+![remote](https://example.invalid/x.png)\n```\n\n"
    '<table><tr><td>&lt;img src="@Model.Photo" srcset="/a.png 2x"&gt;</td></tr></table>\n'
)


@pytest.mark.parametrize("format_", ["html", "pdf"])
def test_document_export_keeps_image_examples_as_text(tmp_path, format_):
    """REQ-014: code and attack examples that name an image are text; only the report's own image is embedded."""
    if format_ == "pdf" and not shutil.which("weasyprint"):
        pytest.skip("WeasyPrint is not installed")
    svg = b'<svg xmlns="http://www.w3.org/2000/svg" width="200" height="100"><text x="10" y="20">Saved</text></svg>'
    markdown = f"# Saved assessment\n\n![Figure](figure.svg)\n\n{_IMAGE_EXAMPLES}"
    source = _bundle(tmp_path, markdown=markdown, extra={"figure.svg": svg})
    output = tmp_path / "export"
    assert export_assessment(str(source), str(output), (format_,))["export_status"] == "complete"
    body = (output / ("appsec-assessment." + format_)).read_bytes()
    if format_ == "pdf":
        assert body.startswith(b"%PDF")
        return
    page = body.decode("utf-8")
    assert page.count("data:image/svg+xml") == 1
    for example in ("![logo](docs/logo.png)", "![outside](../outside.svg)", '&lt;img src="@Model.Photo"'):
        assert example in page


def test_document_export_accepts_the_paged_architecture_diagram(tmp_path):
    """REQ-014: a large application's detail diagram has SVG views, which the export check must know."""
    from renderers.figure1_detail import _assemble, _text_page

    page = _text_page("Saved", [({}, "Saved view", None)])
    svg = _assemble([page, page]).encode()
    assert b"<view " in svg
    source = _bundle(
        tmp_path,
        markdown="# Saved assessment\n\n[Detailed architecture diagram](appsec-assessment.figure1-detail.svg)\n",
        extra={"appsec-assessment.figure1-detail.svg": svg},
    )
    public = export_assessment(str(source), str(tmp_path / "export"), ("html",))
    assert public["export_status"] == "complete"


def test_export_rechecks_source_after_conversion(tmp_path, monkeypatch):
    from appsec_analyzer import exports

    source = _bundle(tmp_path)
    real_run = exports._run

    def change_after_conversion(arguments, work):
        real_run(arguments, work)
        (source / "appsec-assessment.md").write_text("concurrent change")

    monkeypatch.setattr(exports, "_run", change_after_conversion)
    output = tmp_path / "export"
    with pytest.raises(ExportError, match="changed during export"):
        export_assessment(str(source), str(output), ("sarif",))
    assert not list(output.glob("*.json"))


def test_export_rejects_git_destination_and_missing_document_tool(tmp_path, monkeypatch):
    source = _bundle(tmp_path)
    checkout = tmp_path / "repo"
    subprocess.run(["git", "init", "-q", str(checkout)], check=True)
    with pytest.raises(ExportError, match="outside Git"):
        export_assessment(str(source), str(checkout / "export"), ("yaml",))
    monkeypatch.setattr(shutil, "which", lambda _: None)
    with pytest.raises(ExportError, match="weasyprint is required"):
        export_assessment(str(source), str(tmp_path / "export"), ("pdf",))
    # Decision RE-1: the HTML export needs no program.
    public = export_assessment(str(source), str(tmp_path / "export-html"), ("html",))
    assert public["export_status"] == "complete"


def test_current_composed_report_exports_to_html(tmp_path):
    from tests.test_report_anatomy import DETERMINISTIC_FRAGMENTS, QUICK_RUN, _render

    markdown = _render(QUICK_RUN, tmp_path, DETERMINISTIC_FRAGMENTS)
    images = {p.name: p.read_bytes() for p in (tmp_path / QUICK_RUN.name).glob("*.svg")}
    source = _bundle(tmp_path, markdown=markdown, extra=images)
    output = tmp_path / "export"
    public = export_assessment(str(source), str(output), ("html",))
    assert public["export_status"] == "complete"
    assert (output / "appsec-assessment.html").stat().st_size > 1000


def test_html_export_draws_diagrams_and_names_only_those_left_as_text(tmp_path):
    """REQ-014: the HTML export draws Mermaid diagrams without the Mermaid CLI or a browser."""
    markdown = (
        "# Saved assessment\n\n```mermaid\nsequenceDiagram\n    A->>B: hello\n```\n\n"
        "```mermaid\ngantt\n    title Plan\n```\n"
    )
    source = _bundle(tmp_path, markdown=markdown)
    output = tmp_path / "export"
    public = export_assessment(str(source), str(output), ("html",))
    html = (output / "appsec-assessment.html").read_text(encoding="utf-8")
    assert html.count('<pre class="mermaid"') == 1 and "<script" not in html.lower()
    assert [w for w in public["warnings"] if "Mermaid" in w] == [
        "The HTML export shows 1 Mermaid diagram(s) as text; the built-in renderer cannot draw them."
    ]


def test_converter_timeout_terminates_process(tmp_path, monkeypatch):
    from appsec_analyzer import exports

    real_popen = subprocess.Popen
    children = []

    class ShortDeadlineProcess(real_popen):
        def wait(self, timeout=None):
            return super().wait(timeout=0.05 if timeout is not None else None)

    def spawn(*args, **kwargs):
        child = ShortDeadlineProcess(*args, **kwargs)
        children.append(child)
        return child

    monkeypatch.setattr(subprocess, "Popen", spawn)
    with pytest.raises(ExportError, match="time limit"):
        exports._run([sys.executable, "-c", "import time; time.sleep(60)"], tmp_path)
    assert children[0].poll() is not None and children[0].returncode != 0


@pytest.mark.skipif(not hasattr(os, "getuid"), reason="POSIX permissions")
def test_export_accepts_a_parent_writable_only_by_the_users_private_group(tmp_path, monkeypatch):
    import grp
    import pwd
    from types import SimpleNamespace

    parent = tmp_path / "home"
    parent.mkdir(mode=0o700)
    if parent.lstat().st_gid != os.getgid():
        pytest.skip("temporary directory does not carry the primary group")
    source = _bundle(parent)
    parent.chmod(0o775)
    monkeypatch.setattr(grp, "getgrgid", lambda _gid: SimpleNamespace(gr_mem=[]))
    monkeypatch.setattr(pwd, "getpwall", lambda: [])
    output = parent / "export"
    export_assessment(str(source), str(output), ("yaml",))
    assert output.stat().st_mode & 0o777 == 0o700
    monkeypatch.setattr(grp, "getgrgid", lambda _gid: SimpleNamespace(gr_mem=["someone-else"]))
    with pytest.raises(ExportError, match="writable by other users"):
        export_assessment(str(source), str(parent / "second"), ("yaml",))
    assert not (parent / "second").exists()


def test_export_names_a_missing_or_empty_assessment_directory(tmp_path):
    with pytest.raises(ExportError, match="does not exist"):
        export_assessment(str(tmp_path / "missing"), str(tmp_path / "export-a"), ("sarif",))
    empty = tmp_path / "empty"
    empty.mkdir(mode=0o700)
    with pytest.raises(ExportError, match="no assessment was found"):
        export_assessment(str(empty), str(tmp_path / "export-b"), ("sarif",))
