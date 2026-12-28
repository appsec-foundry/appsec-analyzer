"""Tests for scripts/renderers/summarize_threat_model.py.

Drives the module via its public API plus CLI smoke tests. Fixtures write
minimal ``threat-model.yaml`` files to a tmp OUTPUT_DIR so each test
exercises the extraction + rendering contract in isolation.
"""

from __future__ import annotations

import importlib.util
import json
import re
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).parent.parent
SCRIPT_PATH = REPO_ROOT / "scripts" / "renderers/summarize_threat_model.py"


def _load_module():
    if "renderers.summarize_threat_model" in sys.modules:
        return sys.modules["renderers.summarize_threat_model"]
    spec = importlib.util.spec_from_file_location("renderers.summarize_threat_model", SCRIPT_PATH)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["renderers.summarize_threat_model"] = mod
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    # Attach it to its package like a normal import, so a later dotted monkeypatch target still resolves.
    try:
        importlib.import_module("renderers").summarize_threat_model = mod
    except ModuleNotFoundError:  # scripts/ is not on the path; nothing can resolve the dotted name then
        pass
    return mod


stm = _load_module()


def _write_model(output_dir: Path, body: str) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    path = output_dir / "threat-model.yaml"
    path.write_text(textwrap.dedent(body), encoding="utf-8")
    return path


SAMPLE = """\
    meta:
      schema_version: 1
      plugin_version: "0.4.0-beta"
      generated: "2026-04-19T13:06:37Z"
      mode: full
      assessment_depth: standard
      model: "claude-sonnet-4-6"
      git:
        commit_sha: "cb6fb8a83458fe3c63dd03c80f46ceda0438dc1f"
        branch: master
    project:
      name: "Demo App"
      version: "1.2.3"
    components:
      - id: C-01
        name: API
      - id: C-02
        name: Auth
    threats:
      - t_id: T-001
        component: API
        severity: Critical
        title: "SQLi in search"
        vektor: "Internet Anon"
      - t_id: T-002
        component: Auth
        severity: High
        title: "Weak JWT"
      - t_id: T-003
        component: API
        risk: Critical
        title: "Hardcoded key"
      - t_id: T-004
        component: API
        severity: Medium
        title: "Verbose errors"
    mitigations:
      - id: M-001
      - id: M-002
    security_controls:
      - id: SC-01
"""


# ---------------------------------------------------------------------------
# Summary extraction
# ---------------------------------------------------------------------------


def test_severity_counts_and_totals(tmp_path):
    import yaml

    _write_model(tmp_path, SAMPLE)
    data = yaml.safe_load((tmp_path / "threat-model.yaml").read_text())
    summary = stm.build_summary(data, tmp_path)

    assert summary["severity_counts"]["Critical"] == 2  # severity + risk fallback
    assert summary["severity_counts"]["High"] == 1
    assert summary["severity_counts"]["Medium"] == 1
    assert summary["totals"] == {
        "threats": 4,
        "components": 2,
        "mitigations": 2,
        "controls": 1,
    }


def test_severity_ignores_effective_severity(tmp_path):
    import yaml

    # `effective_severity` carries abuse-chain elevation and drives §9 and the
    # mitigation ranking, NOT the finding inventory: §8 buckets on `risk`.
    # Ranking the overview by it reported 27 Critical against 15 in the register
    # on a 2026-07 juice-shop run, and promoted a Medium CI/CD finding into
    # "Top Critical".
    body = """\
        meta: {project: {name: Demo}}
        threats:
          - {t_id: T-001, effective_severity: Critical, risk: High, title: chain elevated}
          - {t_id: T-002, risk: Medium, title: risk only}
    """
    _write_model(tmp_path, body)
    data = yaml.safe_load((tmp_path / "threat-model.yaml").read_text())
    summary = stm.build_summary(data, tmp_path)
    assert summary["severity_counts"]["Critical"] == 0
    assert summary["severity_counts"]["High"] == 1
    assert summary["severity_counts"]["Medium"] == 1
    assert summary["criticals"] == []


def test_findings_are_cited_by_report_id(tmp_path):
    import yaml

    # The report labels findings F-NNN; the yaml T-NNN survives only as a hidden
    # anchor, and the visible T- family in the report is AC-T-NNN (abuse cases).
    _write_model(tmp_path, SAMPLE)
    data = yaml.safe_load((tmp_path / "threat-model.yaml").read_text())
    summary = stm.build_summary(data, tmp_path)
    assert [t["id"] for t in summary["criticals"]] == ["F-001", "F-003"]
    out = stm.render_text(summary, None, show_all=True)
    assert "F-001" in out
    assert "T-001" not in out


def test_histogram_low_row_reads_na_under_the_default_register_floor(tmp_path):
    """The floor kept Low out of `threats[]`, so a `0` row would claim a
    measurement. The report's Risk-distribution line says `n/a`; so does this."""
    import yaml

    _write_model(tmp_path, SAMPLE)
    data = yaml.safe_load((tmp_path / "threat-model.yaml").read_text())
    data["meta"]["register_severity_floor"] = "medium"
    out = stm.render_text(stm.build_summary(data, tmp_path), None, show_all=False)
    assert re.search(r"^  Low\s+n/a\s*$", out, re.MULTILINE)

    data["meta"]["register_severity_floor"] = "low"
    out = stm.render_text(stm.build_summary(data, tmp_path), None, show_all=False)
    assert re.search(r"^  Low\s+\d", out, re.MULTILINE)


def test_worst_case_prefers_the_persisted_verdict(tmp_path):
    import yaml

    # The verdict's bullets are the report's real worst case: business-language
    # outcomes with their supporting findings. `critical_findings[]` is only the
    # fallback — its `summary` is routinely a verbatim copy of the threat title,
    # so it degrades to "the lowest-numbered Criticals".
    body = """\
        meta: {project: {name: Demo}}
        threats:
          - {t_id: T-001, risk: Critical, component: auth, title: secret, cwe: CWE-798}
        mitigations:
          - {id: M-001, priority: P1}
        critical_findings:
          - {threat_id: T-001, summary: secret, mitigation_id: M-001}
        verdict:
          severity: red
          opening: The service is not safe to expose; anyone can reach admin data today.
          bullets:
            - title: Full admin takeover
              body: Anyone can sign in as an administrator without a password.
              findings: [F-001]
              verified_attack_path: true
          closing: Fix the credential handling before the next release.
    """
    _write_model(tmp_path, body)
    data = yaml.safe_load((tmp_path / "threat-model.yaml").read_text())
    summary = stm.build_summary(data, tmp_path)
    out = stm.render_text(summary, None, show_all=False)

    assert "Verdict    🔴 critical security concerns" in out
    assert "anyone can reach admin data today" in out
    assert "Fix the credential handling" in out
    # The shared worst-case table: ✓, the scenario sentence, then the finding's CWE and the finding.
    assert "\n  ✓  Anyone can sign in as an administrator without a password. (CWE-798 → F-001)\n" in out
    # The outcome title repeats the sentence and appears only without one.
    assert "Full admin takeover" not in out
    assert stm.WORST_CASE_LEGEND in out
    # The scenario sentence survives; the weak fallback must not also render.
    assert "Anyone can sign in as an administrator" in out
    assert "→ M-001 (P1)" not in out


def test_verdict_block_omitted_when_model_has_none(tmp_path):
    import yaml

    # Models composed before the field existed carry no verdict. Omit the block
    # rather than reconstructing one from the numbers.
    _write_model(tmp_path, SAMPLE)
    data = yaml.safe_load((tmp_path / "threat-model.yaml").read_text())
    summary = stm.build_summary(data, tmp_path)
    assert summary["verdict"] is None
    assert "Verdict" not in stm.render_text(summary, None, show_all=False)


def test_worst_case_from_curated_critical_findings(tmp_path):
    import yaml

    body = """\
        meta: {project: {name: Demo}}
        threats:
          - {t_id: T-001, risk: Critical, component: auth, title: secret}
          - {t_id: T-002, risk: High, component: api, title: sqli}
        mitigations:
          - {id: M-001, priority: P1}
          - {id: M-002, priority: P2}
        critical_findings:
          - {threat_id: T-002, summary: attacker dumps users table, mitigation_id: M-002}
          - {threat_id: T-001, summary: full account takeover, mitigation_id: M-001}
          - {threat_id: T-404, summary: gone, mitigation_id: M-000}
    """
    _write_model(tmp_path, body)
    data = yaml.safe_load((tmp_path / "threat-model.yaml").read_text())
    summary = stm.build_summary(data, tmp_path)
    wc = summary["worst_case"]
    # unresolved threat dropped; Critical before High; cited by report id
    assert [w["id"] for w in wc] == ["F-001", "F-002"]
    assert wc[0]["summary"] == "full account takeover"  # verbatim
    assert wc[0]["mitigation_id"] == "M-001" and wc[0]["priority"] == "P1"

    out = stm.render_text(summary, None, show_all=False)
    assert "Worst case if nothing changes" in out
    assert "full account takeover" in out
    assert "→ M-001 (P1)" in out


def test_worst_case_falls_back_to_top_severity(tmp_path):
    import yaml

    # no critical_findings -> degrade to top Critical/High threats
    _write_model(tmp_path, SAMPLE)
    data = yaml.safe_load((tmp_path / "threat-model.yaml").read_text())
    summary = stm.build_summary(data, tmp_path)
    wc = summary["worst_case"]
    assert all(w["severity"] in ("Critical", "High") for w in wc)
    assert all(w["mitigation_id"] == "" for w in wc)  # no curated mitigation link
    assert "T-004" not in {w["id"] for w in wc}  # the Medium finding


def test_backlog_and_coverage(tmp_path):
    import yaml

    body = """\
        meta: {project: {name: Demo}}
        threats:
          - {t_id: T-001, risk: Critical, mitigation_ids: [M-001]}
          - {t_id: T-002, risk: High, mitigation_ids: [M-002]}
          - {t_id: T-003, risk: Medium}
        mitigations:
          - {id: M-001, priority: P1}
          - {id: M-002, priority: P2}
          - {id: M-003, priority: P2}
          - {id: M-004}
    """
    _write_model(tmp_path, body)
    data = yaml.safe_load((tmp_path / "threat-model.yaml").read_text())
    summary = stm.build_summary(data, tmp_path)
    assert summary["backlog"] == {"P1": 1, "P2": 2, "P3": 0}
    # two of three findings carry mitigation_ids
    assert summary["coverage"] == {"with_mitigation": 2, "uncovered": 1}

    out = stm.render_text(summary, None, show_all=False)
    # The priority bands count mitigations and say so; no unitless "Backlog" line.
    assert "Mitigations 4 · 1 fix first (P1) · 2 P2" in out and "Backlog" not in out
    assert "Coverage   2/3 findings have a mitigation · 1 without" in out


def test_control_posture_summary(tmp_path):
    import yaml

    body = """\
        meta: {project: {name: Demo}}
        threats:
          - {t_id: T-001, risk: High}
        security_controls:
          - {domain: Authorization, control: RBAC, effectiveness: Missing}
          - {domain: Crypto, control: TLS, effectiveness: Adequate}
          - {domain: Crypto, control: Secrets, effectiveness: Weak}
          - {domain: Logging, control: Audit, effectiveness: Partial}
    """
    _write_model(tmp_path, body)
    data = yaml.safe_load((tmp_path / "threat-model.yaml").read_text())
    summary = stm.build_summary(data, tmp_path)
    posture = summary["control_posture"]
    assert posture["effectiveness_counts"] == {"Missing": 1, "Adequate": 1, "Weak": 1, "Partial": 1}
    # weakest-first domains whose weakest control is Missing/Weak
    assert posture["weak_domains"] == ["Authorization", "Crypto"]

    out = stm.render_text(summary, None, show_all=False)
    assert "Controls   4 assessed · Missing 1 · Weak 1 · Partial 1 · Adequate 1" in out
    assert "Weakest    Authorization · Crypto" in out


def test_control_posture_normalizes_domain_names(tmp_path):
    import yaml

    body = """\
        meta: {project: {name: Demo}}
        threats:
          - {t_id: T-001, risk: High}
        security_controls:
          - {domain: Identity and Authentication Controls, control: login, effectiveness: Missing}
          - {domain: Authorization Controls, control: rbac, effectiveness: Weak}
    """
    _write_model(tmp_path, body)
    data = yaml.safe_load((tmp_path / "threat-model.yaml").read_text())
    summary = stm.build_summary(data, tmp_path)
    # verbose control labels surface under canonical Authentication / Authorization
    assert summary["control_posture"]["weak_domains"] == ["Authentication", "Authorization"]
    out = stm.render_text(summary, None, show_all=False)
    assert "Weakest    Authentication · Authorization" in out


def test_backlog_line_omitted_when_no_priorities(tmp_path):
    import yaml

    # SAMPLE mitigations carry no priority -> backlog all zero -> no Backlog line
    _write_model(tmp_path, SAMPLE)
    data = yaml.safe_load((tmp_path / "threat-model.yaml").read_text())
    summary = stm.build_summary(data, tmp_path)
    assert summary["backlog"] == {"P1": 0, "P2": 0, "P3": 0}
    out = stm.render_text(summary, None, show_all=False)
    assert "Backlog" not in out
    # coverage still renders: SAMPLE threats carry no mitigation_ids
    assert "Coverage   0/4 findings have a mitigation · 4 without" in out


def test_criticals_only_and_sorted(tmp_path):
    import yaml

    _write_model(tmp_path, SAMPLE)
    data = yaml.safe_load((tmp_path / "threat-model.yaml").read_text())
    summary = stm.build_summary(data, tmp_path)

    crit_ids = [c["id"] for c in summary["criticals"]]
    assert crit_ids == ["F-001", "F-003"]
    # threats_by_severity is severity-ordered then by id
    order = [t["severity"] for t in summary["threats_by_severity"]]
    assert order == ["Critical", "Critical", "High", "Medium"]


def test_scan_identity_extracted(tmp_path):
    import yaml

    _write_model(tmp_path, SAMPLE)
    data = yaml.safe_load((tmp_path / "threat-model.yaml").read_text())
    summary = stm.build_summary(data, tmp_path)
    assert summary["scan"]["commit_sha"] == "cb6fb8a"
    assert summary["scan"]["branch"] == "master"
    assert summary["scan"]["assessment_depth"] == "standard"
    assert summary["project"] == {"name": "Demo App", "version": "1.2.3"}


def test_project_nested_in_meta(tmp_path):
    """Tolerate project carried under meta as a string or dict."""
    summary = stm.build_summary({"meta": {"project": "Legacy Name"}}, tmp_path)
    assert summary["project"]["name"] == "Legacy Name"
    summary2 = stm.build_summary({"meta": {"project": {"name": "Nested"}}}, tmp_path)
    assert summary2["project"]["name"] == "Nested"


def test_missing_project_defaults(tmp_path):
    summary = stm.build_summary({}, tmp_path)
    assert summary["project"]["name"] == "(unnamed project)"
    assert summary["totals"]["threats"] == 0


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


def test_render_text_compact(tmp_path):
    import yaml

    _write_model(tmp_path, SAMPLE)
    data = yaml.safe_load((tmp_path / "threat-model.yaml").read_text())
    summary = stm.build_summary(data, tmp_path)
    out = stm.render_text(summary, None, show_all=False)
    assert "Security Assessment — Demo App (1.2.3)" in out
    assert "Top Critical (2)" in out
    # compact mode does not expand the full by-severity grouping (that is --all)
    assert "High (1)" not in out
    assert "Medium (1)" not in out
    assert "depth standard (full)" in out


def test_render_text_all_groups(tmp_path):
    import yaml

    _write_model(tmp_path, SAMPLE)
    data = yaml.safe_load((tmp_path / "threat-model.yaml").read_text())
    summary = stm.build_summary(data, tmp_path)
    out = stm.render_text(summary, None, show_all=True)
    assert "Critical (2)" in out
    assert "High (1)" in out
    assert "Medium (1)" in out
    assert "F-002" in out  # full list includes non-critical


def test_render_status_line_folds_freshness():
    fresh = {"verdict": "FRESH", "reason": "no relevant changes", "recommend": "noop"}
    lines = stm.render_status_line(fresh)
    assert "✓ FRESH" in lines[0]
    assert "no relevant changes" in lines[0]
    assert "up to date" in lines[1]


def test_render_status_line_stale_recommends_full():
    lines = stm.render_status_line({"verdict": "STALE", "recommend": "full"})
    assert "⚠ STALE" in lines[0]
    assert "--full" in lines[1]


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _run(args, stdin=None):
    return subprocess.run(
        [sys.executable, str(SCRIPT_PATH), *args],
        capture_output=True,
        text=True,
        input=stdin,
    )


def test_cli_missing_model_exit_1(tmp_path):
    res = _run(["--output-dir", str(tmp_path)])
    assert res.returncode == 1
    assert "No threat model found" in res.stdout


def test_cli_missing_model_json(tmp_path):
    res = _run(["--output-dir", str(tmp_path), "--json"])
    assert res.returncode == 1
    assert json.loads(res.stdout)["verdict"] == "NO_MODEL"


def test_cli_renders_and_json(tmp_path):
    _write_model(tmp_path, SAMPLE)
    res = _run(["--output-dir", str(tmp_path)])
    assert res.returncode == 0
    assert "Findings   4 findings across 2 components" in res.stdout

    resj = _run(["--output-dir", str(tmp_path), "--json"])
    payload = json.loads(resj.stdout)
    assert payload["severity_counts"]["Critical"] == 2


def test_cli_health_json_via_stdin(tmp_path):
    _write_model(tmp_path, SAMPLE)
    health = json.dumps({"freshness": {"verdict": "FRESH", "recommend": "noop"}})
    res = _run(["--output-dir", str(tmp_path), "--health-json", "-"], stdin=health)
    assert res.returncode == 0
    assert "✓ FRESH" in res.stdout


def test_cli_empty_file_treated_as_no_model(tmp_path):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "threat-model.yaml").write_text("", encoding="utf-8")
    res = _run(["--output-dir", str(tmp_path)])
    assert res.returncode == 1
    assert "No threat model found" in res.stdout
    resj = _run(["--output-dir", str(tmp_path), "--json"])
    assert resj.returncode == 1
    assert json.loads(resj.stdout)["verdict"] == "NO_MODEL"


def test_render_zero_findings_points_to_create(tmp_path):
    import yaml

    _write_model(tmp_path, "meta: {project: {name: Clean}}\nthreats: []\n")
    data = yaml.safe_load((tmp_path / "threat-model.yaml").read_text())
    summary = stm.build_summary(data, tmp_path)
    out = stm.render_text(summary, None, show_all=False)
    assert "Findings   0 findings" in out
    assert "appsec-analyzer to (re)scan" in out
    # no noise blocks when there is nothing to summarize
    assert "Critical" not in out and "Backlog" not in out


def test_cli_unparseable_yaml_exit_2(tmp_path):
    (tmp_path).mkdir(parents=True, exist_ok=True)
    (tmp_path / "threat-model.yaml").write_text("- just\n- a\n- list\n", encoding="utf-8")
    res = _run(["--output-dir", str(tmp_path)])
    assert res.returncode == 2
    assert "not a mapping" in res.stderr


def test_cli_against_repo_fixture():
    """The committed compose fixture renders without error."""
    fixture = REPO_ROOT / "tests" / "fixtures" / "compose"
    res = _run(["--output-dir", str(fixture)])
    assert res.returncode == 0
    assert "Security Assessment —" in res.stdout


# ---------------------------------------------------------------------------
# Cross-skill routing hint
# ---------------------------------------------------------------------------


def test_render_text_names_the_ask_and_review_lanes(tmp_path):
    """The overview is the FIXED fact set; questions needing an arbitrary subset
    belong to ask-security-assessment. Skill routing between the two is description-
    based and imperfect, so the rendered block names the other lanes itself —
    a deterministic correction when the router lands here by mistake.
    """
    import yaml

    _write_model(tmp_path, SAMPLE)
    data = yaml.safe_load((tmp_path / "threat-model.yaml").read_text())
    summary = stm.build_summary(data, tmp_path)
    out = stm.render_text(summary, None, show_all=False)

    assert "/appsec-advisor:ask-security-assessment" in out, "overview must point at the Q&A lane"
    assert "Act        on the findings" in out, "overview must point at the review lane"
    # Near the top, not at the foot: a reader whose question this block cannot
    # answer must see the other lane before scrolling 40 lines of numbers — and
    # a trailing pointer is the line the invoking agent trims first.
    lines = out.splitlines()
    ask_at = next(i for i, ln in enumerate(lines) if "ask-security-assessment" in ln)
    findings_at = next(i for i, ln in enumerate(lines) if ln.startswith("Findings"))
    assert ask_at < findings_at


@pytest.mark.parametrize(
    ("bullet", "rows"),
    [
        (
            {"title": "Data exposed", "body": "Anyone reads every record.", "cwes": ["CWE-639"], "findings": ["F-2"]},
            ["•  Anyone reads every record. (CWE-639 → F-2)"],
        ),
        ({"title": "Data exposed", "body": "Anyone reads every record."}, ["•  Anyone reads every record."]),
        ({"title": "Data exposed", "cwes": ["CWE-639"], "findings": ["F-2"]}, ["•  Data exposed (CWE-639)  → F-2"]),
    ],
    ids=["sentence-with-refs", "sentence-only", "title-fallback"],
)
def test_worst_case_row_leads_with_the_scenario_sentence(bullet, rows):
    assert stm.render_worst_case_table([bullet], indent="") == rows


def test_completion_rows_share_the_overview_numbers(tmp_path):
    body = """\
        meta: {project: {name: Demo}}
        threats:
          - {t_id: T-001, risk: Critical, mitigation_ids: [M-001]}
          - {t_id: T-002, risk: High}
        mitigations:
          - {id: M-001, priority: P1}
          - {id: M-002, priority: P3}
    """
    _write_model(tmp_path, body)
    assert stm.completion_rows(tmp_path) == [
        ("Findings", "2 · Critical 1 · High 1"),
        ("Mitigations", "2 · 1 fix first (P1) · 1 P3"),
    ]
    # Without a readable model the closing summary names only its files.
    assert stm.completion_rows(tmp_path / "missing") == []
    (tmp_path / "threat-model.yaml").write_text(": not yaml: [")
    assert stm.completion_rows(tmp_path) == []


def _concern_rows(rows):
    """The Key concerns row and the unlabelled rows below it."""
    start = [label for label, _ in rows].index("Key concerns")
    end = next((i for i in range(start + 1, len(rows)) if rows[i][0]), len(rows))
    return [text for _, text in rows[start:end]]


def test_completion_rows_name_the_recorded_reports_key_concerns():
    """REQ-055: the closing summary repeats the report's concerns with their finding ids, below the verdict."""
    import yaml

    run = Path(__file__).parent / "fixtures/full-run/juice-shop-20261209/assessment"
    bullets = yaml.safe_load((run / "appsec-assessment.yaml").read_text(encoding="utf-8"))["verdict"]["bullets"]
    rows = stm.completion_rows(run)
    assert [label for label, _ in rows[:2]] == ["Verdict", "Key concerns"]
    assert len(bullets) == 5
    assert _concern_rows(rows) == [f"• {b['body']} ({', '.join(b['findings'])})" for b in bullets]


def test_completion_rows_stop_at_five_key_concerns_and_count_the_rest(tmp_path):
    import yaml

    bullets = [{"title": f"Title {n}", "body": f"Concern {n}.", "findings": [f"F-00{n}"]} for n in range(1, 8)]
    # A design concern cites no finding; one without a sentence falls back to its title.
    bullets[0]["findings"] = []
    bullets[1]["body"] = ""
    verdict = {"severity": "red", "opening": "Not safe.", "bullets": bullets}
    _write_model(tmp_path, yaml.safe_dump({"threats": [], "verdict": verdict}))
    assert _concern_rows(stm.completion_rows(tmp_path)) == [
        "• Concern 1.",
        "• Title 2 (F-002)",
        "• Concern 3. (F-003)",
        "• Concern 4. (F-004)",
        "• Concern 5. (F-005)",
        "2 more in the report's Management Summary",
    ]
    verdict["bullets"] = []
    _write_model(tmp_path, yaml.safe_dump({"threats": [], "verdict": verdict}))
    assert "Key concerns" not in dict(stm.completion_rows(tmp_path))


def test_key_concerns_print_no_control_characters(tmp_path):
    import yaml

    bullet = {"title": "x", "body": "Reads\x1b[2J all\r\n  data\u202e.", "findings": ["F-001"]}
    verdict = {"severity": "red", "opening": "Not safe.", "bullets": [bullet]}
    _write_model(tmp_path, yaml.safe_dump({"threats": [], "verdict": verdict}))
    assert _concern_rows(stm.completion_rows(tmp_path)) == ["• Reads [2J all data . (F-001)"]


def test_completion_rows_name_findings_and_risks_when_practice_sites_fold(tmp_path):
    """The risk tally counts practice sites under their weakness, so the console names both tallies as the report does."""
    body = """\
        meta: {project: {name: Demo}}
        threats:
          - {t_id: T-001, risk: High}
          - {t_id: T-002, risk: High, evidence_tier: insecure-practice}
        weaknesses:
          - kind: implementation
            severity: Medium
            severity_basis: observed-practice
            observable_backing: {practice_evidence: [{file: a.ts, line: 1, id: T-002}]}
    """
    _write_model(tmp_path, body)
    rows = stm.completion_rows(tmp_path)
    assert rows[:3] == [
        ("Findings", "2 · High 2"),
        ("Risks", "1 · High 1"),
        ("", "A practice found in several places counts once; design risks without a finding count too."),
    ]
    assert all("§8" not in text for _, text in rows)


def test_overview_names_risks_and_findings_when_practice_sites_fold(tmp_path):
    """The overview heads its histogram with the risk tally and names the findings beside it."""
    body = """\
        meta: {project: {name: Demo}}
        components: [{id: api}]
        threats:
          - {t_id: T-001, risk: High}
          - {t_id: T-002, risk: High, evidence_tier: insecure-practice}
        weaknesses:
          - kind: implementation
            severity: Medium
            severity_basis: observed-practice
            observable_backing: {practice_evidence: [{file: a.ts, line: 1, id: T-002}]}
    """
    _write_model(tmp_path, body)
    res = _run(["--output-dir", str(tmp_path)])
    assert res.returncode == 0, res.stderr
    assert "Risks      1 risk across 1 components · 2 findings in the report" in res.stdout
    assert "§8 register" not in res.stdout


def test_cli_reads_a_published_set_and_refuses_a_mixed_one(tmp_path):
    legacy = _write_model(tmp_path, SAMPLE)
    published = legacy.rename(tmp_path / "appsec-assessment.yaml")
    res = _run(["--output-dir", str(tmp_path), "--json"])
    assert res.returncode == 0, res.stderr
    legacy.write_text(published.read_text(encoding="utf-8"), encoding="utf-8")
    res = _run(["--output-dir", str(tmp_path)])
    assert res.returncode == 2 and "both" in res.stderr and not res.stdout


def test_completion_rows_count_test_case_outcomes_only_when_the_model_has_them(tmp_path):
    body = """\
        meta: {project: {name: Demo}}
        threats:
          - {t_id: T-001, risk: High}
        test_case_results:
          catalog_version: "1"
          results:
            - {test_case_id: TC-CI-01, outcome: finding}
            - {test_case_id: TC-CI-02, outcome: control}
            - {test_case_id: TC-INFRA-01, outcome: control}
            - {test_case_id: TC-INFRA-02, outcome: undecidable}
    """
    _write_model(tmp_path, body)
    assert ("Verification", "4 check results · 1 with findings · 2 controls · 1 undecidable") in stm.completion_rows(
        tmp_path
    )
    assert all("incomplete" not in text for _, text in stm.completion_rows(tmp_path))
    # An undecidable item without any candidate location counts as undecidable; the report names its locations.
    nothing = "{test_case_id: TC-AUTHZ-01, outcome: undecidable, candidates: {applicable: 0, undecidable: 0}}"
    some = "{test_case_id: TC-DATA-01, outcome: undecidable, candidates: {applicable: 6, undecidable: 3}}"
    _write_model(tmp_path, body.rstrip(" ") + f"            - {nothing}\n            - {some}\n")
    assert ("Verification", "6 check results · 1 with findings · 2 controls · 3 undecidable") in stm.completion_rows(
        tmp_path
    )
    plain = tmp_path / "plain"
    plain.mkdir()
    _write_model(plain, "meta: {project: {name: Demo}}\nthreats:\n  - {t_id: T-001, risk: High}\n")
    assert all(label != "Verification" for label, _ in stm.completion_rows(plain))


def test_closing_verification_line_counts_checks_and_keeps_every_outcome():
    counts = {"finding": 19, "control": 3, "no_finding": 9, "undecidable": 22, "not_applicable": 55, "disabled": 1}
    assert (
        stm.closing_test_case_line(counts)
        == "109 check results · 19 with findings · 3 controls · 9 no finding · 22 undecidable · 55 not applicable · 1 disabled"
    )
    assert stm.closing_test_case_line({**counts, "partial": 4}) == (
        "113 check results · 19 with findings · 3 controls · 4 partial · 9 no finding · 22 undecidable · 55 not applicable · 1 disabled"
    )
    # Even a run with no actionable result retains its complete denominator.
    assert (
        stm.closing_test_case_line({"not_applicable": 2, "no_finding": 1})
        == "3 check results · 1 no finding · 2 not applicable"
    )


def test_closing_verification_distinguishes_component_results_from_repository_rules(tmp_path):
    """43 component outcomes plus five rule outcomes are 48 checks with findings, not 48 findings."""
    import yaml

    component = {"finding": 43, "control": 2, "partial": 1, "no_finding": 17, "undecidable": 30, "not_applicable": 186}
    repository = {"finding": 5, "no_finding": 2, "not_applicable": 2}
    results = [
        {"test_case_id": f"TC-{scope}-{outcome}-{index}", "scope": scope, "outcome": outcome}
        for scope, counts in (("component", component), ("repository", repository))
        for outcome, count in counts.items()
        for index in range(count)
    ]
    _write_model(tmp_path, yaml.safe_dump({"threats": [], "test_case_results": {"results": results}}))
    rows = stm.completion_rows(tmp_path)
    assert (
        "Verification",
        "288 check results · 48 with findings · 2 controls · 1 partial · 19 no finding · 30 undecidable · 188 not applicable",
    ) in rows
    assert ("", "279 component checks · 9 repository rule checks") in rows


def test_abuse_case_line_names_the_verdicts_as_the_report_groups_them():
    cases = [{"chain_verdict": verdict} for verdict in ("fully_viable",) * 6 + ("inconclusive",) * 4]
    cases += [{"chain_verdict": "mitigated"}, {"chain_verdict": "partially_blocked"}]
    limit = {"id": "AC-B-002", "reason": "exceeds the limit of 3 business abuse cases at standard depth"}
    assert stm.abuse_case_line({"cases": cases, "not_performed": [limit, limit]}) == (
        "6 confirmed · 1 partially blocked · 4 unresolved · 1 mitigated · 2 not checked (limit)"
    )
    # Another reason is not guessed at: the cases are only counted.
    other = {"id": "AC-B-009", "reason": "budget reserved for required completion work"}
    assert stm.abuse_case_line({"cases": [], "not_performed": [limit, other]}) == "2 not checked"
    # A run without abuse cases says nothing.
    assert stm.abuse_case_line({"status": "not_run", "cases": [], "not_performed": []}) == ""
    assert stm.abuse_case_line(None) == ""


def test_completion_rows_state_abuse_case_verdicts_only_when_the_model_has_cases(tmp_path):
    body = """\
        meta: {project: {name: Demo}}
        threats:
          - {t_id: T-001, risk: High}
        abuse_case_analysis:
          cases:
            - {id: AC-B-001, chain_verdict: fully_viable}
            - {id: AC-B-002, chain_verdict: inconclusive}
    """
    _write_model(tmp_path, body)
    assert ("Abuse cases", "1 confirmed · 1 unresolved") in stm.completion_rows(tmp_path)
    plain = tmp_path / "plain"
    plain.mkdir()
    _write_model(plain, "meta: {project: {name: Demo}}\nthreats:\n  - {t_id: T-001, risk: High}\n")
    assert all(label != "Abuse cases" for label, _ in stm.completion_rows(plain))


def test_completion_rows_name_aspects_the_budget_left_incomplete(tmp_path):
    body = """\
        meta: {project: {name: Demo}}
        threats:
          - {t_id: T-001, risk: High}
        test_case_results:
          catalog_version: "1"
          incomplete_aspects: [AuthZ, InputVal]
          results:
            - {test_case_id: TC-AUTHZ-01, outcome: undecidable}
    """
    _write_model(tmp_path, body)
    assert (
        "",
        "incomplete for AuthZ, InputVal: the budget ended before every verification job ran",
    ) in stm.completion_rows(tmp_path)
