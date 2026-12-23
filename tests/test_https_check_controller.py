"""REQ-053: the deployment observation reaches the report but no model role (`make test-controller` family)."""

import json
import socket

import pytest
import yaml

from tests.test_controller_fixture import WebApplicationHost as _Host
from tests.test_controller_fixture import _seed
from tests.test_multi_repo_assessment import _assess

DOCUMENT = {
    "schema_version": 1,
    "target": "https://app.test/login",
    "checked_at": "2026-12-05T10:00:00Z",
    "expected_exposure": "internal",
    "route": {"kind": "direct", "address": "203.0.113.10"},
    "outcome": "completed",
    "failure": None,
    "tls": {
        "version": "TLSv1.3",
        "cipher": "TLS_AES_128_GCM_SHA256",
        "host": "app.test",
        "issuer": "MARKISSUER CA",
        "not_after": "2027-01-01T00:00:00Z",
        "days_remaining": 26,
    },
    "http": {"status": 200, "content_type": "text/html", "redirect": None, "ignored_header_lines": 0},
    "headers": [
        {"id": "hsts", "header": "Strict-Transport-Security", "state": "missing", "summary": "MARKSUMMARY missing"},
        {"id": "base-uri", "header": "CSP base-uri", "state": "restricted", "summary": "blocks all destinations"},
        {"id": "coop", "header": "Cross-Origin-Opener-Policy", "state": "not set", "summary": "no explicit policy"},
    ],
    "evidence": {
        "request": ["GET /login HTTP/1.1", "Host: app.test"],
        "status_line": "HTTP 200",
        "headers": [{"name": "Content-Type", "value": "text/html"}],
    },
    "limits": "limits",
}


class Recording(_Host):
    def __init__(self):
        super().__init__()
        self.prompts: dict[str, list[str]] = {}

    def invoke(self, role, system, prompt, schema, timeout_s, should_stop):
        self.prompts.setdefault(role, []).append(system + prompt)
        return super().invoke(role, system, prompt, schema, timeout_s, should_stop)


def test_the_observation_reaches_the_report_but_no_model_role(tmp_path, monkeypatch):
    monkeypatch.setenv("APPSEC_SINGLE_REPO_CONTROLLER", "1")
    calls = []
    monkeypatch.setattr(
        "appsec_analyzer.https_check.phase.check", lambda url, exposure: calls.append((url, exposure)) or DOCUMENT
    )
    host = Recording()
    options = ("--no-pdf", "--base-url", "https://app.test/login", "--expected-exposure", "internal")
    outcome, _, out = _assess(tmp_path, monkeypatch, ("shop",), options, seed=_seed, host=host)
    assert outcome["status"] == "complete"
    assert calls == [("https://app.test/login", "internal")]
    assert host.prompts
    for role, prompts in host.prompts.items():
        for prompt in prompts:
            assert "MARKSUMMARY" not in prompt and "MARKISSUER" not in prompt and "app.test" not in prompt, role
    model = yaml.safe_load((out / "appsec-assessment.yaml").read_text())
    block = model["meta"]["deployment"]
    assert (block["base_url"], block["expected_exposure"]) == ("https://app.test/login", "internal")
    assert block["https_check"]["headers"][0]["summary"] == "MARKSUMMARY missing"
    assert block["https_check"]["headers"][1:] == DOCUMENT["headers"][1:]
    assert block["https_check"]["tls"]["renewal"]["state"] == "notice"
    advice = block["https_check"]["headers"][0]["recommendation"]
    assert "positive max-age" in advice
    assert all(advice not in prompt for prompts in host.prompts.values() for prompt in prompts)
    report = (out / "appsec-assessment.md").read_text()
    appendix = report[report.index("## Appendix: Platform and Deployment Checks") :]
    assert "MARKISSUER CA" in appendix and block["https_check"]["tls"]["renewal"]["summary"] in appendix
    assert "CSP base-uri" in appendix and "✅ In place" in appendix
    # The advice stands with the finding; the appendix and the scope point to it.
    assert advice in report and advice not in appendix
    assert "- [Appendix: Platform and Deployment Checks](#appendix-platform-and-deployment-checks)" in report
    overview = report[report.index("### Scope") : report.index("## 2.")]
    assert "**Deployment:** one request to `https://app.test/login` found 1 open protection" in overview
    # The Management Summary shows the results in one table before the strengths, also what is in place.
    start = report.index("### Platform & Deployment Checks")
    assert report.index("### Security Posture") < start < report.index("### Operational Strengths")
    table = report[start : report.index("### Operational Strengths")]
    assert "TLS 1.3, valid certificate" in table and "<code>Strict-Transport-Security</code> missing" in table
    # The open protection is one finding with the recorded exchange, added after all model work.
    (finding,) = [t for t in model["threats"] if t["source"] == "deployment-check"]
    assert finding["open_protections"] == ["hsts"] and finding["risk"] == "Medium" and not finding["evidence"]
    number = finding["id"].removeprefix("T-")
    card = report[report.index(f"#### F-{number} ·") :]
    assert "**Component:** Deployment" in card and "**Location:** `https://app.test/login`" in card
    exchange = (
        "TLSv1.3, TLS_AES_128_GCM_SHA256\n\nGET /login HTTP/1.1\nHost: app.test\n\nHTTP 200\nContent-Type: text/html"
    )
    assert f"```text\n{exchange}\n```" in card
    assert f"1 open protection (🟡 [F-{number}](#f-{number}))" in appendix
    assert not outcome["gate_violations"]

    from exporters.export_html import export_html

    from appsec_analyzer import resource_root

    html = tmp_path / "report.html"
    css = resource_root() / "scripts/assets/print.css"
    assert export_html(out / "appsec-assessment.md", html, use_mermaid=False, css_path=css) == 0
    # The report wraps long table cells at word boundaries.
    page = html.read_text().replace("<br/>", " ")
    assert advice in page and block["https_check"]["tls"]["renewal"]["summary"] in page
    assert "Cross-Origin-Opener-Policy" in page and "not set" in page
    assert len(calls) == 1


@pytest.mark.parametrize("quiet", [False, True])
def test_failed_check_warns_and_publishes(tmp_path, monkeypatch, capsys, quiet):
    from orchestrator import orchestration_controller as controller

    from appsec_analyzer.https_check import transport

    monkeypatch.setenv("APPSEC_SINGLE_REPO_CONTROLLER", "1")
    for key in ("HTTPS_PROXY", "https_proxy", "APPSEC_URL_ALLOWLIST"):
        monkeypatch.delenv(key, raising=False)
    calls = []

    def resolve(host, port, **kwargs):
        calls.append(host)
        if quiet:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("203.0.113.10", port))]
        raise socket.gaierror(socket.EAI_NONAME, "MARKDNS")

    def refuse(*args, **kwargs):
        raise ConnectionRefusedError("MARKCONNECT")

    monkeypatch.setattr(transport, "_resolve", resolve)
    monkeypatch.setattr(transport, "_connect", refuse)
    options = ["--no-pdf", "--html", "--base-url", "https://missing.test/api?q=MARKQUERY"]
    if quiet:
        options.append("--quiet")
    try:
        outcome, host, out = _assess(
            tmp_path, monkeypatch, ("shop",), options, seed=_seed, host=Recording(), progress=None
        )
    finally:
        controller._AssessmentConsole.stop()
        controller._AssessmentProgress.end(0)
    err = capsys.readouterr().err
    cause = "refused the connection" if quiet else "could not be resolved"
    assert "⚠" in err and cause in err
    assert calls == ["missing.test"] and outcome["status"] == "complete"
    assert not outcome["gate_violations"] and host.prompts
    assert all("missing.test" not in p and cause not in p for ps in host.prompts.values() for p in ps)
    warnings = [w for w in outcome["warnings"] if cause in w]
    assert len(warnings) == 1
    issues = (out / ".run-issues.json").read_text()
    assert any(i["severity"] == "warning" and i["title"] == warnings[0] for i in json.loads(issues)["issues"])
    model = (out / "appsec-assessment.yaml").read_text()
    check = yaml.safe_load(model)["meta"]["deployment"]["https_check"]
    assert check["outcome"] == "failed" and check["headers"] == []
    assert "deployment-check" not in model
    assert check["failure"]["stage"] == ("connect" if quiet else "dns")
    reports = [(out / f"appsec-assessment.{suffix}").read_text() for suffix in ("md", "html")]
    for report in reports:
        assert "Check failed" in report and "All other protections are unknown." in report
    for marker in ("MARKQUERY", "MARKCONNECT", "MARKDNS"):
        assert marker not in err + issues + model + "".join(reports) + str(host.prompts)
