"""REQ-053: the deployment observation reaches the report but no model role (`make test-controller` family)."""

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
    assert "### HTTPS Check of the Deployment" in report and "MARKISSUER CA" in report
    assert advice in report and "| Renewal | notice |" in report
    assert "CSP base-uri" in report and "restricted" in report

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
