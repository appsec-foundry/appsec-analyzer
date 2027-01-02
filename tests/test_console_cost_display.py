"""Cost visibility is presentation only, across API and subscription assessments."""

from __future__ import annotations

import copy
from types import SimpleNamespace

import pytest
from orchestrator import assessment_test_cases
from orchestrator import orchestration_controller as controller
from renderers.term_style import Style

from appsec_analyzer.assessment.console import (
    _AssessmentConsole,
    _AssessmentProgress,
    api_billing,
    usage_text,
    usd_at_api_prices,
)


@pytest.mark.parametrize(
    "adapter", [None, "claude-cli", "openai", "lite", "bedrock", "gateway", "codex-cli", "copilot-cli"]
)
@pytest.mark.parametrize("api_key", [False, True])
def test_billing_defaults_and_explicit_override(monkeypatch, adapter, api_key):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setenv("CLAUDE_CODE_OAUTH_TOKEN", "synthetic-oauth-token")
    if api_key:
        monkeypatch.setenv("ANTHROPIC_API_KEY", "synthetic-api-key")
    expected = adapter in ("openai", "lite", "bedrock", "gateway") or (adapter in (None, "claude-cli") and api_key)
    cfg = {"host_profile": {"kind": adapter}}
    assert api_billing(adapter) is expected
    assert controller._assessment_show_costs(SimpleNamespace(show_costs=False), cfg) is expected
    assert controller._assessment_show_costs(SimpleNamespace(show_costs=True), cfg) is True
    assert usd_at_api_prices(adapter) is (adapter in (None, "claude-cli") and not api_key)


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        ({"loggedIn": True, "authMethod": "oauth_token", "apiProvider": "firstParty"}, False),
        (
            {
                "loggedIn": True,
                "authMethod": "oauth_token",
                "apiProvider": "firstParty",
                "apiKeySource": "apiKeyHelper",
            },
            True,
        ),
        ({"loggedIn": True, "authMethod": "third_party", "apiProvider": "bedrock"}, True),
        ({"loggedIn": True, "authMethod": "claude.ai", "apiProvider": "firstParty"}, False),
        ({"loggedIn": True, "apiProvider": "firstParty", "subscriptionType": "max"}, False),
        # Credentials the CLI does not name as a subscription login, such as a gateway token.
        ({"loggedIn": True, "apiProvider": "firstParty"}, True),
        ({"loggedIn": True, "authMethod": "api_key", "apiProvider": "firstParty"}, True),
        ({"loggedIn": False, "authMethod": "none", "apiProvider": "firstParty"}, True),
        ([], True),
    ],
)
def test_claude_cli_credentials_decide_api_billing_without_environment_key(monkeypatch, status, expected):
    import json
    import subprocess

    from appsec_analyzer.assessment import console

    console._claude_cli_bills_api.cache_clear()
    for name in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    import runtime.analyst_host as analyst_host

    # The status query finds its program as every Claude CLI start does.
    monkeypatch.setattr(analyst_host, "claude_executable", lambda command: "/opt/bin/claude")
    monkeypatch.setattr(
        subprocess, "run", lambda *a, **kw: subprocess.CompletedProcess(a, 0, stdout=json.dumps(status).encode())
    )
    assert console.api_billing("claude-cli") is expected
    assert console.usd_at_api_prices("claude-cli") is (not expected)


def test_auth_token_in_the_environment_means_api_billing(monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setenv("ANTHROPIC_AUTH_TOKEN", "synthetic-token")
    assert api_billing("claude-cli") is True
    assert usd_at_api_prices("claude-cli") is False


@pytest.mark.parametrize("api_prices", [False, True])
@pytest.mark.parametrize("compact", [False, True])
def test_claude_subscription_header_values_the_limit_at_api_prices(api_prices, compact):
    ns = controller._assessment_argument_parser().parse_args(["--repo", "/r", "--output", "/o", "--hard-budget", "5"])
    budget = controller._assessment_budget(ns)
    budget.api_prices = api_prices
    rows = dict(controller._assessment_intro(ns, budget, "standard", "Models: m1", "P", compact=compact))
    limit = "USD 5.00" if compact else "model calls stop at $5.00"
    assert rows["Budget"].startswith(f"{limit} of subscription usage at API prices" if api_prices else limit)
    assert ("API prices" in rows["Budget"]) is api_prices


def test_direct_api_host_keeps_default_cost_display(tmp_path, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    observed = []
    original = _AssessmentConsole.__init__

    def initialize(console, *args, **kwargs):
        observed.append(kwargs["show_costs"])
        original(console, *args, **kwargs)

    class StopBeforeSources(Exception):
        pass

    def stop(roots):
        raise StopBeforeSources

    monkeypatch.setattr(_AssessmentConsole, "__init__", initialize)
    monkeypatch.setattr(controller, "_assessment_preflight", stop)
    with pytest.raises(StopBeforeSources):
        controller.assess_repositories(
            ["--repo", "/r", "--output", str(tmp_path / "out"), "--hard-budget", "1", "--non-interactive"],
            api_profile=SimpleNamespace(kind="openai"),
        )
    assert observed == [True]


@pytest.mark.parametrize("enabled", [False, True])
def test_public_flag_reaches_structured_request_without_changing_configuration(tmp_path, monkeypatch, enabled):
    from appsec_analyzer import cli, hosts
    from tests.test_public_scan_cli import _repo

    repo = _repo(tmp_path / "repo")
    monkeypatch.setattr(hosts, "claude_preflight", lambda: None)
    seen = []

    def assess(request, **kwargs):
        seen.append(request)
        assert request.options.show_costs is enabled
        assert ("--show-costs" in request.arguments) is enabled
        assert "--show-costs" not in request.configuration
        assert request.namespace().show_costs is enabled
        return 0

    monkeypatch.setattr(controller, "assess_main", assess)
    arguments = ["assess", "--repo", str(repo), "--profile", "claude", "--skip-preflight", "--non-interactive"]
    assert cli.main(arguments + (["--show-costs"] if enabled else [])) == 0
    assert len(seen) == 1


def test_usage_hides_only_costs_and_never_invents_unavailable_amounts():
    before = {"calls": 1, "usd": 1.0, "itemised": 1, "tokens": 100}
    after = {"calls": 3, "usd": 1.5, "total_usd": 2.0, "itemised": 3, "tokens": 2100}
    assert usage_text(before, after, show_costs=False) == "2k tokens"
    assert usage_text(before, after, show_costs=True) == "≈ USD 0.50 · 2k tokens"
    limited = {**after, "max_usd": 20.0}
    assert usage_text(before, limited, show_costs=False) == "2k tokens"
    assert usage_text(before, limited, show_costs=True) == "≈ USD 0.50 · 2k tokens · total USD 2.00 of 20.00 spent"
    assert usage_text(before, {**limited, "api_prices": True}, show_costs=True).endswith(
        "total USD 2.00 of 20.00 used at API prices"
    )
    assert usage_text(before, {**after, "itemised": 2}, show_costs=False) == ""
    unknown = {**after, "usd": None, "total_usd": None}
    assert usage_text({**before, "usd": None}, unknown, show_costs=True) == "USD cost unavailable · 2k tokens"
    assert usage_text({**before, "usd": None}, {**unknown, "subscription": True}, show_costs=True) == (
        "USD cost unavailable (subscription host) · 2k tokens"
    )
    assert usage_text(before, before, show_costs=True) == ""


@pytest.mark.parametrize("verbose", [False, True])
@pytest.mark.parametrize("enabled", [False, True])
def test_phase_progress_respects_cost_visibility_and_keeps_tokens(verbose, enabled):
    lines = []
    console = _AssessmentConsole(verbose, lines.append, clock=lambda: 100.0, show_costs=enabled)
    mark = {"calls": 0, "usd": 0.0, "total_usd": 0.0, "itemised": 0, "tokens": 0}
    console.usage_mark = lambda: dict(mark)
    console.step("Matching abuse cases")
    mark.update(calls=1, usd=0.5, total_usd=0.5, itemised=1, tokens=1200)
    console.close()
    text = "\n".join(lines)
    assert ("≈ USD 0.50" in text) is enabled
    assert "1k tokens" in text


def _threat_analysis(console, **limit):
    """A survey and a verification of one component that cost USD 0.50 and USD 0.25."""
    mark = {"calls": 0, "usd": 0.0, "total_usd": 0.0, "max_usd": 20.0, "itemised": 0, "tokens": 0, **limit}
    console.usage_mark = lambda: dict(mark)

    def spend(calls, usd):
        mark.update(calls=mark["calls"] + calls, usd=mark["usd"] + usd)
        if mark["total_usd"] is not None:
            mark["total_usd"] += usd

    console.plan_components(1)
    console.step("Surveying component: API (1/1)")
    spend(2, 0.5)
    console.step("Analyzed component: API · 3 findings")
    console.step("Survey done · 3 findings")
    console.step("Code checks start · 1 component for AuthZ · the run's call and time limits apply · 1 job")
    console.step("Verifying component 1/1, part 1/1, AuthZ: API")
    spend(1, 0.25)
    console.step("Finished verifying component 1/1, part 1/1, AuthZ: API")
    console.step("Code checks done · AuthZ")
    console.close()


def test_finished_steps_but_not_components_show_what_the_run_spent_of_its_limit():
    lines = []
    _threat_analysis(_AssessmentConsole(False, lines.append, clock=lambda: 100.0, live=False, show_costs=True))
    text = "\n".join(lines)
    rows = [line.rstrip() for line in text.splitlines()]
    assert any(row.endswith("Survey       1/1 API · 3 findings · 0s") for row in rows)
    assert "Survey       done · 1 component · 3 findings · 0s · ≈ USD 0.50 · total USD 0.50 of 20.00 spent" in text
    assert any(row.endswith("Code checks  1/1 API · AuthZ · 0s") for row in rows)
    assert "Code checks  done · 0s · ≈ USD 0.25 · total USD 0.75 of 20.00 spent" in text
    # The phase's end shows the same total as its last step; a log gets no colour codes.
    assert "≈ USD 0.75 · total USD 0.75 of 20.00 spent" in lines[-1]
    assert "\033" not in text


@pytest.mark.parametrize("limit", [{}, {"total_usd": None, "max_usd": None}], ids=["costs hidden", "subscription"])
def test_a_run_without_usd_amounts_shows_no_budget_figure(limit):
    lines = []
    console = _AssessmentConsole(False, lines.append, clock=lambda: 100.0, live=False, show_costs=False)
    _threat_analysis(console, **limit)
    assert " of 20.00" not in "\n".join(lines) and "USD" not in "\n".join(lines)


@pytest.mark.parametrize("columns", [80, 90, 100, 110, 120, 130, 140])
def test_a_terminal_keeps_the_budget_figure_whole_and_colours_only_its_amount(columns):
    lines = []
    console = _AssessmentConsole(False, lines.append, clock=lambda: 100.0, live=False, show_costs=True)
    console.st, console.columns = Style(True), lambda: columns
    _threat_analysis(console)
    text = "\n".join(lines)
    for amount in ("USD 0.50", "USD 0.75"):
        assert f"{console.st(amount, 'accent')} of 20.00 spent" in text
    assert "\xa0" not in text


def test_a_warning_line_keeps_its_colour_and_a_stop_names_the_same_figure():
    lines = []
    console = _AssessmentConsole(False, lines.append, clock=lambda: 100.0, live=False, show_costs=True)
    console.st = Style(True)
    console.step("Matching abuse cases")
    console.record("⚠", "1/1 API · no result (budget) · 0s · USD 0.75 of 20.00 spent")
    amount, rest = console.st("USD 0.75", "accent"), console.st(" of 20.00 spent", "warn")
    assert "\033[33m1/1 API" in lines[-1] and f"{amount}{rest}" in lines[-1]
    budget = SimpleNamespace(calls=3, subscription=False, settled_usd=0.75, max_usd=20.0, api_prices=True)
    _AssessmentProgress.show_costs, _AssessmentProgress.budget = True, budget
    try:
        assert _AssessmentProgress.cost_row() == (
            "Used",
            "USD 0.75 of 20.00 used at API prices; a call still running is not counted",
        )
    finally:
        _AssessmentProgress.show_costs, _AssessmentProgress.budget = False, None


@pytest.mark.parametrize("enabled", [False, True])
@pytest.mark.parametrize("spent", [None, 1.5])
def test_completion_preserves_counts_and_accounting(enabled, spent):
    outcome = {
        "show_costs": enabled,
        "spent_usd": spent,
        "calls": 5,
        "reused_calls": 1,
        "reused_usd": 0.2 if spent is not None else None,
        "redone_calls": 2,
        "redone_usd": 0.4 if spent is not None else None,
        "usage": {
            "models": {
                "m1": {"calls": 2, "usd": 0.6 if spent is not None else None, "input": 1200},
                "m2": {"calls": 1, "input": 300},
            },
            "unitemised_calls": 2,
            "unitemised_usd": 0.7 if spent is not None else None,
        },
    }
    original = copy.deepcopy(outcome)
    rows = controller._completion_cost_rows(outcome)
    text = "\n".join(row[1] for row in rows)
    assert rows[0][0] == ("Cost" if enabled else "Usage")
    assert "5 model calls" in text and "2k tokens" in text and "1 call reused" in text
    assert "2 calls of an earlier attempt redone after the plugin change" in text
    assert ("USD" in text) is enabled
    if enabled and spent is None:
        assert "USD cost unavailable" in text
        assert "USD 0.00" not in text
    if enabled and spent is not None:
        assert "≈ USD 1.50" in text and "USD 0.20 of the total" in text and "USD 0.40 of the total" in text
    assert outcome == original


@pytest.mark.parametrize("available", [1.0, 3.0])
def test_verification_estimate_without_costs_keeps_budget_coverage(available):
    from tests.test_verification_budget import _Budget, _Jobs

    jobs = _Jobs(_Budget(0.5, available))
    text = assessment_test_cases._budget_statement(jobs, 4, ["AuthZ"], 1, show_costs=False)
    assert "4 jobs" in text and "USD" not in text
    assert ("marked incomplete" in text) is (available < 2)
    assert bool(jobs.notes) is (available < 2)
    assert all("USD" not in note for note in jobs.notes)


def test_retry_and_resume_details_hide_costs_without_hiding_work():
    retries = [{"reason": "server_error", "paid": True, "usd": 0.5}]
    assert "USD" not in controller._assessment_retry_warning(retries, show_costs=False)
    assert "USD 0.50" in controller._assessment_retry_warning(retries, show_costs=True)
    budget = SimpleNamespace(subscription=False, calls=3, spent_usd=0.5)
    state = SimpleNamespace(
        resume=True, state={"started_at": 100, "expires_at": 200}, worked_before=50, runtime_changed=False
    )
    _, text = controller._assessment_continuation(state, budget, show_costs=False)
    assert "3 model calls used" in text and "deadline" in text and "USD" not in text
    # A new run that reuses an unfinished run's steps counts what they cost, in model calls when costs are hidden.
    reused = SimpleNamespace(
        resume=False,
        reused_run_started=100,
        reused_run_calls=6,
        reused_run_usd=0.5,
        resume_blocker=None,
        worked_before=50,
    )
    key, text = controller._assessment_continuation(reused, budget, show_costs=False)
    assert key == "Earlier run" and "6 model calls, counted toward the limit" in text and "USD" not in text
    reused.resume_blocker = "the assessment settings changed since it started"
    key, text = controller._assessment_continuation(reused, budget, show_costs=False)
    assert key == "Resumed" and "6 model calls used" in text and "USD" not in text


@pytest.mark.parametrize("api_prices", [False, True])
@pytest.mark.parametrize("enabled", [False, True])
def test_budget_skip_details_keep_coverage_and_respect_cost_visibility(enabled, api_prices):
    budget = SimpleNamespace(subscription=False, calls=3, spent_usd=0.5, max_usd=5.0, api_prices=api_prices)
    gaps = [{"role": "ms_renderer", "selector": "summary"}]
    text = controller._budget_skip_info(gaps, [], budget, show_costs=enabled)
    assert "did not run" in text and "deterministic replacements are used" in text
    used = "used at API prices" if api_prices else "spent"
    assert (f"USD 0.50 of 5.00 {used}" in text) is enabled
    if not enabled:
        assert "3 model calls" in text and "USD" not in text


@pytest.mark.parametrize(
    "limits, reserve", [((None,), "budget"), (("time",), "time"), ((None, "time"), "budget and time")]
)
def test_budget_skip_details_name_the_reserve_that_ran_short(limits, reserve):
    budget = SimpleNamespace(subscription=False, calls=3, spent_usd=0.5, max_usd=5.0, api_prices=False)
    gaps = [
        {"role": "ms_renderer", "selector": f"summary:{number}", **({"limit": limit} if limit else {})}
        for number, limit in enumerate(limits)
    ]
    text = controller._budget_skip_info(gaps, [], budget)
    assert f"to keep the {reserve} reserve for the report" in text


@pytest.mark.parametrize("enabled", [False, True])
def test_saved_console_summary_respects_cost_visibility(tmp_path, enabled):
    from runtime.assessment_state import WORK_NAME

    directory = tmp_path / WORK_NAME
    directory.mkdir()
    (tmp_path / "appsec-assessment.yaml").write_text("threats: []\n")
    outcome = {
        "output": str(tmp_path),
        "repositories": ["solo"],
        "deliverables": [],
        "calls": 3,
        "spent_usd": 1.5,
        "show_costs": enabled,
    }
    controller._save_closing(outcome, "1m")
    summary = (directory / controller.ASSESSMENT_SUMMARY_NAME).read_text()
    assert ("USD 1.50" in summary) is enabled
    assert "3 model calls" in summary
    assert outcome["spent_usd"] == 1.5


@pytest.mark.parametrize("api_key,override,expected", [(False, False, False), (False, True, True), (True, False, True)])
def test_offline_assessment_applies_visibility_and_keeps_real_accounting(
    tmp_path, monkeypatch, capsys, api_key, override, expected
):
    from tests.test_multi_repo_assessment import _assess

    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setenv("CLAUDE_CODE_OAUTH_TOKEN", "synthetic-oauth-token")  # A subscription sign-in.
    if api_key:
        monkeypatch.setenv("ANTHROPIC_API_KEY", "synthetic-api-key")
    extra = ("--no-pdf", "--non-interactive", *(["--show-costs"] if override else []))
    outcome, _, _ = _assess(tmp_path, monkeypatch, ("solo",), extra, progress=None)
    assert outcome["show_costs"] is expected
    assert outcome["spent_usd"] > 0 and outcome["calls"] > 0
    text = capsys.readouterr().err
    assert ("≈ USD" in text) is expected
    assert "USD 5.00" in text  # The authorized limit stays visible in subscription mode too.
    rows = controller._completion_cost_rows(outcome)
    assert rows[0][0] == ("Cost" if expected else "Usage")


@pytest.mark.parametrize(
    ("harness", "shown"),
    [
        ("claude-cli", "Claude CLI"),
        ("codex-cli", "Codex CLI"),
        ("lite", "LiteLLM gateway"),
        ("bedrock", "Amazon Bedrock API"),
    ],
)
@pytest.mark.parametrize("compact", [False, True])
def test_header_names_the_model_host_before_billing(harness, shown, compact):
    ns = controller._assessment_argument_parser().parse_args(["--repo", "/r", "--output", "/o", "--hard-budget", "5"])
    ns.model_host = harness
    budget = controller._assessment_budget(ns)
    keys = [k for k, _ in controller._assessment_intro(ns, budget, "standard", "Models: m1", "P", compact=compact)]
    rows = dict(controller._assessment_intro(ns, budget, "standard", "Models: m1", "P", compact=compact))
    assert rows["Host"] == shown
    assert keys.index("Host") + 1 == keys.index("Billing")


def test_header_without_a_known_host_has_no_host_row():
    ns = controller._assessment_argument_parser().parse_args(["--repo", "/r", "--output", "/o", "--hard-budget", "5"])
    rows = dict(controller._assessment_intro(ns, controller._assessment_budget(ns), "standard", "Models: m1", "P"))
    assert "Host" not in rows


@pytest.mark.parametrize(
    ("env", "status", "expected"),
    [
        ({}, {"apiProvider": "firstParty"}, "Claude CLI"),
        ({"ANTHROPIC_BASE_URL": "https://api.anthropic.com"}, {}, "Claude CLI"),
        (
            {"ANTHROPIC_BASE_URL": "https://user:secret@ai-gw.example.org:8443/v1/claude?key=x"},
            {"apiProvider": "firstParty"},
            "Claude CLI via gateway ai-gw.example.org",
        ),
        ({}, {"apiProvider": "bedrock"}, "Claude CLI via Amazon Bedrock"),
        ({"CLAUDE_CODE_USE_VERTEX": "1"}, {}, "Claude CLI via Google Vertex"),
        (
            {"ANTHROPIC_BEDROCK_BASE_URL": "https://gw.example.org/bedrock"},
            {"apiProvider": "bedrock"},
            "Claude CLI via Amazon Bedrock, gateway gw.example.org",
        ),
        ({"ANTHROPIC_BASE_URL": "not a url"}, {}, "Claude CLI"),
        ({"ANTHROPIC_FOUNDRY_BASE_URL": "https://gw2.example.org"}, {}, "Claude CLI via gateway gw2.example.org"),
        ({"CLAUDE_CODE_USE_ACME": "true"}, {}, "Claude CLI via acme"),
        ({}, {"apiProvider": "acme"}, "Claude CLI via acme"),
    ],
)
def test_host_row_names_the_gateway_or_cloud_provider_claude_cli_routes_through(monkeypatch, env, status, expected):
    import json
    import subprocess

    from appsec_analyzer.assessment import console

    for name, value in env.items():
        monkeypatch.setenv(name, value)
    import runtime.analyst_host as analyst_host

    # The status query finds its program as every Claude CLI start does.
    monkeypatch.setattr(analyst_host, "claude_executable", lambda command: "/opt/bin/claude")
    monkeypatch.setattr(
        subprocess, "run", lambda *a, **kw: subprocess.CompletedProcess(a, 0, stdout=json.dumps(status).encode())
    )
    console._claude_cli_provider.cache_clear()
    assert controller._model_host_name("claude-cli") == expected


def test_other_hosts_keep_their_fixed_host_names(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "https://gw.example.org")
    assert controller._model_host_name("codex-cli") == "Codex CLI"
    assert controller._model_host_name("lite") == "LiteLLM gateway"


@pytest.fixture
def stopped_run():
    from appsec_analyzer.assessment.console import _AssessmentProgress

    yield _AssessmentProgress
    _AssessmentProgress.budget = None
    _AssessmentProgress.show_costs = False


def _budget(**fields):
    # `spent_usd` also holds what running calls reserved; a stop names only what finished calls cost.
    held = {"spent_usd": 5.456, "settled_usd": 3.456}
    return SimpleNamespace(
        **{"calls": 12, **held, "max_usd": 10.0, "subscription": False, "api_prices": False, **fields}
    )


def test_stop_reports_cost_so_far(stopped_run):
    stopped_run.budget, stopped_run.show_costs = _budget(), True
    assert stopped_run.cost_row() == (
        "Used",
        "USD 3.46 of 10.00 spent; a call still running is not counted",
    )
    assert ("Used", "USD 3.46 of 10.00 spent; a call still running is not counted") in controller._resume_rows()
    assert ("Used", "USD 3.46 of 10.00 spent; a call still running is not counted") in controller._resume_rows(
        capacity=True
    )
    stopped_run.budget = _budget(api_prices=True)
    assert "used at API prices" in stopped_run.cost_row()[1]


def test_stop_without_usd_reports_calls_only(stopped_run):
    stopped_run.budget, stopped_run.show_costs = _budget(subscription=True), True
    assert stopped_run.cost_row() == ("Used", "12 model calls")
    stopped_run.budget, stopped_run.show_costs = _budget(), False
    assert stopped_run.cost_row() == ("Used", "12 model calls")


def test_stop_before_first_call_reports_no_cost(stopped_run):
    assert stopped_run.cost_row() is None
    stopped_run.budget = _budget(calls=0, spent_usd=0.0)
    assert stopped_run.cost_row() is None
    assert all(row[0] != "Used" for row in controller._resume_rows())


@pytest.mark.parametrize(
    ("base_url", "expected"),
    [
        ("https://aigateway.example.internal/anthropic", True),
        ("https://api.anthropic.com", False),
        (None, False),
    ],
)
def test_claude_cli_gateway_means_api_billing_when_the_cli_reports_a_first_party_login(monkeypatch, base_url, expected):
    """A gateway token is often invisible to 'auth status', which then reports a first-party login."""
    import json
    import subprocess

    import runtime.analyst_host as analyst_host

    from appsec_analyzer.assessment import console

    console._claude_cli_bills_api.cache_clear()
    for name in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL"):
        monkeypatch.delenv(name, raising=False)
    if base_url:
        monkeypatch.setenv("ANTHROPIC_BASE_URL", base_url)
    status = {"loggedIn": True, "authMethod": "claude.ai", "apiProvider": "firstParty"}
    monkeypatch.setattr(analyst_host, "claude_executable", lambda command: "/opt/bin/claude")
    monkeypatch.setattr(
        subprocess, "run", lambda *a, **kw: subprocess.CompletedProcess(a, 0, stdout=json.dumps(status).encode())
    )
    assert console.api_billing("claude-cli") is expected
    assert console.usd_at_api_prices("claude-cli") is (not expected)


@pytest.mark.parametrize(("oauth_token", "expected"), [(True, False), (False, True)])
def test_unreadable_sign_in_status_means_api_billing_unless_a_subscription_token_is_set(
    monkeypatch, oauth_token, expected
):
    from appsec_analyzer.assessment import console

    console._claude_cli_bills_api.cache_clear()
    for name in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "CLAUDE_CODE_OAUTH_TOKEN"):
        monkeypatch.delenv(name, raising=False)
    if oauth_token:
        monkeypatch.setenv("CLAUDE_CODE_OAUTH_TOKEN", "synthetic-oauth-token")
    # The conftest points Claude CLI at a program that does not exist, so no status can be read.
    assert console.api_billing("claude-cli") is expected
    assert console.usd_at_api_prices("claude-cli") is (not expected)
