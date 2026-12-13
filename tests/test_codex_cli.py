"""Codex adapter contracts with artificial local hosts; no model access."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest
from runtime.analyst_host import HostCancelled, HostReply, HostTimeout, TransportError
from runtime.assessment_jobs import AssessmentBudget
from runtime.multi_repo_discovery import BudgetExhausted

from appsec_analyzer import cli, codex_cli, profiles

FEATURES = {
    name: False for name in ("shell_tool", "hooks", "apps", "plugins", "multi_agent", "skip_host_skill_discovery")
}


def events(payload, *, object_schema=False):
    def generic(value):
        if isinstance(value, dict):
            return {"entries": [{"key": k, "value": generic(v)} for k, v in value.items()]}
        if isinstance(value, list):
            return [generic(v) for v in value]
        return value

    structured = generic(payload)
    if object_schema:
        structured = {"__extra": [{"key": k, "value": generic(v)} for k, v in payload.items()]}
    return b"\n".join(
        json.dumps(e).encode()
        for e in [
            {"type": "thread.started", "thread_id": "fixture"},
            {"type": "turn.started"},
            {
                "type": "item.completed",
                "item": {"type": "agent_message", "text": json.dumps({"payload": structured})},
            },
            {"type": "turn.completed", "usage": {"input_tokens": 10, "output_tokens": 10}},
        ]
    )


@pytest.fixture
def transport(tmp_path):
    return codex_cli.CodexCliTransport(
        tmp_path, "gpt-6.1-sol", "medium", {"executable": "codex", "version": "0.163.0", "features": FEATURES}
    )


def test_structured_reply_and_isolated_configuration(transport, monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "test-only-key")
    monkeypatch.setenv("CODEX_API_KEY", "test-only-other-key")
    monkeypatch.setenv("OPENAI_BASE_URL", "https://example.invalid")
    seen = {}

    def run(argv, **kwargs):
        seen.update(argv=argv, **kwargs)
        assert Path(kwargs["cwd"]).is_dir()
        schema = Path(argv[argv.index("--output-schema") + 1])
        assert json.loads(schema.read_text())["additionalProperties"] is False
        return 0, events({"artifact": None}, object_schema=True), b""

    monkeypatch.setattr(codex_cli, "_run", run)
    result = transport.invoke("trusted", "source", {"type": "object"}, 5, lambda: False)
    assert result.payload == {"artifact": None} and result.usd is None
    assert seen["data"] == b"source"
    assert not {"OPENAI_API_KEY", "CODEX_API_KEY", "OPENAI_BASE_URL"} & seen["env"].keys()
    assert "--ignore-user-config" in seen["argv"] and "--ephemeral" in seen["argv"]
    assert 'forced_login_method="chatgpt"' in seen["argv"]
    assert 'model_provider="appsec_chatgpt"' in seen["argv"]
    assert 'web_search="disabled"' in seen["argv"]
    assert "model_providers.appsec_chatgpt.requires_openai_auth=true" in seen["argv"]
    assert "model_providers.appsec_chatgpt.supports_websockets=false" in seen["argv"]
    assert "model_providers.appsec_chatgpt.request_max_retries=0" in seen["argv"]
    assert "model_providers.appsec_chatgpt.stream_max_retries=0" in seen["argv"]
    assert "model_providers.appsec_chatgpt.stream_idle_timeout_ms=60000" in seen["argv"]
    assert not Path(seen["cwd"]).exists()


def test_controller_prompt_reaches_codex_without_losing_text(transport, monkeypatch):
    from runtime.assessment_host import Prompt, _prompt

    prompt = _prompt({"context": {"name": "artificial café"}, "source_slices": []})
    assert isinstance(prompt, Prompt)
    seen = []

    def run(argv, **kwargs):
        seen.append(kwargs["data"])
        return 0, events({"ok": True}), b""

    monkeypatch.setattr(codex_cli, "_run", run)
    reply = transport.invoke("trusted", prompt, {}, 5, lambda: False)
    assert reply.payload == {"ok": True}
    assert seen == [str(prompt).encode("utf-8")]


@pytest.mark.parametrize("prompt", [None, 123, True, b"source", {"source": "text"}, ["source"]])
def test_nontext_prompts_are_rejected_before_cli_start(transport, monkeypatch, prompt):
    monkeypatch.setattr(codex_cli, "_run", lambda *a, **k: pytest.fail("invalid prompt must not start CLI"))
    with pytest.raises(TransportError, match="Invalid Codex request"):
        transport.invoke("trusted", prompt, {}, 5, lambda: False)


@pytest.mark.parametrize(
    "reply",
    [
        b"{}",
        b"[]",
        b"not json",
        b"[" * 2000,
        events({}) + b"\n" + events({}),
        events({}).replace(b"agent_message", b"command_execution"),
        events({}).replace(b"turn.completed", b"turn.started"),
    ],
)
def test_invalid_or_tool_output_is_rejected(transport, monkeypatch, reply):
    monkeypatch.setattr(codex_cli, "_run", lambda *a, **k: (0, reply, b""))
    with pytest.raises(TransportError, match="Invalid Codex structured"):
        transport.invoke("trusted", "source", {}, 5, lambda: False)


def test_commentary_before_final_structured_reply_is_accepted(transport, monkeypatch):
    lines = events({"ok": True}).splitlines()
    commentary = json.dumps(
        {
            "type": "item.completed",
            "item": {"type": "agent_message", "text": "PRIVATE commentary before the answer"},
        }
    ).encode()
    reply = b"\n".join(lines[:2] + [commentary] + lines[2:])
    monkeypatch.setattr(codex_cli, "_run", lambda *a, **k: (0, reply, b""))
    assert transport.invoke("trusted", "source", {}, 5, lambda: False).payload == {"ok": True}


@pytest.mark.parametrize("cached", [0, 6, 10])
def test_token_usage_reaches_budget_and_console_without_inventing_usd(transport, monkeypatch, cached):
    from appsec_analyzer.assessment.console import usage_text

    rows = [json.loads(line) for line in events({"ok": True}).splitlines()]
    rows[-1]["usage"]["cached_input_tokens"] = cached
    monkeypatch.setattr(codex_cli, "_run", lambda *a, **k: (0, b"\n".join(json.dumps(r).encode() for r in rows), b""))
    budget = subscription_budget()
    before = budget.usage_mark()
    reply = budget.invoke(lambda _: transport, "trusted", "source", {}, 5, lambda: False)
    assert reply.usd is None
    assert reply.usage == {transport.model: {"input": 10 - cached, "output": 10, "cache_read": cached}}
    assert budget.tokens(reply.usage[transport.model]) == 20
    text = usage_text(before, budget.usage_mark(), show_costs=True)
    assert "20 tokens" in text and "USD cost unavailable" in text


@pytest.mark.parametrize(
    "usage",
    [
        None,
        {},
        {"input_tokens": True, "output_tokens": 1},
        {"input_tokens": -1, "output_tokens": 1},
        {"input_tokens": 1, "output_tokens": 1, "cached_input_tokens": 2},
        {"input_tokens": 1, "output_tokens": "private"},
        {"input_tokens": 2**54, "output_tokens": 1},
    ],
)
def test_invalid_optional_usage_does_not_break_a_valid_answer(transport, monkeypatch, usage):
    rows = [json.loads(line) for line in events({"ok": True}).splitlines()]
    rows[-1]["usage"] = usage
    monkeypatch.setattr(codex_cli, "_run", lambda *a, **k: (0, b"\n".join(json.dumps(r).encode() for r in rows), b""))
    reply = transport.invoke("trusted", "source", {}, 5, lambda: False)
    assert reply.payload == {"ok": True} and reply.usage is None and reply.usd is None


def test_payload_failure_retains_structural_detail_through_budget_and_diagnostics(transport, monkeypatch, tmp_path):
    from runtime.assessment_diagnostics import DiagnosticLog, failure_fields, transport_summary

    rows = [json.loads(line) for line in events({}).splitlines()]
    rows[2]["item"]["text"] = json.dumps({"payload": {"identifier": "PRIVATE_MODEL_TEXT"}})
    monkeypatch.setattr(codex_cli, "_run", lambda *a, **k: (0, b"\n".join(json.dumps(r).encode() for r in rows), b""))
    log = DiagnosticLog(tmp_path / "diagnostics", "assessment-test")
    budget = subscription_budget()
    schema = {
        "type": "object",
        "required": ["identifier"],
        "additionalProperties": False,
        "properties": {"identifier": {"type": "string", "pattern": "^id-[0-9]+$"}},
    }
    with pytest.raises(TransportError) as caught:
        budget.invoke(
            lambda _: log.job("architecture_analyst", "synthetic").wrap(transport),
            "trusted",
            "source",
            schema,
            5,
            lambda: False,
        )
    assert failure_fields(caught.value)["response_issue"] == {
        "kind": "schema",
        "rule": "pattern",
        "path": "/payload/identifier",
    }
    assert "pattern" in transport_summary(caught.value) and "/payload/identifier" in transport_summary(caught.value)
    text = log.path.read_text()
    assert '"rule": "pattern"' in text and "PRIVATE" not in text
    assert budget.calls == 1  # Malformed replies are still never blindly retried.


@pytest.mark.parametrize(
    "change,reason",
    [
        ("stream", "invalid_response_stream"),
        ("envelope", "invalid_response_envelope"),
        ("payload", "invalid_response_payload"),
        ("tool", "unexpected_host_item"),
        ("invalid_text", "unexpected_host_item"),
        ("incomplete", "incomplete_response"),
        ("late_message", "incomplete_response"),
    ],
)
def test_response_failure_classification_is_safe_and_never_uses_earlier_answer(transport, monkeypatch, change, reason):
    from runtime.assessment_diagnostics import failure_fields, transport_summary

    rows = [json.loads(line) for line in events({"ok": True}).splitlines()]
    item = {"type": "item.completed", "item": {"type": "agent_message", "text": "PRIVATE_RESPONSE"}}
    if change == "stream":
        rows.append("PRIVATE_RESPONSE")
    elif change == "incomplete":
        rows.pop()
    elif change == "late_message":
        rows.append(item)
    else:
        if change == "payload":
            item["item"]["text"] = json.dumps(
                {
                    "payload": {
                        "entries": [{"key": "private", "value": "PRIVATE_RESPONSE"}, {"key": "private", "value": 1}]
                    }
                }
            )
        elif change == "tool":
            item["item"]["type"] = "command_execution"
        elif change == "invalid_text":
            item["item"]["text"] = {"private": "PRIVATE_RESPONSE"}
        rows.insert(-1, item)
    reply = b"\n".join(json.dumps(row).encode() for row in rows)
    monkeypatch.setattr(codex_cli, "_run", lambda *a, **k: (0, reply, b"PRIVATE_STDERR"))
    with pytest.raises(TransportError) as caught:
        transport.invoke("trusted", "source", {}, 5, lambda: False)
    expected = {"reason": reason, "exit_code": 0}
    if change == "payload":
        expected["response_issue"] = {"kind": "duplicate_member", "path": "/payload/entries/1"}
    assert failure_fields(caught.value) == expected
    assert reason in transport_summary(caught.value)
    assert "PRIVATE" not in str(caught.value) + transport_summary(caught.value)


def test_usage_limit_is_redacted_and_has_no_optional_fallback(transport, monkeypatch):
    failure = json.dumps({"type": "turn.failed", "error": {"message": "usage_limit_reached SOURCE_SECRET"}}).encode()
    monkeypatch.setattr(codex_cli, "_run", lambda *a, **k: (1, failure, b"private stderr"))
    with pytest.raises(TransportError) as caught:
        transport.invoke("trusted", "source", {}, 5, lambda: False)
    assert caught.value.reason == "quota_exhausted"
    assert "SOURCE_SECRET" not in str(caught.value)


@pytest.mark.parametrize("exit_code,terminal", [(0, None), (1, None), (0, "turn.failed"), (0, "error")])
def test_reconnect_notice_does_not_override_terminal_outcome(transport, monkeypatch, exit_code, terminal):
    rows = [json.loads(line) for line in events({"ok": True}).splitlines()]
    rows.insert(2, {"type": "error", "message": "Reconnecting... 1/5 (PRIVATE provider detail)"})
    if terminal:
        rows.insert(-1, {"type": terminal, "message": "PRIVATE terminal failure"})
    monkeypatch.setattr(
        codex_cli, "_run", lambda *a, **k: (exit_code, b"\n".join(json.dumps(r).encode() for r in rows), b"")
    )
    if not terminal and exit_code == 0:
        assert transport.invoke("trusted", "source", {}, 5, lambda: False).payload == {"ok": True}
    else:
        with pytest.raises(TransportError):
            transport.invoke("trusted", "source", {}, 5, lambda: False)


@pytest.mark.parametrize(
    "message,reason",
    [
        ("stream disconnected before completion: stream closed before response.completed", "stream_disconnected"),
        ("stream disconnected before completion: idle timeout waiting for SSE", "connection_timeout"),
        ("error sending request for url (PRIVATE)", "connection_failed"),
        ("certificate verify failed", "tls_error"),
        ("model_not_found", "model_unavailable"),
        ("The model gpt-example is not supported for this account", "model_unavailable"),
        ("Invalid schema: look-around, including look-ahead and look-behind, is not supported", "invalid_request"),
        ("invalid_json_schema: parameter does not exist", "invalid_request"),
        ("invalid_request_error: model output format is not supported", "invalid_request"),
        ("Rate limit reached", "rate_limit"),
        ("usage_limit_reached", "quota_exhausted"),
        ("401 unauthorized", "authentication_failed"),
        ("unrecognized argument", "host_arguments"),
        ("Error loading config.toml: reserved built-in provider IDs", "host_configuration"),
    ],
)
@pytest.mark.parametrize("channel", ["stdout", "stderr"])
def test_provider_failure_is_classified_from_events_or_stderr(transport, monkeypatch, message, reason, channel):
    from runtime.assessment_diagnostics import failure_fields, transport_summary

    private = message + " PRIVATE_SOURCE https://private.invalid/?token=PRIVATE_TOKEN\u001b"
    stream = json.dumps({"type": "turn.failed", "error": {"message": private}}).encode()
    monkeypatch.setattr(
        codex_cli,
        "_run",
        lambda *a, **k: (1, stream if channel == "stdout" else b"", private.encode() if channel == "stderr" else b""),
    )
    with pytest.raises(TransportError) as caught:
        transport.invoke("trusted", "source", {}, 5, lambda: False)
    assert failure_fields(caught.value) == {"reason": reason, "exit_code": 1}
    assert reason in transport_summary(caught.value)
    assert "PRIVATE" not in str(caught.value) + transport_summary(caught.value)


def test_reconnect_activity_is_visible_and_contains_no_provider_text(transport):
    from orchestrator.orchestration_controller import _ReportedTransport

    reports = []
    reported = _ReportedTransport(transport, reports.append)
    event = {"type": "error", "message": "Reconnecting... 2/5 (PRIVATE_SOURCE\u001b)"}
    statuses = []
    codex_cli._activity(json.dumps(event).encode(), statuses.append)
    assert statuses == [{"type": "host_activity", "phase": "reconnecting", "attempt": 2, "limit": 5}]
    reported._observe(statuses[0])
    assert reports == ["host connection interrupted; reconnecting"]
    assert "host connection interrupted; reconnecting" in reported.state()
    assert "PRIVATE" not in json.dumps(statuses) + reported.state()
    for message in ("Reconnecting... 0/5", "Reconnecting... 6/5", "Reconnecting... 1/100", "PRIVATE"):
        codex_cli._activity(json.dumps({"type": "error", "message": message}).encode(), statuses.append)
    assert len(statuses) == 1


def test_activity_is_streamed_before_completion_without_model_text(transport, monkeypatch, tmp_path):
    from orchestrator.orchestration_controller import _ReportedTransport

    release = tmp_path / "activity-observed"
    reasoning = (
        json.dumps({"type": "item.started", "item": {"type": "reasoning", "text": "PRIVATE_SOURCE\u001b"}}).encode()
        + b"\n"
    )
    output = events({"ok": "\u20ac"})
    script = (
        "import os, pathlib, time\n"
        f"os.write(1, {reasoning[:15]!r})\n"
        "time.sleep(0.05)\n"
        f"os.write(1, {reasoning[15:]!r})\n"
        "end = time.monotonic() + 3\n"
        f"while not pathlib.Path({str(release)!r}).exists():\n"
        " if time.monotonic() > end: raise SystemExit(9)\n"
        " time.sleep(0.01)\n"
        f"os.write(1, {output!r})\n"
    )
    monkeypatch.setattr(transport, "argv", lambda *args: [sys.executable, "-c", script])
    reported = _ReportedTransport(transport, lambda text: None)
    # Codex may stay silent for a whole call, so the first state claims nothing about a response.
    assert reported.state() == "model call is running"
    statuses = []

    def observe(event):
        statuses.append(event)
        reported._observe(event)
        if event["phase"] == "thinking":
            assert reported.state() == "thinking"
            release.touch()

    transport.on_event = observe
    reply = reported.invoke("trusted", "source", {}, 5, lambda: False)
    assert reply.payload == {"ok": "\u20ac"}
    assert statuses[0] == {"type": "host_activity", "phase": "thinking"}
    assert statuses[1] == {
        "type": "host_activity",
        "phase": "writing",
        "characters": len(json.loads(events({"ok": "\u20ac"}).splitlines()[2])["item"]["text"]),
    }
    assert len(statuses) == 2
    assert "PRIVATE_SOURCE" not in json.dumps(statuses)
    assert reported.state().startswith("writing (~")


def test_activity_ignores_invalid_untrusted_and_stderr_events(tmp_path):
    statuses = []
    lines = [
        b"[]",
        b"not json",
        b"[" * 2000,
        b'{"type":"item.updated","type":"item.started","item":{"type":"reasoning"}}',
        b'{"type":"item.updated","item":{"type":"command_execution","text":"PRIVATE"}}',
        b'{"type":"item.updated","item":{"type":"agent_message","text":123}}',
        b'{"type":"item.updated","item":{"type":"agent_message","text":"\xe2\x82\xacPRIVATE"}}',
    ]
    data = b"\n".join(lines)
    split = data.index(b"\xe2") + 1
    script = (
        "import os, time\n"
        'os.write(2, b\'{"type":"item.started","item":{"type":"reasoning"}}\\n\')\n'
        f"os.write(1, {data[:split]!r})\n"
        "time.sleep(0.05)\n"
        f"os.write(1, {data[split:]!r})\n"
    )
    code, out, _ = codex_cli._run(
        [sys.executable, "-c", script], cwd=tmp_path, env=codex_cli.environment(), on_event=statuses.append
    )
    assert code == 0 and out == data
    assert statuses == [{"type": "host_activity", "phase": "writing", "characters": 8}]


def test_activity_callback_failure_does_not_change_reply(transport, monkeypatch):
    def broken(event):
        raise RuntimeError("observer unavailable")

    transport.on_event = broken
    payload = events({"ok": True})
    monkeypatch.setattr(transport, "argv", lambda *args: [sys.executable, "-c", f"import os; os.write(1, {payload!r})"])
    assert transport.invoke("trusted", "source", {}, 5, lambda: False).payload == {"ok": True}


def test_request_capacity_includes_instructions_schema_and_utf8(transport, monkeypatch):
    system, schema = "trusted \u20ac", {"type": "object", "description": "\u20ac"}
    capacity = codex_cli.prompt_capacity(system, schema)
    assert (
        capacity
        + len(codex_cli._instructions(system).encode())
        + len(json.dumps(codex_cli.CodexSchema(schema).schema, separators=(",", ":")).encode())
    ) == codex_cli.MAX_REQUEST_BYTES
    calls = []
    monkeypatch.setattr(
        codex_cli, "_run", lambda *args, **kwargs: (calls.append(kwargs) or 0, events({}, object_schema=True), b"")
    )
    # Admission counts encoded bytes, including the trusted instructions.
    transport.invoke(system, "\u20ac" + "x" * (capacity - 3), schema, 5, lambda: False)
    assert len(calls) == 1
    with pytest.raises(TransportError) as caught:
        transport.invoke(system, "\u20ac" + "x" * (capacity - 2), schema, 5, lambda: False)
    assert caught.value.reason == "request_too_large" and len(calls) == 1


@pytest.mark.parametrize("budget,expected", [(None, 0), (20, 2)])
@pytest.mark.parametrize("command", ["assess"])
@pytest.mark.parametrize("parallel", [None, 1])
def test_public_subscription_selection(tmp_path, monkeypatch, budget, expected, command, parallel):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setattr(codex_cli, "preflight", lambda **kwargs: {"version": "0.163.0"})
    from orchestrator import orchestration_controller as controller

    observed = {}

    def assess(args, **kwargs):
        observed.update(args=args, profile=kwargs["run_profile"])
        ns, _ = controller._assessment_argument_parser().parse_known_args(args)
        assert controller._assessment_budget(ns, subscription=True).max_parallel == (parallel or 4)
        return 0

    monkeypatch.setattr(controller, "assess_main", assess)
    args = [command, "--repo", str(tmp_path), "--profile", "codex-cli", "--max-calls", "50"]
    if parallel is not None:
        args += ["--max-parallel", str(parallel)]
    if budget is not None:
        args += ["--budget", str(budget)]
    assert cli.main(args) == expected
    if not expected:
        assert "--hard-budget" not in observed["args"]
        assert observed["profile"]["settings"]["max_calls"] == 50
        assert observed["profile"]["settings"]["budget"] is None
        assert observed["profile"]["settings"]["max_parallel"] == (parallel or 4)


def test_subscription_profiles_reject_unenforceable_options(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    with pytest.raises(profiles.ProfileError, match="max_output_tokens"):
        profiles.resolve_model({"model": "gpt-sol", "max_output_tokens": 10}, "codex-cli")
    with pytest.raises(profiles.ProfileError, match="only with codex-cli"):
        profiles.resolve_scan("codex", max_calls=20)
    with pytest.raises(profiles.ProfileError, match="max_calls"):
        profiles.resolve_scan("codex-cli", max_calls=0)


def subscription_budget(**kwargs):
    return AssessmentBudget(None, None, kwargs.pop("max_calls", 10), 3600, spent_usd=None, subscription=True, **kwargs)


def test_subscription_counts_calls_and_preserves_completion_reserve():
    budget = subscription_budget(max_calls=3)
    budget.plan_completion()

    class Host:
        def invoke(self, *args):
            return HostReply({"ok": True}, None)

    with budget.job("optional", "architect_reviewer", True):
        assert budget.invoke(lambda ceiling: Host(), "", "", {}, 5, lambda: False).usd is None
        with pytest.raises(BudgetExhausted):
            budget.invoke(lambda ceiling: pytest.fail("reserved call dispatched"), "", "", {}, 5, lambda: False)
    assert budget.calls == 1 and budget.spent_usd is None and not budget.failed
    with budget.job("stage2:security-architecture", "secarch_renderer", False):
        budget.invoke(lambda ceiling: Host(), "", "", {}, 5, lambda: False)
    assert budget.calls == 2


def test_subscription_rejects_monetary_reply_and_counts_failure():
    budget = subscription_budget()

    class Host:
        def invoke(self, *args):
            return HostReply({}, 1.0)

    with pytest.raises(TransportError, match="unexpected monetary"):
        budget.invoke(lambda ceiling: Host(), "", "", {}, 5, lambda: False)
    assert budget.calls == 1 and budget.failed


@pytest.mark.parametrize(
    "mode,exception", [("timeout", HostTimeout), ("cancel", HostCancelled), ("overflow", TransportError)]
)
def test_bounded_process_execution(tmp_path, mode, exception):
    code = "import time; time.sleep(10)" if mode != "overflow" else "import sys; sys.stdout.write('x'*2000000)"
    stop = lambda: mode == "cancel"
    with pytest.raises(exception):
        codex_cli._run(
            [sys.executable, "-c", code], cwd=tmp_path, env=codex_cli.environment(), timeout_s=1, should_stop=stop
        )


def test_preflight_rejects_api_login_and_incompatible_versions(tmp_path, monkeypatch):
    monkeypatch.setattr(codex_cli.shutil, "which", lambda _: "/fixture/codex")

    def run(argv, **kwargs):
        if "--version" in argv:
            return 0, b"codex-cli 0.163.0\n", b""
        if "--help" in argv:
            return 0, "\n".join(codex_cli.REQUIRED_EXEC_FLAGS).encode(), b""
        if "features" in argv:
            return 0, b"\n".join((k + " stable false").encode() for k in FEATURES), b""
        return 0, b"", b"Logged in using an API key"

    monkeypatch.setattr(codex_cli, "_run", run)
    with pytest.raises(ValueError, match="ChatGPT login"):
        codex_cli.preflight()
    monkeypatch.setattr(codex_cli, "_run", lambda *a, **k: (0, b"codex-cli 0.162.0\n", b""))
    with pytest.raises(ValueError, match="0.163.0 or newer"):
        codex_cli.preflight()


def test_subscription_controller_publishes_validated_reports(tmp_path, monkeypatch):
    from orchestrator import orchestration_controller as controller
    from runtime import multi_repo_scope

    from tests.test_multi_repo_assessment import FullHost
    from tests.test_multi_repo_controller import checkout

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    run = profiles.resolve_scan("codex-cli", depth="quick", max_calls=1111)
    run["cli_version"] = codex_cli.MINIMUM_VERSION
    root, output = tmp_path / "app", tmp_path / "out"
    checkout(root)
    host = FullHost()
    real_admit = multi_repo_scope.admit

    def admit(*args, **kwargs):
        host.scope = real_admit(*args, **kwargs)
        return host.scope

    monkeypatch.setattr(multi_repo_scope, "admit", admit)

    class SubscriptionHost:
        def __init__(self, delegate):
            self.delegate = delegate

        def invoke(self, *args):
            return HostReply(self.delegate.invoke(*args).payload, None)

    dispatched = {}

    def factory(role, model, ceiling):
        assert ceiling is None
        assert model == ("gpt-6-luna" if role == "recon_scanner" else "gpt-6.1-sol")
        dispatched[role] = model
        return SubscriptionHost(host.factory(role, model, 1))

    result = controller.assess_repositories(
        [
            "--repo",
            str(root),
            "--output",
            str(output),
            "--assessment-depth",
            "quick",
            "--trust-mode",
            "trusted",
        ],
        host_factory=factory,
        progress=lambda text: None,
        run_profile=run,
    )
    assert result["status"] == "complete" and result["spent_usd"] is None and result["calls"] > 0
    assert dispatched["recon_scanner"] == "gpt-6-luna"
    assert dispatched["stride_analyzer"] == "gpt-6.1-sol"
    state = json.loads((output / ".assessment-state.json").read_text())
    assert state["schema_version"] == 2 and state["accounting"]["spent_usd"] is None
    assert state["operator_profile"]["adapter"] == "codex-cli"
    assert state["identity"]["limits"]["max_calls"] == 1111
    assert (output / "appsec-assessment.md").is_file()


def test_duplicate_json_fields_are_rejected(transport, monkeypatch):
    # Use an explicit agent message so the duplicate survives JSONL encoding.
    rows = [json.loads(line) for line in events({}).splitlines()]
    rows[2]["item"]["text"] = '{"payload":{},"payload":{}}'
    reply = b"\n".join(json.dumps(row).encode() for row in rows)
    monkeypatch.setattr(codex_cli, "_run", lambda *a, **k: (0, reply, b""))
    with pytest.raises(TransportError, match="Invalid Codex structured"):
        transport.invoke("trusted", "source", {}, 5, lambda: False)


def test_repository_cannot_supply_the_codex_executable(tmp_path, monkeypatch):
    executable = tmp_path / "codex"
    executable.write_text("fixture executable must never run")
    monkeypatch.setattr(codex_cli.shutil, "which", lambda _: str(executable))
    monkeypatch.setattr(codex_cli, "_run", lambda *a, **k: pytest.fail("source-owned executable ran"))
    with pytest.raises(ValueError, match="outside"):
        codex_cli.preflight(repositories=[tmp_path])


@pytest.mark.skipif(sys.platform != "linux", reason="inspect Linux child process state")
def test_timeout_kills_descendants_after_parent_exit(tmp_path):
    import time

    pid_file = tmp_path / "child.pid"
    child = (
        "import os,signal,time;from pathlib import Path;signal.signal(signal.SIGTERM,signal.SIG_IGN);Path("
        + repr(str(pid_file))
        + ").write_text(str(os.getpid()));time.sleep(20)"
    )
    parent = "import subprocess,sys;subprocess.Popen([sys.executable,'-c'," + repr(child) + "])"
    with pytest.raises(HostTimeout):
        codex_cli._run([sys.executable, "-c", parent], cwd=tmp_path, env=codex_cli.environment(), timeout_s=1)
    pid = int(pid_file.read_text())
    for _ in range(20):
        try:
            state = Path(f"/proc/{pid}/stat").read_text().split()[2]
        except (FileNotFoundError, ProcessLookupError):
            break  # reaped between polls
        if state == "Z":
            break
        time.sleep(0.05)
    else:
        pytest.fail("Codex descendant survived the exchange timeout")


def test_controller_selects_codex_transport_and_role_settings(tmp_path, monkeypatch):
    from orchestrator import orchestration_controller as controller

    run = profiles.resolve_scan("codex-cli")
    runtime = {"executable": "/fixture/codex", "features": FEATURES, "version": "0.163.0"}
    monkeypatch.setattr(codex_cli, "preflight", lambda **kwargs: runtime)
    factory = controller._assessment_cli_host_factory(tmp_path, run_profile=run)
    host = factory("stride_analyzer", run["models"]["stride_analyzer"]["model"], None)
    assert isinstance(host, codex_cli.CodexCliTransport)
    assert host.model == "gpt-6.1-sol" and host.effort == "medium"


@pytest.mark.parametrize(
    "version",
    [
        "0.163.0",
        "0.164.0",
        "0.165.0",
        "0.200.0",
        "1.0.0",
        "0.165.0-alpha.1",
        "0.165.0+custom",
        "0.166.0-dev.20261028+local.abc123",
    ],
)
def test_preflight_success_keeps_all_tools_disabled(tmp_path, monkeypatch, version):
    monkeypatch.setattr(codex_cli.shutil, "which", lambda _: "/fixture/codex")

    def run(argv, **kwargs):
        if "--version" in argv:
            return 0, f"codex-cli {version}\n".encode(), b""
        if "--help" in argv:
            return 0, "\n".join(codex_cli.REQUIRED_EXEC_FLAGS).encode(), b""
        if "features" in argv:
            return 0, b"\n".join((k + " stable true").encode() for k in FEATURES), b""
        return 0, b"", b"Logged in using ChatGPT\n"

    monkeypatch.setattr(codex_cli, "_run", run)
    runtime = codex_cli.preflight()
    assert runtime["version"] == version
    assert runtime["features"]["skip_host_skill_discovery"] is True
    assert all(value is False for key, value in runtime["features"].items() if key != "skip_host_skill_discovery")


@pytest.mark.parametrize(
    "output",
    [
        b"codex-cli 0.162.9",
        b"codex-cli 0.162.9-dev",
        b"codex-cli 0.165.0-",
        b"codex-cli 0.165.0+",
        b"codex-cli 0.165.0-dev..1",
        b"codex-cli 00.165.0",
        b"0.165.0",
        b"codex-cli 0.165.0\ninjected",
        b"codex-cli \xff",
    ],
)
def test_compatibility_rejects_old_or_ambiguous_versions(output):
    with pytest.raises(ValueError, match="Codex CLI version"):
        codex_cli.compatible_version(output)


@pytest.mark.parametrize("missing", sorted(codex_cli.REQUIRED_EXEC_FLAGS) + sorted(FEATURES))
def test_preflight_rejects_missing_isolation_capability(monkeypatch, missing):
    monkeypatch.setattr(codex_cli.shutil, "which", lambda _: "/fixture/codex")

    def run(argv, **kwargs):
        if "--version" in argv:
            return 0, b"codex-cli 0.165.0\n", b""
        if "--help" in argv:
            return 0, "\n".join(codex_cli.REQUIRED_EXEC_FLAGS - {missing}).encode(), b""
        if "features" in argv:
            return 0, "\n".join(k + " stable true" for k in FEATURES if k != missing).encode(), b""
        pytest.fail("incompatible CLI must fail before checking login")

    monkeypatch.setattr(codex_cli, "_run", run)
    with pytest.raises(ValueError, match="isolation (options|features) are unavailable"):
        codex_cli.preflight()


def test_preflight_timeout_is_an_actionable_public_error(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(codex_cli.shutil, "which", lambda _: "/fixture/codex")

    def run(*args, **kwargs):
        raise HostTimeout("fixture")

    monkeypatch.setattr(codex_cli, "_run", run)
    assert cli.main(["assess", "--repo", str(tmp_path), "--profile", "codex-cli"]) == 2
    assert "preflight failed" in capsys.readouterr().err


@pytest.mark.parametrize("configured", [None, 1, 4])
def test_custom_subscription_profile_parallel_defaults_and_overrides(tmp_path, monkeypatch, configured):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path))
    root = tmp_path / "appsec-analyzer/profiles"
    root.mkdir(parents=True)
    text = "schema_version: 1\nmodel_profile: codex-cli\n"
    if configured is not None:
        text += f"max_parallel: {configured}\n"
    (root / "review.yaml").write_text(text)
    resolved = profiles.resolve_scan("review")
    assert resolved["settings"]["max_parallel"] == (configured or 4)
    if configured is None:
        assert resolved["origins"]["settings"]["max_parallel"] == "analyzer default"
    assert profiles.resolve_scan("review", max_parallel=1)["settings"]["max_parallel"] == 1
    assert profiles.resolve_scan("review", max_parallel=3)["settings"]["max_parallel"] == 3


@pytest.mark.parametrize("parallel, expected", [(None, 4), (1, 1), (16, 16)])
def test_subscription_controller_parallel_default(parallel, expected):
    from orchestrator import orchestration_controller as controller

    args = ["--repo", "/fixture/repo"]
    if parallel is not None:
        args += ["--max-parallel", str(parallel)]
    ns, _ = controller._assessment_argument_parser().parse_known_args(args)
    assert controller._assessment_budget(ns, subscription=True).max_parallel == expected
    ns.model_host = "copilot-cli"
    assert controller._assessment_budget(ns, subscription=True).max_parallel == (parallel or 2)


def test_cancellation_stops_active_host(tmp_path):
    import time

    started = time.monotonic()
    marker = tmp_path / "started"
    code = "from pathlib import Path;import time;Path(" + repr(str(marker)) + ").touch();time.sleep(20)"
    with pytest.raises(HostCancelled):
        codex_cli._run(
            [sys.executable, "-c", code],
            cwd=tmp_path,
            env=codex_cli.environment(),
            timeout_s=10,
            should_stop=lambda: marker.exists(),
        )
    assert marker.exists() and time.monotonic() - started < 3
