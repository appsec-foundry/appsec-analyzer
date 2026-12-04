"""Offline preflight contracts: no real provider or Git network access."""

from __future__ import annotations

import json
import subprocess
import threading

import pytest

from appsec_analyzer import api_hosts, cli, hosts
from tests.test_api_hosts import _profile


@pytest.fixture
def repository(tmp_path):
    root = tmp_path / "source"
    root.mkdir()
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    return root


def _clone(remote, root):
    """An offline stand-in for the clone: a checkout with one commit."""
    root.mkdir()
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    identity = ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]
    subprocess.run(["git", "-C", str(root), *identity, "commit", "-q", "--allow-empty", "-m", "one"], check=True)


@pytest.fixture
def metadata(monkeypatch):
    class Connection:
        instances = []
        status = 200
        data = b'{"id":"reviewed-model"}'

        def __init__(self, host, address, timeout):
            self.host, self.address, self.timeout = host, address, timeout
            self.requests = []
            self.connected = False
            self.closed = False
            self.instances.append(self)

        def connect(self):
            self.connected = True

        def request(self, *args, **kwargs):
            self.requests.append((args, kwargs))

        def getresponse(self):
            return self

        def read(self, limit):
            return self.data[:limit]

        def close(self):
            self.closed = True

    monkeypatch.setattr(api_hosts, "_PinnedHTTPS", Connection)
    monkeypatch.setattr(api_hosts, "_public_addresses", lambda _: ("203.0.113.5",))
    monkeypatch.setenv("OPENAI_API_KEY", "synthetic-preflight-key")
    return Connection


def test_api_metadata_uses_authenticated_get_and_preserves_destination(metadata):
    assert api_hosts.preflight(_profile()) == "model_metadata"
    connection = metadata.instances[0]
    args, kwargs = connection.requests[0]
    assert args == ("GET", "/v1/models/reviewed-model")
    assert kwargs == {"body": None, "headers": {"Authorization": "Bearer synthetic-preflight-key"}}
    assert connection.host == "api.openai.com" and connection.address == "203.0.113.5"
    assert connection.closed


@pytest.mark.parametrize(
    "status,reason",
    [
        (301, "metadata_request_failed"),
        (401, "authentication_failed"),
        (403, "access_denied"),
        (404, "model_metadata_unavailable"),
        (429, "rate_limit"),
        (503, "metadata_request_failed"),
    ],
)
def test_failed_metadata_never_reads_error_body_or_follows_redirect(metadata, status, reason):
    metadata.status = status
    metadata.read = lambda *a: pytest.fail("error bodies must not be read")
    with pytest.raises(api_hosts.ApiTransportError, match=reason):
        api_hosts.preflight(_profile())
    assert len(metadata.instances) == len(metadata.instances[0].requests) == 1


@pytest.mark.parametrize(
    "data",
    [
        b"{}",
        b'{"id":"other-model"}',
        b"[]",
        b"not json",
        b'{"id":"reviewed-model","id":"other"}',
        b"x" * (api_hosts.MAX_REPLY_BYTES + 1),
    ],
)
def test_bad_or_missing_model_metadata_fails_closed(metadata, data):
    metadata.data = data
    with pytest.raises(api_hosts.ApiTransportError):
        api_hosts.preflight(_profile())


def test_missing_credential_never_connects(metadata, monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY")
    with pytest.raises(api_hosts.ApiTransportError, match="authentication_failed"):
        api_hosts.preflight(_profile())
    assert not metadata.instances


def test_connection_failure_is_redacted(metadata):
    metadata.request = lambda *a, **kw: (_ for _ in ()).throw(OSError("private-token-or-provider-text"))
    with pytest.raises(api_hosts.ApiTransportError) as caught:
        api_hosts.preflight(_profile())
    assert "private-token" not in str(caught.value)


def test_lite_model_list_and_private_pin_are_used(metadata, monkeypatch):
    monkeypatch.setenv("LITELLM_API_KEY", "synthetic-gateway-key")
    metadata.data = b'{"data":[{"id":"reviewed-model"}]}'
    profile = _profile(
        kind="lite",
        endpoint="https://gateway.example/prefix/v1/responses",
        key_env="LITELLM_API_KEY",
        gateway_route_revision="test",
        deployment_id="test",
        pinned_ip="10.20.30.40",
    )
    assert api_hosts.preflight(profile) == "model_metadata"
    assert metadata.instances[0].requests[0][0] == ("GET", "/prefix/v1/models")
    assert metadata.instances[0].address == "10.20.30.40"


def test_bedrock_tls_check_does_not_claim_authentication(metadata, monkeypatch):
    monkeypatch.setenv("AWS_BEARER_TOKEN_BEDROCK", "synthetic-bedrock-key")
    profile = _profile(
        kind="bedrock",
        endpoint="https://bedrock-runtime.eu-central-1.amazonaws.com",
        key_env="AWS_BEARER_TOKEN_BEDROCK",
    )
    assert api_hosts.preflight(profile) == "tls_only"
    assert metadata.instances[0].connected and not metadata.instances[0].requests


def test_dns_timeout_does_not_send_credentials_after_return(metadata, monkeypatch):
    release = threading.Event()
    finished = threading.Event()

    def resolve(host):
        release.wait(timeout=2)
        finished.set()
        return ("203.0.113.5",)

    monkeypatch.setattr(api_hosts, "_public_addresses", resolve)
    monkeypatch.setattr(api_hosts, "PREFLIGHT_SECONDS", 0.01)
    try:
        with pytest.raises(api_hosts.ApiTransportError, match="timeout"):
            api_hosts.preflight(_profile())
    finally:
        release.set()
    assert finished.wait(timeout=1)
    assert not metadata.instances


def test_api_dns_denial_prevents_connection(metadata, monkeypatch):
    def denied(host):
        raise api_hosts.ApiTransportError("destination_denied")

    monkeypatch.setattr(api_hosts, "_public_addresses", denied)
    with pytest.raises(api_hosts.ApiTransportError, match="destination_denied"):
        api_hosts.preflight(_profile())
    assert not metadata.instances


def test_preflight_accepts_and_names_a_directory_without_git(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(hosts, "claude_preflight", lambda: None)
    directory = tmp_path / "plain"
    directory.mkdir()
    assert cli.main(["preflight", "--repo", str(directory)]) == 0
    assert "directory without Git" in capsys.readouterr().err
    assert sorted(directory.iterdir()) == []


def test_preflight_names_a_damaged_git_directory(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(hosts, "claude_preflight", lambda: None)
    (tmp_path / ".git").write_text("gitdir: /nowhere\n")
    assert cli.main(["preflight", "--repo", str(tmp_path)]) == 2
    assert ".git that Git cannot read" in capsys.readouterr().err


def test_cli_preflight_never_clones_or_starts_assessment(repository, monkeypatch, capsys):
    cli._engine_imports()
    from orchestrator import orchestration_controller
    from runtime import remote_repositories

    monkeypatch.setattr(hosts, "claude_preflight", lambda: None)
    monkeypatch.setattr(remote_repositories, "clone", lambda *a: pytest.fail("no clone"))
    monkeypatch.setattr(orchestration_controller, "assess_main", lambda *a, **kw: pytest.fail("no assessment"))
    assert cli.main(["preflight", "--repo", str(repository), "--json", "--quiet"]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    result = json.loads(captured.out)
    assert result["assessment_status"] == "not_run"
    assert result["provider_check"] == "local_configuration"
    assert result["generation_test"] == "not_run"
    assert "unverified" in result["limitations"][0]
    assert sorted(p.name for p in repository.iterdir()) == [".git"]


def test_codex_preflight_displays_completed_checks_and_unverified_access(repository, monkeypatch, capsys):
    from appsec_analyzer import codex_cli

    monkeypatch.setattr(codex_cli, "preflight", lambda **kw: {"version": codex_cli.MINIMUM_VERSION})
    monkeypatch.setattr(codex_cli.CodexCliTransport, "invoke", lambda *a, **kw: pytest.fail("no model call"))
    assert cli.main(["preflight", "--repo", str(repository), "--profile", "codex-cli", "--json"]) == 0
    captured = capsys.readouterr()
    assert json.loads(captured.out)["generation_test"] == "not_run"
    assert captured.err.splitlines() == [
        "Preflight",
        "  ✓ Repository  local Git checkout",
        "  ✓ Codex CLI   0.163.0 · ChatGPT login configured",
        "  · Provider    not tested; no model call before the assessment",
    ]
    assert max(map(len, captured.err.splitlines())) <= 100
    assert str(repository) not in captured.err


def test_preflight_names_each_of_several_repositories(tmp_path, monkeypatch, capsys):
    from appsec_analyzer import codex_cli

    monkeypatch.setattr(codex_cli, "preflight", lambda **kw: {"version": codex_cli.MINIMUM_VERSION})
    roots = []
    for name in ("orders-api", "web-frontend"):
        (tmp_path / name).mkdir()
        subprocess.run(["git", "init", "-q"], cwd=tmp_path / name, check=True)
        roots += ["--repo", str(tmp_path / name)]
    assert cli.main(["preflight", *roots, "--profile", "codex-cli", "--json"]) == 0
    rows = [line.split() for line in capsys.readouterr().err.splitlines()]
    assert ["✓", "Repo", "1/2", "local", "Git", "checkout", "·", "orders-api"] in rows
    assert ["✓", "Repo", "2/2", "local", "Git", "checkout", "·", "web-frontend"] in rows


def test_assessment_preflight_hands_completed_checks_to_the_console(repository, monkeypatch, capsys):
    from appsec_analyzer import codex_cli

    cli._engine_imports()
    from orchestrator import orchestration_controller

    seen = []
    monkeypatch.setattr(codex_cli, "preflight", lambda **kw: {"version": codex_cli.MINIMUM_VERSION})
    monkeypatch.setattr(
        orchestration_controller,
        "assess_main",
        lambda request, **kw: seen.append(request.namespace().preflight_checks) or 0,
    )
    assert cli.main(["assess", "--repo", str(repository), "--profile", "codex-cli"]) == 0
    # Shown by the console under the run summary, not as a block before it.
    assert "Preflight" not in capsys.readouterr().err
    assert seen == [
        (
            ("✓", "Repository", "local Git checkout"),
            ("✓", "Codex CLI", "0.163.0 · ChatGPT login configured"),
            ("·", "Provider", "not tested yet; the first model call in Reconnaissance checks it"),
        )
    ]


def test_preflight_failure_has_no_completed_summary(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(hosts, "claude_preflight", lambda: None)
    assert cli.main(["preflight", "--repo", str(tmp_path / "missing"), "--json"]) == 2
    captured = capsys.readouterr()
    assert "✗ Repository  access check failed" in captured.err
    assert "completed" not in captured.err and "✓" not in captured.err
    assert captured.out == ""


def test_url_preflight_checks_read_access_without_output_or_clone(monkeypatch, capsys):
    cli._engine_imports()
    from runtime import remote_repositories

    seen = []
    monkeypatch.setattr(hosts, "claude_preflight", lambda: None)
    monkeypatch.setattr(remote_repositories, "check_access", lambda remote: seen.append(remote.url))
    monkeypatch.setattr(remote_repositories, "clone", lambda *a: pytest.fail("no clone"))
    assert cli.main(["preflight", "--repo", "https://git.example/team/source.git", "--json"]) == 0
    assert seen == ["https://git.example/team/source.git"]
    assert "source.git" not in capsys.readouterr().out


def test_url_preflight_names_the_url_that_worked(monkeypatch, capsys):
    cli._engine_imports()
    from runtime import remote_repositories

    monkeypatch.setattr(hosts, "claude_preflight", lambda: None)
    monkeypatch.setattr(remote_repositories, "check_access", lambda remote: f"{remote.url}.git")
    assert cli.main(["preflight", "--repo", "https://git.example/team/source", "--json"]) == 0
    assert "remote read access at https://git.example/team/source.git" in capsys.readouterr().err


def test_url_preflight_announces_the_access_check_before_it_runs(monkeypatch, capsys):
    cli._engine_imports()
    from runtime import remote_repositories

    monkeypatch.setattr(hosts, "claude_preflight", lambda: None)
    monkeypatch.delenv("https_proxy", raising=False)
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example:3128")
    shown = []
    monkeypatch.setattr(remote_repositories, "check_access", lambda remote: shown.append(capsys.readouterr().err))
    assert cli.main(["preflight", "--repo", "https://git.example/team/source.git", "--json"]) == 0
    assert "checking read access to git.example via proxy proxy.example:3128" in shown[0]


def test_default_api_preflight_checks_all_models_without_generation(repository, metadata, monkeypatch, capsys):
    from appsec_analyzer import profiles

    def read(self, limit):
        return json.dumps({"id": self.requests[0][0][1].rsplit("/", 1)[-1]}).encode()

    metadata.read = read
    monkeypatch.setattr(api_hosts.ResponsesTransport, "invoke", lambda *a, **kw: pytest.fail("no generation"))
    assert cli.main(["preflight", "--repo", str(repository), "--profile", "codex", "--json", "--quiet"]) == 0
    expected = {row["model"] for row in profiles.resolve_scan("codex")["models"].values()}
    assert {connection.requests[0][0][1].rsplit("/", 1)[-1] for connection in metadata.instances} == expected
    assert len(metadata.instances) == len(expected)
    assert json.loads(capsys.readouterr().out)["provider_check"] == "model_metadata"


def test_rejected_api_credential_stops_before_checkout(repository, metadata, monkeypatch, capsys):
    cli._engine_imports()
    from runtime import remote_repositories

    metadata.status = 401
    monkeypatch.setattr(remote_repositories, "checkout_arguments", lambda *a: pytest.fail("no checkout"))
    assert cli.main(["assess", "--repo", str(repository), "--profile", "codex"]) == 2
    captured = capsys.readouterr()
    assert "authentication_failed" in captured.err
    assert "synthetic-preflight-key" not in captured.err + captured.out


def test_cancelled_preflight_returns_130(repository, monkeypatch):
    def cancelled():
        raise KeyboardInterrupt

    monkeypatch.setattr(hosts, "claude_preflight", cancelled)
    assert cli.main(["preflight", "--repo", str(repository)]) == 130


@pytest.mark.parametrize("command", ["assess", "preflight"])
def test_invalid_local_source_stops_before_controller(tmp_path, monkeypatch, command):
    cli._engine_imports()
    from orchestrator import orchestration_controller

    monkeypatch.setattr(hosts, "claude_preflight", lambda: None)
    monkeypatch.setattr(orchestration_controller, "assess_main", lambda *a, **kw: pytest.fail("no assessment"))
    assert cli.main([command, "--profile", "claude", "--repo", str(tmp_path / "missing")]) == 2


def test_failed_remote_stops_before_any_clone_or_assessment(monkeypatch, tmp_path):
    cli._engine_imports()
    from runtime import remote_repositories

    monkeypatch.setattr(hosts, "claude_preflight", lambda: None)

    def fail(remote):
        raise remote_repositories.RemoteError("Git preflight failed")

    monkeypatch.setattr(remote_repositories, "check_access", fail)
    monkeypatch.setattr(remote_repositories, "clone", lambda *a: pytest.fail("no clone"))
    assert (
        cli.main(["assess", "--repo", "https://git.example/team/source.git", "--output", str(tmp_path / "output")]) == 2
    )
    assert not (tmp_path / "output").exists()


def test_remote_checkout_is_a_preflight_row_and_the_summary_names_the_url(monkeypatch, tmp_path):
    from appsec_analyzer import codex_cli

    cli._engine_imports()
    from orchestrator import orchestration_controller
    from runtime import remote_repositories

    url = "https://git.example/team/source.git"
    seen = []
    monkeypatch.setattr(codex_cli, "preflight", lambda **kw: {"version": codex_cli.MINIMUM_VERSION})
    monkeypatch.setattr(remote_repositories.tempfile, "gettempdir", lambda: str(tmp_path))
    monkeypatch.setattr(remote_repositories, "check_access", lambda remote: None)
    heads = []

    def clone(remote, root):
        _clone(remote, root)
        head = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True, text=True, check=True)
        heads.append(head.stdout.strip())

    monkeypatch.setattr(remote_repositories, "clone", clone)
    monkeypatch.setattr(orchestration_controller, "assess_main", lambda request, **kw: seen.append(request) or 0)
    output = tmp_path / "output"
    assert cli.main(["assess", "--repo", url, "--profile", "codex-cli", "--output", str(output)]) == 0
    options = seen[0].options
    assert [label for _, label, _ in options.preflight_checks] == ["Repository", "Checkout", "Codex CLI", "Provider"]
    assert options.preflight_checks[1] == (
        "✓",
        "Checkout",
        f"commit {heads[0][:9]}, the latest on the default branch; HTTPS clone in a temporary directory, "
        "removed after the run",
    )
    # The controller reads the temporary checkout; the summary names what the operator selected.
    assert options.repo != (url,) and options.repo_sources == (url,)


def test_live_probe_requires_explicit_budget(repository, monkeypatch):
    monkeypatch.setattr(hosts, "claude_preflight", lambda: None)
    from appsec_analyzer import preflight

    monkeypatch.setattr(preflight, "_test_model", lambda *a, **kw: pytest.fail("no spending without budget"))
    assert cli.main(["preflight", "--repo", str(repository), "--test-model"]) == 2


def test_subscription_probe_requires_explicit_call_limit(repository, monkeypatch):
    from appsec_analyzer import codex_cli, preflight

    monkeypatch.setattr(codex_cli, "preflight", lambda **kw: {"version": codex_cli.MINIMUM_VERSION})
    monkeypatch.setattr(preflight, "_test_model", lambda *a, **kw: pytest.fail("no unapproved plan use"))
    assert cli.main(["preflight", "--repo", str(repository), "--profile", "codex-cli", "--test-model"]) == 2


def test_api_probe_uses_selected_primary_model_and_output_bound(repository, metadata, monkeypatch):
    cli._engine_imports()
    from runtime.analyst_host import HostReply

    from appsec_analyzer import profiles

    expected = profiles.resolve_scan("codex")["models"]["stride_analyzer"]["model"]
    seen = []

    def invoke(self, system, prompt, schema, timeout, should_stop):
        assert self.profile.model == expected
        assert self.profile.max_output_tokens == 1024 and self.ceiling == 0.1
        assert prompt == 'Return {"ok": true}.' and timeout == 30
        seen.append(prompt)
        return HostReply(payload={"ok": True}, usd=0.001)

    monkeypatch.setattr(api_hosts.ResponsesTransport, "invoke", invoke)
    assert (
        cli.main(["preflight", "--repo", str(repository), "--profile", "codex", "--test-model", "--budget", "0.1"]) == 0
    )
    assert len(seen) == 1
    assert all(connection.connected and not connection.requests for connection in metadata.instances)


@pytest.mark.parametrize("payload", [{"ok": 1}, {"ok": False}, {"ok": True, "tool": "execute"}, None])
def test_generation_probe_rejects_invalid_or_action_payload(repository, monkeypatch, payload):
    cli._engine_imports()
    from runtime.analyst_host import ClaudeCliTransport, HostReply

    monkeypatch.setattr(hosts, "claude_preflight", lambda: None)
    monkeypatch.setattr(ClaudeCliTransport, "invoke", lambda *a, **kw: HostReply(payload=payload, usd=0.001))
    assert cli.main(["preflight", "--repo", str(repository), "--test-model", "--budget", "0.1"]) == 2


def test_opt_in_probe_has_only_synthetic_content_and_bounded_budget(repository, monkeypatch, capsys):
    cli._engine_imports()
    from runtime.analyst_host import ClaudeCliTransport, HostReply

    monkeypatch.setattr(hosts, "claude_preflight", lambda: None)
    seen = []

    def invoke(self, system, prompt, schema, timeout_s, should_stop):
        assert self.max_budget_usd == 0.1 and timeout_s == 30
        assert self.read_root is None and str(repository) not in str(self.work_dir)
        assert prompt == 'Return {"ok": true}.' and "tools" not in schema
        seen.append(self.model)
        return HostReply(payload={"ok": True}, usd=0.001)

    monkeypatch.setattr(ClaudeCliTransport, "invoke", invoke)
    assert cli.main(["preflight", "--repo", str(repository), "--test-model", "--budget", "0.1", "--json"]) == 0
    assert len(seen) == 1
    assert json.loads(capsys.readouterr().out)["generation_test"] == "primary_model_passed"


def _record_assessment(monkeypatch, events):
    cli._engine_imports()
    from orchestrator import orchestration_controller

    def assess(request, **kw):
        events.append(("assess", request.namespace().preflight_checks))
        return 0

    monkeypatch.setattr(orchestration_controller, "assess_main", assess)


def test_assess_makes_no_model_call_before_the_run_and_says_so(repository, monkeypatch, capsys):
    cli._engine_imports()
    from runtime.analyst_host import ClaudeCliTransport

    events = []
    monkeypatch.setattr(hosts, "claude_preflight", lambda: None)
    monkeypatch.setattr(ClaudeCliTransport, "invoke", lambda *a, **kw: pytest.fail("no model call in the preflight"))
    _record_assessment(monkeypatch, events)
    assert cli.main(["assess", "--repo", str(repository)]) == 0
    assert [kind for kind, _ in events] == ["assess"]
    checks = events[0][1]
    assert not [check for check in checks if check[1] == "Model test"]
    assert ("·", "Provider", "not tested yet; the first model call in Reconnaissance checks it") in checks
    assert "Model test" not in capsys.readouterr().err


def test_copilot_assess_has_no_model_test(repository, monkeypatch, tmp_path):
    cli._engine_imports()
    from appsec_analyzer import copilot_cli

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setattr(copilot_cli, "preflight", lambda **kw: {"executable": "/fixture/copilot", "version": "1.0.101"})
    monkeypatch.setattr(copilot_cli.CopilotCliTransport, "invoke", lambda *a, **kw: pytest.fail("no Copilot session"))
    events = []
    _record_assessment(monkeypatch, events)
    assert cli.main(["assess", "--repo", str(repository), "--profile", "copilot-cli"]) == 0
    assert [label for _, label, _ in events[0][1]] == ["Repository", "Copilot CLI", "Provider"]


def test_skip_preflight_starts_the_assessment_without_access_or_provider_checks(monkeypatch, tmp_path):
    cli._engine_imports()
    from orchestrator import orchestration_controller
    from runtime import remote_repositories
    from runtime.analyst_host import ClaudeCliTransport

    url = "https://git.example/team/source.git"
    seen = []
    monkeypatch.setattr(hosts, "claude_preflight", lambda: None)
    monkeypatch.setattr(remote_repositories, "check_access", lambda remote: pytest.fail("no access check"))
    monkeypatch.setattr(ClaudeCliTransport, "invoke", lambda *a, **kw: pytest.fail("no model call"))
    monkeypatch.setattr(remote_repositories.tempfile, "gettempdir", lambda: str(tmp_path))
    monkeypatch.setattr(remote_repositories, "clone", lambda remote, root: seen.append("clone") or _clone(remote, root))
    monkeypatch.setattr(orchestration_controller, "assess_main", lambda request, **kw: seen.append(request) or 0)
    output = tmp_path / "output"
    assert cli.main(["assess", "--repo", url, "--output", str(output), "--skip-preflight"]) == 0
    # The clone and the controller's admission checks still run; the controller never sees the option.
    assert seen[0] == "clone"
    request = seen[1]
    assert request.options.preflight_checks[-1] == (
        "⚠",
        "Checks",
        "skipped (--skip-preflight); access, provider and model errors show up later",
    )
    assert "--skip-preflight" not in request.arguments


def test_minimum_dependency_versions_match_the_declared_requirements():
    import re
    from pathlib import Path

    from appsec_analyzer import preflight

    declared = re.search(r"install_requires=\[(.*?)\]", (Path(__file__).parents[1] / "setup.py").read_text(), re.S)[1]
    for name, minimum in preflight._MINIMUM_VERSIONS.items():
        assert f"{name}>={'.'.join(map(str, minimum))}" in declared


@pytest.mark.parametrize(
    ("installed", "stops"), [("4.17.3", True), ("3.2.0", True), (None, True), ("4.20.0", False), ("4.26.0", False)]
)
def test_an_outdated_or_missing_dependency_stops_before_any_check(monkeypatch, installed, stops):
    import importlib.metadata

    from appsec_analyzer import preflight

    def fake_version(name):
        if installed is None:
            raise importlib.metadata.PackageNotFoundError(name)
        return installed

    monkeypatch.setattr(importlib.metadata, "version", fake_version)
    ns = type("Namespace", (), {"quiet": True, "command": "assess"})()
    if stops:
        with pytest.raises(ValueError, match=r"pip install -U \"jsonschema>=4\.20\""):
            preflight._check_dependencies(ns)
    else:
        preflight._check_dependencies(ns)
