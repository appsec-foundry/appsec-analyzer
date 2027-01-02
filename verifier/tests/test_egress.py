"""The egress tripwire beneath the scope guard (VER-001, VER-018): while a run has armed it, no socket of the
process resolves a name or reaches an address the scope and the model profile do not name. Nothing here leaves
the machine: refused calls are refused before they start, and the allowed ones go to loopback or to the hook
directly."""

from __future__ import annotations

import ast
import socket
from pathlib import Path

import httpcore
import pytest

from appsec_verifier.scope import egress
from appsec_verifier.scope.egress import EgressPolicy, EgressViolation
from appsec_verifier.scope.guard import ScopeGuard
from appsec_verifier.tools import ScopeViolation
from appsec_verifier.tools.httpx_transport import AddressCheckingBackend

SCOPE = {"base_url": "https://app.example.com", "auth_hosts": ["sso.example.com:8443"],
         "proxy": {"url": "http://proxy.example.com:8080", "no_proxy": ["direct.example.com"]},
         "callback": {"host": "127.0.0.1", "port": 9999}, "networks": ["10.20.0.0/16"]}


def _policy(**kw) -> EgressPolicy:
    return EgressPolicy.from_scope(SCOPE, kw.get("extra", ("api.anthropic.com",)))


def test_the_policy_names_every_host_the_scope_authorises_and_the_model_host():
    names = _policy().names
    assert {"app.example.com", "sso.example.com", "proxy.example.com", "direct.example.com", "127.0.0.1",
            "api.anthropic.com"} <= names
    assert "evil.example" not in names
    assert EgressPolicy.from_scope({}).names == frozenset()      # an empty scope names nothing


def test_an_unnamed_host_is_not_even_resolved():
    with egress.armed(_policy()):
        with pytest.raises(EgressViolation, match="evil.example"):
            socket.getaddrinfo("evil.example", 443)
        assert any("evil.example" in v for v in egress.violations())


def test_a_refusal_is_a_scope_violation_so_existing_handlers_catch_it():
    assert issubclass(EgressViolation, ScopeViolation)


@pytest.mark.parametrize("address", ["169.254.169.254", "10.0.0.5", "192.168.1.1", "100.100.100.200"])
def test_internal_and_metadata_addresses_are_refused_before_connecting(address):
    with egress.armed(_policy()), socket.socket() as s:
        with pytest.raises(EgressViolation):
            s.connect((address, 80))


def test_metadata_stays_refused_even_right_after_an_allowed_name():
    with egress.armed(_policy()):
        egress._hook("socket.getaddrinfo", ("api.anthropic.com", 443, 0, 0, 0))
        with pytest.raises(EgressViolation):
            egress._hook("socket.connect", (None, ("169.254.169.254", 80)))


def test_a_public_address_needs_an_allowed_name_resolved_first():
    with egress.armed(_policy()):
        egress._hook("socket.getaddrinfo", ("127.0.0.1", 443, 0, 0, 0))       # a literal opens nothing
        with pytest.raises(EgressViolation):
            egress._hook("socket.connect", (None, ("93.184.216.34", 443)))
        egress._hook("socket.getaddrinfo", ("api.anthropic.com", 443, 0, 0, 0))
        egress._hook("socket.connect", (None, ("93.184.216.34", 443)))           # the API host's address
        egress._hook("socket.getaddrinfo", ("93.184.216.34", 443, 0, 0, 0))   # a literal closes it again
        with pytest.raises(EgressViolation):
            egress._hook("socket.connect", (None, ("93.184.216.34", 443)))


def test_scope_networks_and_permitted_addresses_pass():
    with egress.armed(_policy()):
        egress._hook("socket.connect", (None, ("10.20.3.4", 443)))              # in the scope's networks
        with pytest.raises(EgressViolation):
            egress._hook("socket.connect", (None, ("10.30.3.4", 443)))
        egress.permit("10.30.3.4", 443)                                          # checked by the transport
        egress._hook("socket.connect", (None, ("10.30.3.4", 443)))
        with pytest.raises(EgressViolation):                                     # that port only
            egress._hook("socket.connect", (None, ("10.30.3.4", 22)))


def test_loopback_is_no_way_around_it():
    """A local forward proxy or service is reached only where the transport checked it, e.g. a local target."""
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    try:
        with egress.armed(_policy()):
            with socket.socket() as s, pytest.raises(EgressViolation):
                s.connect(server.getsockname())
            egress.permit(*server.getsockname())
            with socket.socket() as s:
                s.connect(server.getsockname())
            egress._hook("socket.connect", (None, "/run/some.sock"))           # Unix sockets stay local
    finally:
        server.close()


def test_the_model_clients_proxy_from_the_environment_is_allowed_for_an_api_profile():
    env = {"HTTPS_PROXY": "http://127.0.0.1:40557", "http_proxy": "http://proxy.corp:3128"}
    policy = EgressPolicy.from_scope(SCOPE, ("api.anthropic.com",), env)
    assert "proxy.corp" in policy.names
    with egress.armed(policy):
        egress._hook("socket.getaddrinfo", ("127.0.0.1", 40557, 0, 0, 0))
        egress._hook("socket.connect", (None, ("127.0.0.1", 40557)))
        egress._hook("socket.getaddrinfo", ("proxy.corp", 3128, 0, 0, 0))
        egress._hook("socket.connect", (None, ("10.1.2.3", 3128)))              # a proxy on a private address
        with pytest.raises(EgressViolation):
            egress._hook("socket.connect", (None, ("10.1.2.3", 22)))
    # An agent CLI profile reaches its model from a process of its own: no proxy is added for it.
    assert EgressPolicy.from_scope(SCOPE, (), env).proxies == frozenset()


def test_datagrams_are_checked_like_connections():
    with egress.armed(_policy()), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        with pytest.raises(EgressViolation):
            s.sendto(b"x", ("8.8.8.8", 53))


def test_disarmed_it_refuses_nothing():
    assert not egress.is_armed()
    egress._hook("socket.getaddrinfo", ("evil.example", 443, 0, 0, 0))
    egress._hook("socket.connect", (None, ("169.254.169.254", 80)))


def test_the_transports_checked_addresses_are_permitted():
    class Inner(httpcore.SyncBackend):
        def connect_tcp(self, host, port, **kw):
            egress._hook("socket.connect", (None, (host, port)))   # what the real backend's socket would raise
            return "stream"

    scope = {"base_url": "https://app.internal", "networks": ["10.9.0.0/16"]}
    backend = AddressCheckingBackend(ScopeGuard(scope).address_allowed, inner=Inner(),
                                     resolve=lambda host, port, type: [(2, 1, 6, "", ("10.9.1.1", port))])
    with egress.armed(EgressPolicy.from_scope({"base_url": "https://app.internal"})):
        assert backend.connect_tcp("app.internal", 443) == "stream"


# Modules that may open sockets or HTTP clients of their own. Anything else reaches the network only through
# the GuardedHttpClient; a new entry needs a reason here and, for target traffic, the guarded transport.
_OWN_NETWORK = {
    "agent/host_kimi.py": "model API (egress_hosts)",
    "agent/host_openai.py": "model API (egress_hosts)",
    "tools/httpx_transport.py": "the guarded transport itself",
    "tools/callback.py": "the loopback callback listener (binds only)",
    "auth/interactive.py": "the loopback sign-in listener (binds only)",
    "cli.py": "a loopback port probe for the callback (binds only)",
}
_FORBIDDEN_CALLS = {("httpx", "Client"), ("httpx", "AsyncClient"), ("httpx", "get"), ("httpx", "post"),
                    ("httpx", "request"), ("httpx", "stream"), ("socket", "socket"), ("socket", "create_connection"),
                    ("urllib.request", "urlopen"), ("requests", "get"), ("requests", "post"),
                    ("requests", "Session")}
_FORBIDDEN_IMPORTS = {"requests", "urllib.request", "http.client", "aiohttp", "urllib3"}


def test_only_the_listed_modules_open_network_connections_of_their_own():
    root = Path(__file__).resolve().parent.parent / "appsec_verifier"
    offenders = []
    for path in sorted(root.rglob("*.py")):
        rel = path.relative_to(root).as_posix()
        if rel in _OWN_NETWORK:
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import | ast.ImportFrom):
                mods = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""]
                offenders += [f"{rel}: imports {m}" for m in mods if m in _FORBIDDEN_IMPORTS]
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                owner = ast.unparse(node.func.value)
                if (owner, node.func.attr) in _FORBIDDEN_CALLS:
                    offenders.append(f"{rel}:{node.lineno}: {owner}.{node.func.attr}(...)")
    assert offenders == []


def test_a_run_reports_and_logs_a_code_path_around_the_guard(tmp_path, monkeypatch):
    """A connection of the Verifier's own process outside the scope is refused, logged where it happened and
    named in the report, so the operator sees that a code path tried to bypass the scope guard."""
    import json

    import yaml

    from appsec_verifier import cli
    from appsec_verifier.tools import httpx_transport

    (tmp_path / "assessment.yaml").write_text(yaml.safe_dump({"threats": [
        {"id": "T-1", "cwe": "CWE-918", "severity": "high", "title": "ssrf", "scenario": "GET /fetch",
         "evidence": {"file": "routes/fetch.ts", "line": 1}}]}))

    class Planner:
        def next_step(self, ctx, history):
            if not history:
                return {"tool": "http_request", "args": {"path": "/fetch"}}
            return {"verdict": {"verdict": "inconclusive", "rationale": "nothing to compare"}}

    class Resp:
        status_code, text, headers = 200, "ok", {}

    refused = []

    def buggy_transport(method, url, headers, **kwargs):     # a transport that also opens a socket of its own
        try:
            socket.create_connection(("169.254.169.254", 80), timeout=1)
        except EgressViolation as exc:
            refused.append(str(exc))
        return Resp()

    info = {"profile": "anthropic-api", "model": "m", "runtime": "fake", "auth": "none"}
    monkeypatch.setattr(cli, "_build_planner_factory", lambda args: (Planner, info))
    monkeypatch.setattr(httpx_transport, "transport_from_scope", lambda scope: buggy_transport)
    cli.main(["verify", "--assessment", str(tmp_path / "assessment.yaml"), "--url", "http://localhost:3000",
              "--output", str(tmp_path / "out"), "--yes", "--rate", "0"])
    assert refused                                            # refused before a packet left
    meta = yaml.safe_load((tmp_path / "out" / "verification.yaml").read_text())["meta"]
    assert any("169.254.169.254:80" in r for r in meta["egress_refused"])
    log = [json.loads(line) for line in (tmp_path / "out" / "agent-log.jsonl").read_text().splitlines()]
    assert any("169.254.169.254:80" in (r.get("egress_refused") or "") for r in log)
    assert not egress.is_armed()                              # the run disarmed it when it ended
