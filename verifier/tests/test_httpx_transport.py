"""httpx transport does not follow redirects (the guard does), passes body/
headers, and integrates with GuardedHttpClient scope enforcement (VER-018/029)."""

from __future__ import annotations

import httpx
import pytest

from appsec_verifier.limits import Limits, RunBudget
from appsec_verifier.scope import ScopeGuard
from appsec_verifier.tools import GuardedHttpClient, ScopeViolation
from appsec_verifier.tools.httpx_transport import HttpxTransport, _proxy_url

SCOPE = {"base_url": "https://app.example.com", "hosts": ["app.example.com"], "ports": [443],
         "schemes": ["https"], "path_prefixes": ["/"]}


def _mock_client(handler):
    return httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False)


def test_transport_passes_method_headers_body_and_returns_response():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["method"] = request.method
        seen["auth"] = request.headers.get("authorization")
        seen["body"] = request.content
        return httpx.Response(200, json={"ok": True})

    t = HttpxTransport(client=_mock_client(handler))
    resp = t(" POST".strip(), "https://app.example.com/x", {"Authorization": "Bearer t"}, json={"a": 1})
    assert resp.status_code == 200 and resp.json() == {"ok": True}
    assert seen["method"] == "POST" and seen["auth"] == "Bearer t" and b'"a"' in seen["body"]


def test_transport_does_not_follow_redirects():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "https://evil.example/"})

    t = HttpxTransport(client=_mock_client(handler))
    resp = t("GET", "https://app.example.com/go", {})
    assert resp.status_code == 302  # returned, not followed


def test_guarded_client_with_real_transport_refuses_out_of_scope():
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(200)

    client = GuardedHttpClient(ScopeGuard(SCOPE), RunBudget(Limits()), HttpxTransport(client=_mock_client(handler)))
    with pytest.raises(ScopeViolation):
        client.request("GET", "https://evil.example/x")
    assert calls == []  # transport never reached
    client.request("GET", "https://app.example.com/ok")
    assert calls == ["https://app.example.com/ok"]


def test_proxy_url_injects_credentials_from_env():
    scope = {"proxy": {"url": "http://proxy.corp:8080",
                       "username_env": "PX_USER", "password_env": "PX_PASS"}}
    url = _proxy_url(scope, env={"PX_USER": "u", "PX_PASS": "p@ss"})
    assert url == "http://u:p%40ss@proxy.corp:8080"


def test_proxy_url_none_when_unconfigured():
    assert _proxy_url({}, env={}) is None


def test_cookies_set_by_the_target_are_never_sent_again():
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers.get("cookie"))
        return httpx.Response(200, headers={"set-cookie": "sid=SESSION_OF_ALICE; Path=/"})

    client = GuardedHttpClient(ScopeGuard(SCOPE), RunBudget(Limits()), HttpxTransport(client=_mock_client(handler)))
    client.request("GET", "https://app.example.com/login", {"Authorization": "Bearer alice"})
    client.request("GET", "https://app.example.com/orders/1")             # anonymous
    assert seen == [None, None]


def test_real_client_builds_and_ignores_proxies_from_the_environment(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://undeclared-proxy.example:3128")
    monkeypatch.setenv("HTTP_PROXY", "http://undeclared-proxy.example:3128")
    t = HttpxTransport()                                   # no TypeError on any supported httpx
    assert t._client._mounts == {}                         # no environment proxy routes
    t.close()


def test_scope_proxy_is_used(monkeypatch):
    monkeypatch.delenv("HTTPS_PROXY", raising=False)
    t = HttpxTransport(proxy="http://u:p@proxy.corp:8080")
    pool = t._client._transport._pool
    assert type(pool).__name__ == "HTTPProxy" and pool._proxy_url.host == b"proxy.corp"
    t.close()


def _proxied(resolve, **kw):
    from appsec_verifier.scope import ScopeGuard as Guard

    scope = {"base_url": "https://app.example.com", "networks": ["10.9.0.0/16"]}
    t = HttpxTransport(proxy="http://proxy.corp:8080", address_check=Guard(scope).address_allowed, resolve=resolve,
                       **kw)
    sent = []
    t._client.send = lambda request, stream=True: sent.append(str(request.url)) or httpx.Response(200)
    return t, sent


@pytest.mark.parametrize("address", ["169.254.169.254", "192.168.1.5", "127.0.0.1"])
def test_through_a_proxy_the_targets_own_addresses_are_checked_first(address):
    """With a proxy the connection check sees the proxy; the target's addresses are checked before (VER-018)."""
    t, sent = _proxied(lambda host, port, type: [(2, 1, 6, "", (address, port))])
    with pytest.raises(ScopeViolation, match=address):
        t("GET", "https://app.example.com/x", {})
    assert sent == []


def test_through_a_proxy_allowed_and_unresolvable_targets_are_sent():
    t, sent = _proxied(lambda host, port, type: [(2, 1, 6, "", ("10.9.1.1", port))])      # in the scope's networks
    t("GET", "https://app.example.com/x", {})

    def unknown(host, port, type):                                                      # only the proxy knows it
        raise OSError("no address")

    t2, sent2 = _proxied(unknown)
    t2("GET", "https://app.example.com/y", {})
    assert sent == ["https://app.example.com/x"] and sent2 == ["https://app.example.com/y"]


def test_a_no_proxy_host_is_left_to_the_connection_check():
    calls = []
    t, sent = _proxied(lambda host, port, type: calls.append(host) or [], no_proxy=["app.example.com"])
    t("GET", "https://app.example.com/x", {})
    assert calls == [] and sent == ["https://app.example.com/x"]
