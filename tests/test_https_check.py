"""REQ-053: the optional HTTPS check of a deployment (check-https and assess --base-url).

The TLS tests run real handshakes against local servers with certificates from a test CA that
openssl creates per module. Name resolution and connections go through the transport's two
network primitives, so the destination checks stay in force while the servers listen on loopback.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import socket
import ssl
import subprocess
import threading
import time

import pytest
import yaml

from appsec_analyzer import cli
from appsec_analyzer.https_check import evaluate as ev
from appsec_analyzer.https_check import phase, transport
from appsec_analyzer.https_check.service import SCHEMA_VERSION, check, render_text, start_check
from appsec_analyzer.https_check.target import TargetError, parse_target

MARKS = ("MARKQUERY", "MARKCOOKIE", "MARKNONCE", "MARKSTATE", "MARKBODY", "MARKPROXYPW")
HTML = (
    b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n"
    b"Strict-Transport-Security: max-age=31536000; includeSubDomains\r\nX-Content-Type-Options: nosniff\r\n"
    b"Referrer-Policy: no-referrer\r\n"
    b"Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-MARKNONCE'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'\r\n"
    b"Set-Cookie: session=MARKCOOKIE; Secure; HttpOnly; SameSite=Lax\r\nContent-Length: 22\r\n\r\n<html>MARKBODY</html>\n"
)
REDIRECT = (
    b"HTTP/1.1 302 Found\r\nLocation: https://sso.test/authorize?state=MARKSTATE&code=x\r\n"
    b"Content-Type: text/html\r\nStrict-Transport-Security: max-age=0\r\nContent-Length: 0\r\n\r\n"
)


def _openssl(directory, *args):
    subprocess.run(["openssl", *args], cwd=directory, check=True, capture_output=True)


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    """A test CA plus valid, expired, wrong-host, and self-signed server certificates."""
    if not shutil.which("openssl"):
        pytest.skip("openssl creates the test certificates")
    d = tmp_path_factory.mktemp("pki")
    (d / "index.txt").write_text("")
    (d / "serial").write_text("01\n")
    (d / "ca.cnf").write_text(
        "[ca]\ndefault_ca=t\n[t]\ndir=.\ndatabase=index.txt\nnew_certs_dir=.\nserial=serial\ndefault_md=sha256\n"
        "policy=p\ncopy_extensions=copy\nunique_subject=no\nx509_extensions=leaf\n[p]\ncommonName=supplied\n"
        "[leaf]\nbasicConstraints=CA:FALSE\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid,issuer\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n"
    )
    subject = "/CN=Analyzer Test CA/O=Example Test"
    _openssl(
        d,
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        "ca.key",
        "-out",
        "ca.pem",
        "-days",
        "3",
        "-subj",
        subject,
        # Python 3.13 verifies strictly (VERIFY_X509_STRICT) and rejects a CA without key usage.
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
    )
    leaves = {
        "valid": ("app.test", ["-days", "3"]),
        "expired": ("app.test", ["-startdate", "20200101000000Z", "-enddate", "20200102000000Z"]),
        "other": ("other.test", ["-days", "3"]),
    }
    for name, (host, validity) in leaves.items():
        san = f"subjectAltName=DNS:{host}"
        _openssl(
            d,
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            f"{name}.key",
            "-out",
            f"{name}.csr",
            "-subj",
            f"/CN={host}",
            "-addext",
            san,
        )
        _openssl(
            d,
            "ca",
            "-batch",
            "-notext",
            "-config",
            "ca.cnf",
            "-cert",
            "ca.pem",
            "-keyfile",
            "ca.key",
            "-in",
            f"{name}.csr",
            "-out",
            f"{name}.pem",
            *validity,
        )
    san = "subjectAltName=DNS:app.test"
    _openssl(
        d,
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        "self.key",
        "-out",
        "self.pem",
        "-days",
        "3",
        "-subj",
        "/CN=app.test",
        "-addext",
        san,
    )
    return d


class TLSServer:
    """Answers each connection with one fixed response and records what arrived; plain HTTP without a cert."""

    def __init__(self, pki, cert: str | None, response: bytes):
        self.context = None
        if cert is not None:
            self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.context.load_cert_chain(pki / f"{cert}.pem", pki / f"{cert}.key")
        self.response, self.connections, self.requests = response, 0, []
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                raw, _ = self.sock.accept()
            except OSError:
                return
            self.connections += 1
            try:
                with self.context.wrap_socket(raw, server_side=True) if self.context else raw as conn:
                    conn.settimeout(5)
                    data = b""
                    while b"\r\n\r\n" not in data:
                        chunk = conn.recv(4096)
                        if not chunk:
                            break
                        data += chunk
                    self.requests.append(data.decode("latin-1"))
                    conn.sendall(self.response)
            except (OSError, ssl.SSLError):
                raw.close()

    def close(self):
        self.sock.close()


class HttpProxy:
    """A proxy for plain HTTP that records each absolute-form request and answers with a fixed response."""

    def __init__(self, response: bytes):
        self.response, self.requests = response, []
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                client, _ = self.sock.accept()
            except OSError:
                return
            with client:
                data = b""
                while b"\r\n\r\n" not in data:
                    data += client.recv(4096)
                self.requests.append(data.decode("latin-1"))
                client.sendall(self.response)

    def close(self):
        self.sock.close()


class Proxy:
    """A CONNECT proxy that tunnels to one local port and records the CONNECT requests."""

    def __init__(self, upstream: int):
        self.upstream, self.requests = upstream, []
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                client, _ = self.sock.accept()
            except OSError:
                return
            data = b""
            while b"\r\n\r\n" not in data:
                data += client.recv(4096)
            self.requests.append(data.decode("latin-1"))
            upstream = socket.create_connection(("127.0.0.1", self.upstream))
            client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
            for a, b in ((client, upstream), (upstream, client)):
                threading.Thread(target=self._pipe, args=(a, b), daemon=True).start()

    @staticmethod
    def _pipe(source, sink):
        try:
            while chunk := source.recv(16384):
                sink.sendall(chunk)
        except OSError:
            pass
        finally:
            for s in (source, sink):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def close(self):
        self.sock.close()


@pytest.fixture
def net(monkeypatch, pki):
    """DNS answers and reachable addresses for the test; counts every lookup and connection."""
    state = {"dns": {}, "ports": {}, "timeout": set(), "resolved": [], "connected": []}

    def resolve(host, port, type=0, **_):
        state["resolved"].append(host)
        if host not in state["dns"]:
            raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        return [
            (socket.AF_INET6 if ":" in a else socket.AF_INET, socket.SOCK_STREAM, 6, "", (a, port))
            for a in state["dns"][host]
        ]

    def connect(address, timeout=None):
        state["connected"].append(address)
        if address[0] in state["timeout"]:
            raise TimeoutError
        if address[0] not in state["ports"]:
            raise ConnectionRefusedError
        return socket.create_connection(("127.0.0.1", state["ports"][address[0]]), timeout=timeout)

    monkeypatch.setattr(transport, "_resolve", resolve)
    monkeypatch.setattr(transport, "_connect", connect)
    for name in (
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "NO_PROXY",
        "no_proxy",
        "ALL_PROXY",
        "all_proxy",
        "APPSEC_URL_ALLOWLIST",
    ):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("SSL_CERT_FILE", str(pki / "ca.pem"))
    monkeypatch.delenv("SSL_CERT_DIR", raising=False)
    servers = []

    def serve(cert="valid", response=HTML, host="app.test", address="203.0.113.10"):
        server = TLSServer(pki, cert, response)
        servers.append(server)
        state["dns"][host] = [address]
        state["ports"][address] = server.port
        return server

    state["serve"] = serve
    yield state
    for server in servers:
        server.close()


def _row(document, key):
    return next(row for row in document["headers"] if row["id"] == key)


def _failure(document):
    return document["failure"]["stage"], document["failure"]["reason"]


@pytest.mark.parametrize(
    "url",
    [
        "https://user:pw@app.test/",
        "https://app.test/a b",
        "https://app.test:0/login",
        "http://app.test:0/",
        "http://app.test/login?token=MARKQUERY",
        "https://127.0.0.1/",
        "https://169.254.169.254/latest",
        "https://[fd00:ec2::254]/",
        "https://[::ffff:10.0.0.1]/",
        "ftp://app.test/",
    ],
)
def test_invalid_targets_are_rejected_before_any_network_access(net, url, capsys):
    with pytest.raises(TargetError):
        parse_target(url)
    assert cli.main(["check-https", "--base-url", url]) == 2
    assert net["resolved"] == [] and net["connected"] == []
    assert "appsec-analyzer: error: --base-url" in capsys.readouterr().err


def test_allow_list_and_assess_options_fail_before_the_run(net, monkeypatch):
    monkeypatch.setenv("APPSEC_URL_ALLOWLIST", "other.test")
    with pytest.raises(TargetError, match="APPSEC_URL_ALLOWLIST"):
        parse_target("https://app.test/")
    monkeypatch.delenv("APPSEC_URL_ALLOWLIST")

    def ns(**options):
        return argparse.Namespace(**{"base_url": None, "expected_exposure": None, **options})

    # --base-url alone starts the check in assess, so it meets the check's rules before the run.
    for options, message in (
        ({"expected_exposure": "internal"}, "--expected-exposure needs --base-url"),
        ({"base_url": "http://app.test/?a=1"}, "query"),
        ({"base_url": "https://app.test:0/"}, "port"),
        ({"base_url": "https://127.0.0.1/"}, "loopback"),
        ({"base_url": "http://169.254.169.254/"}, "metadata"),
    ):
        with pytest.raises(ValueError, match=message):
            cli._validate_deployment(ns(**options))
    cli._validate_deployment(ns(base_url="http://app.test/"))  # checks whether it leads to HTTPS
    assert net["resolved"] == [] and net["connected"] == []


def test_a_check_reports_tls_certificate_and_headers_from_one_request(net, capsys):
    server = net["serve"]()
    assert cli.main(["check-https", "--base-url", "https://app.test/login?token=MARKQUERY", "--json"]) == 0
    captured = capsys.readouterr()
    document = json.loads(captured.out)
    assert "Sending one anonymous GET to https://app.test/login directly" in captured.err
    assert (document["outcome"], document["target"]) == ("completed", "https://app.test/login")
    assert document["expected_exposure"] == "unknown"
    assert document["route"] == {"kind": "direct", "address": "203.0.113.10"}
    tls = document["tls"]
    assert tls["version"] in ("TLSv1.2", "TLSv1.3") and tls["host"] == "app.test" and tls["cipher"]
    assert tls["issuer"] == "Analyzer Test CA, Example Test" and tls["days_remaining"] in (2, 3)
    assert tls["renewal"]["state"] == "warning"
    assert document["http"] == {
        "status": 200,
        "content_type": "text/html",
        "redirect": None,
        "ignored_header_lines": 0,
        "response_kind": "html",
        "representative": True,
        "limitation": None,
        "reachability": "answered",
    }
    assert (
        _row(document, "hsts")["summary"] == "max-age=31536000 (365 days), includeSubDomains. Meets the one-year target"
    )
    assert _row(document, "csp")["summary"] == "restricts script sources, inline scripts, event handlers and eval"
    assert _row(document, "framing")["state"] == ev.RESTRICTED
    assert _row(document, "cors")["state"] == ev.NOT_CHECKABLE
    assert _row(document, "version-headers") == {
        "id": "version-headers",
        "header": "Server and framework versions",
        "state": ev.NOT_SET,
        "summary": "no server or framework names sent",
    }
    assert (server.connections, len(server.requests)) == (1, 1)
    assert (net["resolved"], net["connected"]) == (["app.test"], [("203.0.113.10", 443)])
    request = server.requests[0].split("\r\n")
    assert request[0] == "GET /login?token=MARKQUERY HTTP/1.1"
    names = sorted(line.split(":", 1)[0].lower() for line in request[1:] if line)
    # No Origin header: the CORS result is what the server answers without one.
    assert names == ["accept", "accept-encoding", "connection", "host", "user-agent"]
    assert "User-Agent: appsec-analyzer/" in server.requests[0] and "Accept: text/html" in server.requests[0]
    text = " ".join(render_text(document).split())
    assert "Certificate: valid for app.test, issued by Analyzer Test CA" in text and "does not show whether" in text
    for mark in MARKS:
        assert mark not in captured.out + captured.err + text


@pytest.mark.parametrize(
    "cert,reason",
    [("expired", "certificate_expired"), ("other", "hostname_mismatch"), ("self", "untrusted_issuer")],
)
def test_certificate_failures_are_named_and_no_request_is_sent(net, cert, reason, capsys):
    server = net["serve"](cert=cert)
    assert cli.main(["check-https", "--base-url", "https://app.test/", "--json"]) == 1
    document = json.loads(capsys.readouterr().out)
    assert (document["outcome"], *_failure(document)) == ("failed", "tls", reason)
    assert document["tls"] is None and document["http"] is None and document["headers"] == []
    assert server.requests == []


def test_dns_failure_timeout_and_refusal_are_distinguished(net):
    assert _failure(check("https://unknown.test/")) == ("dns", "not_resolved")
    net["dns"]["slow.test"] = ["203.0.113.20"]
    net["timeout"].add("203.0.113.20")
    assert _failure(check("https://slow.test/")) == ("connect", "timeout")
    net["dns"]["closed.test"] = ["203.0.113.30"]
    assert _failure(check("https://closed.test/")) == ("connect", "refused")


@pytest.mark.parametrize(
    "answer",
    [["127.0.0.1"], ["203.0.113.10", "169.254.169.254"], ["fd00:ec2::254"], ["100.100.100.200"], ["::1"]],
)
def test_a_prohibited_dns_answer_stops_the_check_without_a_connection(net, answer):
    net["dns"]["app.test"] = answer
    assert _failure(check("https://app.test/")) == ("address", "prohibited_address")
    assert net["connected"] == []


def test_private_addresses_are_allowed_and_only_checked_addresses_are_contacted(net):
    server = net["serve"](address="10.20.30.40")
    assert check("https://app.test/")["outcome"] == "completed"
    # One lookup; the connection goes to the address that passed the check, never to the name again.
    assert net["resolved"] == ["app.test"] and net["connected"] == [("10.20.30.40", 443)]
    assert server.connections == 1


def test_a_redirect_is_reported_and_never_followed(net):
    server = net["serve"](response=REDIRECT)
    document = check("https://app.test/")
    assert document["http"]["redirect"] == {"scheme": "https", "same_host": False, "host": "sso.test"}
    assert "a redirect to sso.test" in " ".join(render_text(document).split())
    assert net["resolved"] == ["app.test"] and len(server.requests) == 1
    assert _row(document, "hsts")["state"] == ev.WEAK
    assert _row(document, "hsts")["summary"].startswith("max-age=0 tells browsers to delete")
    assert _row(document, "csp")["state"] == _row(document, "framing")["state"] == ev.NOT_APPLICABLE
    assert "MARKSTATE" not in json.dumps(document)


TO_HTTPS = b"HTTP/1.1 301 Moved Permanently\r\nLocation: https://app.test/login\r\nContent-Length: 0\r\n\r\n"
PLAIN = b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nServer: nginx\r\nContent-Length: 0\r\n\r\n"


def test_an_http_address_shows_whether_it_leads_to_https(net, capsys):
    server = net["serve"](cert=None, response=TO_HTTPS)
    assert cli.main(["check-https", "--base-url", "http://app.test/login"]) == 0
    captured = capsys.readouterr()
    assert "Sending one anonymous GET to http://app.test/login directly" in captured.err
    text = " ".join(captured.out.split())
    assert "Reachable: yes, from this machine" in text
    assert "Response: HTTP 301, a redirect to the same host over HTTPS" in text
    assert "TLS: not used: this address uses unencrypted HTTP" in text
    document = check("http://app.test/login")
    assert (document["outcome"], document["tls"], document["target"]) == ("completed", None, "http://app.test/login")
    assert _row(document, "https-redirect") == {
        "id": "https-redirect",
        "header": "Redirect to HTTPS",
        "state": ev.OBSERVED,
        "summary": "redirects to HTTPS on the same host",
    }
    assert _row(document, "hsts")["state"] == ev.NOT_APPLICABLE
    assert "does not check the HTTPS address itself" in document["limits"]
    # Port 80 of the checked address, one request, and the redirect target is never contacted.
    assert net["connected"] == [("203.0.113.10", 80)] * 2 and server.connections == 2
    assert server.requests[0].split("\r\n")[:2] == ["GET /login HTTP/1.1", "Host: app.test"]
    net["serve"](cert=None, response=PLAIN)
    plain = check("http://app.test/")
    assert _row(plain, "https-redirect") == {
        "id": "https-redirect",
        "header": "Redirect to HTTPS",
        "state": ev.WEAK,
        "summary": "answers with HTTP 200 without encryption instead of redirecting to HTTPS",
        "recommendation": "HTTP traffic can be read or changed in transit. Redirect this path directly to its HTTPS URL.",
    }
    # HSTS does not apply over HTTP; the start check leaves it to the report.
    assert start_check(plain)[0] == "⚠" and "not applicable" not in start_check(plain)[1]
    moved = _evaluate(302, ("Location", "/next"), media=None)
    assert moved["csp"][0] == ev.NOT_APPLICABLE  # an https:// target gets no redirect row
    assert "https-redirect" not in moved
    target = parse_target("http://app.test/")
    _, rows = ev.evaluate(302, [("location", "/next")], target)
    assert rows[0]["state"] == ev.WEAK and rows[0]["summary"] == "redirects, but not to an HTTPS address"


def test_plain_http_goes_through_http_proxy_in_absolute_form(net, monkeypatch, capsys):
    proxy = HttpProxy(TO_HTTPS)
    net["dns"]["proxy.test"] = ["192.0.2.8"]
    net["ports"]["192.0.2.8"] = proxy.port
    monkeypatch.setenv("HTTP_PROXY", f"http://user:MARKPROXYPW@proxy.test:{proxy.port}")
    monkeypatch.setenv("HTTPS_PROXY", "socks5://unused.test:1080")  # applies to https:// targets only
    try:
        assert cli.main(["check-https", "--base-url", "http://app.test/login", "--json"]) == 0
        captured = capsys.readouterr()
        document = json.loads(captured.out)
        assert document["route"] == {"kind": "proxy", "proxy": f"proxy.test:{proxy.port}"}
        assert _row(document, "https-redirect")["state"] == ev.OBSERVED
        assert "sees and can change unencrypted traffic" in document["limits"]
        assert net["resolved"] == ["proxy.test"] and net["connected"] == [("192.0.2.8", proxy.port)]
        request = proxy.requests[0]
        assert request.startswith("GET http://app.test/login HTTP/1.1\r\nHost: app.test\r\n")
        assert "Proxy-Authorization: Basic" in request and "MARKPROXYPW" not in captured.out + captured.err
        # The recorded request is what was sent, less the line with the proxy credentials.
        sent = [line for line in request.split("\r\n") if line and not line.startswith("Proxy-Authorization")]
        assert document["evidence"]["request"] == sent
        proxy.response = b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n"
        assert _failure(check("http://app.test/login")) == ("proxy", "proxy_auth_required")
        monkeypatch.setenv("NO_PROXY", "app.test")
        net["serve"](cert=None, response=TO_HTTPS)
        assert check("http://app.test/login")["route"] == {"kind": "direct", "address": "203.0.113.10"}
    finally:
        proxy.close()


def test_oversized_headers_end_the_check_with_a_diagnosis(net):
    net["serve"](response=b"HTTP/1.1 200 OK\r\nX-Filler: " + b"a" * 70_000 + b"\r\n\r\n")
    failed = check("https://app.test/")
    assert _failure(failed) == ("http", "headers_too_large")
    assert failed["tls"]["host"] == "app.test"


def test_the_proxy_route_reaches_only_the_proxy_and_keeps_its_credentials_private(net, monkeypatch, capsys):
    server = net["serve"]()
    proxy = Proxy(server.port)
    net["dns"]["proxy.test"] = ["192.0.2.8"]
    net["ports"]["192.0.2.8"] = proxy.port
    monkeypatch.setenv("HTTPS_PROXY", f"http://user:MARKPROXYPW@proxy.test:{proxy.port}")
    try:
        assert cli.main(["check-https", "--base-url", "https://app.test/", "--json"]) == 0
    finally:
        proxy.close()
    captured = capsys.readouterr()
    document = json.loads(captured.out)
    assert document["route"] == {"kind": "proxy", "proxy": f"proxy.test:{proxy.port}"}
    assert "inspects TLS replaces the certificate" in document["limits"]
    assert net["resolved"] == ["proxy.test"] and net["connected"] == [("192.0.2.8", proxy.port)]
    assert proxy.requests[0].startswith("CONNECT app.test:443 HTTP/1.1")
    assert "Proxy-Authorization: Basic" in proxy.requests[0]
    assert "Proxy-Authorization" not in server.requests[0]
    assert "MARKPROXYPW" not in captured.out + captured.err


def test_an_unsupported_proxy_is_named_before_any_connection(net, monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "socks5://proxy.test:1080")
    assert _failure(check("https://app.test/")) == ("proxy", "unsupported_proxy")
    assert net["resolved"] == [] and net["connected"] == []


def test_proxy_falls_back_to_its_next_address_within_the_deadline(net, monkeypatch):
    proxy = HttpProxy(TO_HTTPS)
    net["dns"]["proxy.test"] = ["192.0.2.7", "192.0.2.8"]
    net["timeout"].add("192.0.2.7")
    net["ports"]["192.0.2.8"] = proxy.port
    monkeypatch.setenv("HTTP_PROXY", f"http://proxy.test:{proxy.port}")
    try:
        assert check("http://app.test/")["outcome"] == "completed"
        assert net["resolved"] == ["proxy.test"]
        assert net["connected"] == [("192.0.2.7", proxy.port), ("192.0.2.8", proxy.port)]
        assert len(proxy.requests) == 1
    finally:
        proxy.close()


@pytest.mark.parametrize("proxy", [False, True])
def test_resolution_respects_the_total_deadline(net, monkeypatch, proxy):
    release, finished = threading.Event(), threading.Event()
    resolve = transport._resolve
    host = "proxy.test" if proxy else "app.test"
    net["dns"][host] = ["192.0.2.8"]
    if proxy:
        monkeypatch.setenv("HTTPS_PROXY", "http://proxy.test:8000")

    def stalled(*args, **kwargs):
        release.wait(3)
        try:
            return resolve(*args, **kwargs)
        finally:
            finished.set()

    monkeypatch.setattr(transport, "_resolve", stalled)
    monkeypatch.setattr(transport, "TOTAL_SECONDS", 0.05)
    started = time.monotonic()
    try:
        result = check("https://app.test/")
        assert time.monotonic() - started < 1
        assert _failure(result) == (("proxy", "proxy_timeout") if proxy else ("dns", "timeout"))
    finally:
        release.set()
        assert finished.wait(2)
    assert net["resolved"] == [host] and net["connected"] == []


def _evaluate(status, *headers, media="text/html"):
    target = parse_target("https://app.test/x")
    rows = [("content-type", media)] if media else []
    rows += [(name.lower(), value) for name, value in headers]
    _, result = ev.evaluate(status, rows, target)
    return {row["id"]: (row["state"], row["summary"]) for row in result}


def test_header_rules_follow_the_response_type_and_status():
    data = _evaluate(200, media="application/json")
    assert data["csp"][0] == data["framing"][0] == data["referrer-policy"][0] == ev.NOT_APPLICABLE
    assert data["hsts"][0] == data["content-type-options"][0] == ev.MISSING
    denied = _evaluate(401)
    assert denied["csp"][0] == denied["framing"][0] == ev.MISSING
    assert denied["referrer-policy"][1].startswith("missing: the browser default strict-origin-when-cross-origin")
    moved = _evaluate(302, ("Location", "/next"))
    assert moved["content-type-options"][0] == ev.NOT_APPLICABLE and moved["referrer-policy"][0] == ev.MISSING


def test_content_security_policy_is_evaluated_for_the_named_points_only():
    rows = _evaluate(200, ("Content-Security-Policy-Report-Only", "script-src 'self'"))
    assert rows["csp"] == (
        ev.MISSING,
        "missing: no enforced policy restricts scripts; a report-only policy is present but blocks nothing",
    )
    assert rows["csp-report-only"][1] == (
        "reports only, enforces nothing: would restrict script sources, inline scripts, event handlers and eval"
    )
    rows = _evaluate(200, ("Content-Security-Policy", "default-src * 'unsafe-inline'"))
    assert rows["csp"] == (
        ev.WEAK,
        "allows arbitrary inline scripts, scripts from any HTTPS host, arbitrary inline event handlers",
    )
    rows = _evaluate(
        200,
        ("Content-Security-Policy", "script-src 'unsafe-inline' 'nonce-abc' https:"),
        ("Content-Security-Policy", "default-src 'self'"),
    )
    assert rows["csp"] == (
        ev.RESTRICTED,
        "2 policies apply together — restricts script sources, inline scripts, event handlers and eval",
    )
    rows = _evaluate(200, ("Content-Security-Policy", "img-src 'self'"))
    assert rows["csp"] == (ev.WEAK, "no script directive or default-src restricts scripts")
    rows = _evaluate(200, ("Content-Security-Policy", "script-src 'self' 'unsafe-eval' data:"))
    assert rows["csp"] == (
        ev.WEAK,
        "allows data: scripts, eval",
    )
    # 'strict-dynamic' makes browsers ignore 'unsafe-inline' and scheme sources; a nonce keeps it strict.
    rows = _evaluate(
        200, ("Content-Security-Policy", "script-src 'nonce-abc' 'unsafe-inline' 'strict-dynamic' https: data:")
    )
    assert rows["csp"] == (ev.RESTRICTED, "restricts script sources, inline scripts, event handlers and eval")
    # Report-only policies enforce nothing, so only the enforced policy decides the state.
    rows = _evaluate(200, ("Content-Security-Policy-Report-Only", "script-src 'unsafe-eval'"))
    assert rows["csp-report-only"] == (
        ev.OBSERVED,
        "reports only, enforces nothing: would allow eval",
    )
    assert _evaluate(200, ("Content-Security-Policy", "default-src 'self'; frame-ancestors *"))["framing"] == (
        ev.WEAK,
        "frame-ancestors allows any HTTPS site",
    )
    assert rows["framing"] == (ev.MISSING, "no response header restricts embedding")
    assert (
        _evaluate(200, ("Content-Security-Policy", "script-src 'self'; s\N{LATIN SMALL LETTER E WITH ACUTE}lf"))["csp"][
            0
        ]
        == ev.NOT_CHECKABLE
    )
    assert _evaluate(200, ("X-Frame-Options", "ALLOW-FROM https://x.test"))["framing"][0] == ev.UNUSABLE


def test_hsts_and_other_header_values_are_validated():
    rows = _evaluate(
        200,
        ("Strict-Transport-Security", "includeSubDomains"),
        ("X-Content-Type-Options", "sniff"),
        ("Referrer-Policy", "bogus"),
    )
    assert rows["hsts"][0] == rows["content-type-options"][0] == rows["referrer-policy"][0] == ev.UNUSABLE
    rows = _evaluate(200, ("Strict-Transport-Security", 'max-age="600"'), ("Strict-Transport-Security", "max-age=0"))
    assert rows["hsts"] == (
        ev.WEAK,
        "max-age=600 (0 days), this rule covers only this host. Less than 180 days; only the first of several headers counts",
    )


@pytest.mark.parametrize(
    "headers,expected",
    [
        ((), (ev.NOT_CHECKABLE, "not set in this answer")),
        ((("Access-Control-Allow-Origin", "*"),), (ev.OBSERVED, "public access for any origin without credentials")),
        (
            (("Access-Control-Allow-Origin", "*"), ("Access-Control-Allow-Credentials", "true")),
            (ev.UNUSABLE, "* with Access-Control-Allow-Credentials: true"),
        ),
        ((("Access-Control-Allow-Origin", "null"),), (ev.WEAK, "null: sandboxed pages of any site")),
        (
            (("Access-Control-Allow-Origin", "https://web.test:8443"), ("Access-Control-Allow-Credentials", "true")),
            (ev.OBSERVED, "names https://web.test:8443 with credentials"),
        ),
        ((("Access-Control-Allow-Origin", "https://a.test, https://b.test"),), (ev.UNUSABLE, "several values")),
        (
            (("Access-Control-Allow-Origin", "https://x.test/<script>"),),
            (ev.UNUSABLE, "present, but not a valid origin"),
        ),
    ],
)
def test_cors_is_judged_only_from_the_answer_without_an_origin(headers, expected):
    state, summary = _evaluate(200, *headers, media="application/json")["cors"]
    assert (state, summary[: len(expected[1])]) == expected
    assert "<" not in summary


def test_version_headers_are_reduced_to_safe_names_and_weak_with_a_version():
    assert _evaluate(200)["version-headers"] == (ev.NOT_SET, "no server or framework names sent")
    rows = _evaluate(302, ("Server", "nginx"), ("X-Powered-By", "Express"), ("Location", "/next"))
    assert rows["version-headers"] == (
        ev.OBSERVED,
        "product names without versions: Server: nginx; X-Powered-By: Express",
    )
    rows = _evaluate(
        200, ("Server", "Apache/2.4.41 (Ubuntu)"), ("X-Powered-By", "PHP/7.4.3"), ("X-AspNet-Version", "4.0.30319")
    )
    assert rows["version-headers"] == (
        ev.WEAK,
        "versions disclosed: Server: Apache/2.4.41 (Ubuntu); X-Powered-By: PHP/7.4.3; X-AspNet-Version: 4.0.30319",
    )
    hostile = "x|<script>`MARK`</script>" + "a" * 400
    rows = _evaluate(
        200, *((name, hostile) for name in ("Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"))
    )
    state, summary = rows["version-headers"]
    assert state == ev.OBSERVED and len(summary) <= 300
    assert not set("|<>`") & set(summary)


def test_console_output_counts_states_wraps_and_names_open_headers():
    target = parse_target("https://app.test/login")
    http, rows = ev.evaluate(
        200,
        [
            ("content-type", "text/html"),
            ("strict-transport-security", "max-age=31536000"),
            ("content-security-policy", "script-src 'self' 'unsafe-inline'"),
            ("server", "nginx/1.25.3"),
        ],
        target,
    )
    document = _completed(http=http, headers=rows)
    text = render_text(document, width=72)
    assert all(len(line) <= 72 for line in text.splitlines())
    assert "Headers: 1 observed · 2 weak · 6 missing · 1 not checkable · 7 not set" in " ".join(text.split())
    symbol, line = start_check(document)
    assert symbol == "⚠"
    assert line == (
        "reachable from this machine: HTTP 200 (HTML), TLSv1.3, certificate valid for 26 more days (renewal notice); headers: 1 observed, "
        "2 weak (Content-Security-Policy, Server and framework versions), "
        "6 missing (X-Content-Type-Options, Referrer-Policy, CSP object-src, CSP base-uri, CSP form-action, Framing protection), 1 not checkable, 7 not set. "
        "Details in the report."
    )
    clean = [{"id": "hsts", "header": "Strict-Transport-Security", "state": ev.OBSERVED, "summary": "x"}]
    assert start_check(_completed(headers=clean))[0] == "·"
    assert start_check(_completed(headers=clean, tls={"days_remaining": 31}))[0] == "✓"
    assert start_check(_failed()) == (
        "⚠",
        "reached from this machine, but the TLS check failed: the certificate has expired.",
    )


@pytest.mark.parametrize(
    ("stage", "detail", "line"),
    [
        (
            "dns",
            "the host name could not be resolved",
            "not reachable from this machine: the name resolution failed: the host name could not be resolved.",
        ),
        (
            "connect",
            "the host refused the connection on port 443",
            "not reachable from this machine: the connection failed: the host refused the connection on port 443.",
        ),
        (
            "proxy",
            "the proxy proxy.test could not be reached",
            "not reachable from this machine: the proxy failed: the proxy proxy.test could not be reached.",
        ),
        (
            "http",
            "the server did not answer with HTTP/1.x",
            "reached from this machine, but the HTTP check failed: the server did not answer with HTTP/1.x.",
        ),
        (
            "address",
            "the address is not allowed",
            "From this machine, the check failed at the destination check stage: the address is not allowed.",
        ),
    ],
)
def test_the_start_check_says_first_whether_the_target_answered_this_machine(stage, detail, line):
    assert start_check(_failed(stage, "x", detail)) == ("⚠", line)


def _completed(**changes):
    document = {
        "schema_version": SCHEMA_VERSION,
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
            "issuer": "Test CA",
            "not_after": "2027-01-01T00:00:00Z",
            "days_remaining": 26,
        },
        "http": {
            "status": 302,
            **ev.response_context(302, "text/html", empty=False, proxy=False),
            "content_type": "text/html",
            "redirect": {"scheme": "https", "same_host": False, "host": "sso.test"},
            "ignored_header_lines": 0,
        },
        "headers": [{"id": "hsts", "header": "Strict-Transport-Security", "state": "missing", "summary": "missing: x"}],
        "evidence": {"request": ["GET /login HTTP/1.1", "Host: app.test"], "status_line": "HTTP 302", "headers": []},
        "limits": "limits",
    }
    return ev.with_guidance({**document, **changes})


def _failed(stage="tls", reason="certificate_expired", detail="the certificate has expired"):
    failure = {"stage": stage, "reason": reason, "detail": detail}
    return _completed(outcome="failed", failure=failure, tls=None, http=None, headers=[])


@pytest.mark.parametrize(
    ("days", "state", "symbol"),
    [
        (0, "warning", "⚠"),
        (1, "warning", "⚠"),
        (7, "warning", "⚠"),
        (8, "notice", "·"),
        (30, "notice", "·"),
        (31, "ok", "✓"),
        (None, None, "✓"),
    ],
)
def test_renewal_uses_whole_days_without_changing_validity(days, state, symbol):
    tls = {
        "host": "app.test",
        "version": "TLSv1.3",
        "cipher": "test",
        "days_remaining": days,
        "not_after": "2027-01-01T00:00:00Z" if days is not None else None,
    }
    document = _completed(tls=tls, headers=[])
    text = " ".join(render_text(document).split())
    assert "Certificate: valid for app.test" in text
    assert start_check(document)[0] == symbol
    published = phase.deployment_block(document["target"], "internal", document)["https_check"]
    assert published["tls"].get("renewal") == tls.get("renewal")
    if state:
        assert tls["renewal"]["state"] == state
        assert f"Renewal: {state}" in text and tls["renewal"]["summary"] in text
    else:
        assert "renewal" not in tls and "Renewal:" not in text
    if days == 0:
        assert "less than one day" in text and "less than one day" in start_check(document)[1]
    assert _failed()["tls"] is None


@pytest.mark.parametrize("status", [200, 401, 403, 404, 499, 500, 503, 599])
def test_http_status_is_separate_from_header_results(net, capsys, status):
    server = net["serve"](response=HTML.replace(b"200 OK", str(status).encode() + b" Response"))
    assert cli.main(["check-https", "--base-url", "https://app.test/", "--json"]) == 0
    document = json.loads(capsys.readouterr().out)
    assert document["outcome"] == "completed" and document["http"]["status"] == status
    assert len(server.requests) == 1
    assert all(
        row["state"] in (ev.OBSERVED, ev.RESTRICTED, ev.NOT_CHECKABLE, ev.NOT_SET) for row in document["headers"]
    )
    warn = status == 404 or status >= 500
    assert ("notice" in document["http"]) == warn
    assert ("error page" in " ".join(render_text(document).split())) == warn
    # Isolate the status from the two-day test certificate's renewal warning.
    summary = _completed(http=document["http"], tls={"days_remaining": 60}, headers=document["headers"])
    symbol, line = start_check(summary)
    assert symbol == ("⚠" if warn else "✓")
    assert ("possible error page" in line) == warn
    assert f"HTTP {status}" in line


def test_guidance_is_consistent_in_the_command_and_report(tmp_path, net):
    from renderers import compose_threat_model as compose

    from tests.test_compose_threat_model_cov import _mk_ctx

    server = net["serve"](
        response=(
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/html\r\n"
            b"Strict-Transport-Security: max-age=0\r\nX-Content-Type-Options: invalid\r\n"
            b"Content-Security-Policy: script-src 'unsafe-eval' 'nonce-MARKNONCE'\r\n"
            b"Content-Security-Policy-Report-Only: \r\nAccess-Control-Allow-Origin: null\r\n"
            b"Server: Example/1.3\r\nSet-Cookie: session=MARKCOOKIE\r\n\r\n"
        )
    )
    url = "https://app.test/login?token=MARKQUERY"
    document = check(url)
    text = " ".join(render_text(document).split())
    block = phase.deployment_block(url, None, document)
    observation = block["https_check"]
    assert observation["headers"] == document["headers"]
    assert observation["http"] == document["http"]
    assert observation["tls"] == document["tls"]
    report = compose._render_appendix_platform_deployment(
        _mk_ctx(tmp_path, yaml_data={"meta": {"deployment": block}}), None, {}
    )
    assert len(server.requests) == 1
    assert {row["state"] for row in document["headers"]} == {ev.MISSING, ev.WEAK, ev.UNUSABLE, ev.NOT_SET}
    assert {row["id"] for row in document["headers"]} == set(ev.HEADERS) - {
        "https-redirect",
        "content-type",
        "cache-control",
    }
    actionable = [row for row in document["headers"] if row["state"] != ev.NOT_SET]
    assert len(actionable) == 12
    assert all("recommendation" not in row for row in document["headers"] if row["state"] == ev.NOT_SET)
    for guidance in [
        document["http"]["notice"],
        document["tls"]["renewal"]["summary"],
        *(row["recommendation"] for row in actionable),
    ]:
        assert guidance and guidance in text
        # The browser default is what this advice asks for, so the report gives the reason for no finding instead.
        assert (guidance in report) is not guidance.startswith("Set Referrer-Policy")
    assert "frame-ancestors" in text and "nosniff" in text
    assert all(mark not in text + report + json.dumps(block) for mark in MARKS)
    # Rebuild advice from fixed values, even if the private record was edited.
    document["http"]["notice"] = "MARKSTATE"
    document["tls"]["renewal"]["summary"] = "MARKSTATE"
    document["headers"][0]["recommendation"] = "MARKSTATE"
    assert phase.deployment_block(url, None, document) == block


def test_the_assess_phase_checks_once_records_failures_and_reuses_a_completed_result(tmp_path, monkeypatch):
    calls, lines = [], []

    def say(symbol, text):
        lines.append((symbol, text))

    results = iter([_failed(), _completed()])
    monkeypatch.setattr(phase, "check", lambda url, exposure: calls.append(url) or next(results))
    url = "https://app.test/login?k=MARKQUERY"
    assert phase.run_phase(url, "internal", tmp_path, resume=False, say=say)["outcome"] == "failed"
    assert lines[-1] == ("⚠", "reached from this machine, but the TLS check failed: the certificate has expired.")
    # A failed result is checked once more on resume; a completed one is reused.
    assert phase.run_phase(url, "internal", tmp_path, resume=True, say=say)["outcome"] == "completed"
    assert lines[-1] == (
        "⚠",
        "reachable from this machine: HTTP 302, a redirect to sso.test (redirect, limited), TLSv1.3, certificate valid for 26 more days (renewal notice); headers: "
        "1 missing (Strict-Transport-Security). Details in the report.",
    )
    assert phase.run_phase(url, "internal", tmp_path, resume=True, say=say)["outcome"] == "completed"
    assert len(calls) == 2 and lines[-1] == ("·", "reusing the HTTPS check of the interrupted run")
    # Another target or another exposure statement is never relabelled; it needs its own check.
    monkeypatch.setattr(
        phase, "check", lambda url, exposure: calls.append(url) or _completed(target="https://app.test/other")
    )
    phase.run_phase("https://app.test/other", "internal", tmp_path, resume=True, say=say)
    phase.run_phase("https://app.test/other", "public", tmp_path, resume=True, say=say)
    assert len(calls) == 4

    def broken(url, exposure):
        raise RuntimeError("defect")

    monkeypatch.setattr(phase, "check", broken)
    document = phase.run_phase("https://app.test/", "public", tmp_path, resume=False, say=say)
    assert (document["outcome"], document["failure"]["reason"]) == ("failed", "check_failed")
    assert "MARKQUERY" not in (tmp_path / phase.ARTIFACT).read_text() + json.dumps(lines)


def test_resume_matches_the_complete_request_without_publishing_it(tmp_path, monkeypatch):
    from jsonschema import Draft202012Validator

    from appsec_analyzer import resource_root

    schema = yaml.safe_load((resource_root() / "schemas/threat-model.output.schema.yaml").read_text())
    validator = Draft202012Validator(schema["properties"]["meta"]["properties"]["deployment"])
    calls, messages = [], []

    def observe(url, exposure):
        calls.append(url)
        return _completed(target=parse_target(url).display, expected_exposure=exposure)

    monkeypatch.setattr(phase, "check", observe)
    path = tmp_path / phase.ARTIFACT

    def run(url):
        document = phase.run_phase(url, None, tmp_path, resume=True, say=lambda *args: messages.append(args))
        block = phase.deployment_block(url, None, document)
        validator.validate(block)
        assert block["https_check"]["target"] == block["base_url"]
        private = json.loads(path.read_text())
        assert "MARKQUERY" not in json.dumps([private, block, messages])
        assert private["request_sha256"] not in json.dumps([document, block, messages])
        return block["base_url"]

    base = "https://app.test/login"
    run(base + "?view=MARKQUERY#one")
    run(base + "?view=MARKQUERY#two")
    assert len(calls) == 1
    run(base + "?view=second")
    run(base)
    assert len(calls) == 3
    legacy = json.loads(path.read_text())
    legacy.pop("request_sha256")
    path.write_text(json.dumps(legacy))
    run(base)
    assert len(calls) == 4
    long_url = "https://" + ".".join(["a" * 60] * 4) + ":8443/" + "p" * 300
    a = run(long_url + "first")
    b = run(long_url + "second")
    assert len(a) == 300 and a == b and a.endswith("...")
    assert len(calls) == 6 and parse_target(calls[-1]).request_path.endswith("second")
    run(long_url + "second")
    assert len(calls) == 6
    for field, malformed in (("http", None), ("headers", [{}]), ("tls", None)):
        saved = json.loads(path.read_text())
        saved[field] = malformed
        path.write_text(json.dumps(saved))
        before = len(calls)
        run(long_url + "second")
        assert len(calls) == before + 1


def test_the_report_block_validates_against_both_schemas():
    from jsonschema import Draft202012Validator

    from appsec_analyzer import resource_root

    schema = yaml.safe_load((resource_root() / "schemas/threat-model.output.schema.yaml").read_text())
    validator = Draft202012Validator(schema["properties"]["meta"]["properties"]["deployment"])
    _, every_row = ev.evaluate(
        200,
        [
            ("content-type", "text/html"),
            ("strict-transport-security", "max-age=0"),
            ("content-security-policy", "script-src 'unsafe-eval'; frame-ancestors *"),
            ("content-security-policy-report-only", "script-src 'self'"),
            ("access-control-allow-origin", "null"),
            ("server", "Apache/2.4.41 (Ubuntu)"),
        ],
        parse_target("https://app.test/"),
    )
    assert len(every_row) == 18 and {row["state"] for row in every_row} == {
        ev.WEAK,
        ev.MISSING,
        ev.OBSERVED,
        ev.NOT_SET,
    }
    http, http_rows = ev.evaluate(200, [("content-type", "text/html")], parse_target("http://app.test/"))
    http_document = _completed(target="http://app.test/", tls=None, http=http, headers=http_rows)
    assert len(http_rows) == 13 and http_rows[0]["id"] == "https-redirect"
    error, error_rows = ev.evaluate(404, [], parse_target("https://app.test/"))
    documents = (
        _completed(),
        _completed(headers=every_row),
        _completed(http=error, headers=error_rows),
        http_document,
        _failed("dns", "not_resolved", "x"),
        None,
    )
    for document in documents:
        block = phase.deployment_block("https://app.test/login?k=MARKQUERY", "internal", document)
        assert not list(validator.iter_errors(block)), block
        assert "MARKQUERY" not in json.dumps(block)
    assert phase.deployment_block(None, "public", _completed()) is None
    assert phase.deployment_block("http://app.test/", None, None) == {
        "base_url": "http://app.test/",
        "expected_exposure": "unknown",
    }
    rows = [{"id": "x", "state": "observed"}, {"id": "csp", "state": "observed", "summary": "a | b"}]
    block = phase.deployment_block("https://app.test/", "public", _completed(headers=rows))
    assert block["https_check"]["headers"] == [
        {"id": "csp", "header": "Content-Security-Policy", "state": "observed", "summary": ""}
    ]
    v2 = yaml.safe_load((resource_root() / "schemas/threat-model.output-v2.schema.yaml").read_text())
    assert v2["properties"]["meta"]["properties"]["deployment"]["$ref"].endswith(
        "/properties/meta/properties/deployment"
    )


def _cells(report, name):
    """The status and the result of one row of the appendix table."""
    row = next(line for line in report.splitlines() if line.startswith("<tr><td") and f">{name}</td>" in line)
    return re.findall(r"<td[^>]*>(.*?)</td>", row)[1:]


def test_the_report_section_renders_the_observation_and_is_absent_without_it(tmp_path, berlin_time):
    from renderers import compose_threat_model as compose

    from tests.test_compose_threat_model_cov import _mk_ctx

    def render(meta):
        return compose._render_appendix_platform_deployment(_mk_ctx(tmp_path, yaml_data={"meta": meta}), None, {})

    out = render({"deployment": phase.deployment_block("https://app.test/login", "internal", _completed())})
    assert out.startswith('<a id="appendix-platform-and-deployment-checks"></a>\n## Appendix: Platform and Deployment')
    assert "checked 2026-12-05 11:00 CET" in out and "exposure declared by the operator: internal" in out
    assert "From this machine, the HTTPS endpoint answered with HTTP 302, a redirect to sso.test." in out
    status, result = _cells(out, "TLS version")
    assert status == "✅ In place" and "TLS 1.3 with <code>TLS_AES_128_GCM_SHA256</code>" in result
    assert "were not tested" in result
    # A redirect is no representative response, so its gap is an observation, not an open protection.
    assert _cells(out, "Strict-Transport-Security")[0] == "Observation"
    assert "open protection" not in out
    assert "They change no finding, severity, or score." in out
    legacy = phase.deployment_block("https://app.test/login", "internal", _completed())
    legacy["https_check"]["tls"].pop("renewal")
    legacy["https_check"]["headers"][0].pop("recommendation")
    old_out = render({"deployment": legacy})
    assert _cells(old_out, "Certificate")[0] == "✅ Valid" and "Strict-Transport-Security" in old_out
    assert render({"deployment": phase.deployment_block("https://app.test/", None, None)}) == ""
    assert render({}) == ""


@pytest.mark.parametrize(
    ("policy", "state", "expected"),
    [
        ("default-src 'self'; script-src-elem 'unsafe-inline'", ev.WEAK, "allows arbitrary inline scripts"),
        ("script-src 'none'; script-src-attr 'unsafe-inline'", ev.WEAK, "allows arbitrary inline event handlers"),
        (
            "default-src 'unsafe-inline'; script-src-elem 'none'; script-src-attr 'none'",
            ev.RESTRICTED,
            "restricts script sources",
        ),
        ("script-src 'unsafe-eval'; script-src-elem 'none'; script-src-attr 'none'", ev.WEAK, "allows eval"),
        ("script-src-elem 'self'; script-src-attr 'none'", ev.WEAK, "allows eval"),
        ("script-src 'self'; script-src-elem https:", ev.WEAK, "any HTTPS host"),
        (
            "script-src-elem 'unsafe-inline'; script-src 'none', default-src 'self'",
            ev.RESTRICTED,
            "2 policies apply together",
        ),
        (
            "default-src 'self'; script-src-elem 'unsafe-inline' 'nonce-MARKNONCE'",
            ev.RESTRICTED,
            "restricts script sources",
        ),
        ("script-src 'unsafe-inline' 'nonce-'", ev.NOT_CHECKABLE, "unsupported"),
        ("script-src 'unsafe-inline' 'sha256-1234'", ev.RESTRICTED, "restricts script sources"),
        (
            "script-src 'self'; script-src-elem 'unsafe-inline' 'strict-dynamic' https:",
            ev.RESTRICTED,
            "restricts script sources",
        ),
        ("script-src data:, script-src blob:", ev.RESTRICTED, "restricts script sources"),
        ("script-src 'none'; script-src-elem data: blob:", ev.WEAK, "blob: scripts, data: scripts"),
        ("script-src 'none'; script-src-attr 'unsupported'", ev.NOT_CHECKABLE, "unsupported"),
    ],
)
def test_csp_effective_script_rules(policy, state, expected):
    rows = _evaluate(
        200, ("Content-Security-Policy", policy), ("Content-Security-Policy-Report-Only", "default-src 'none'")
    )
    assert rows["csp"][0] == state and expected in rows["csp"][1]
    assert "MARKNONCE" not in str(rows)
    assert rows["csp-report-only"][0] == ev.OBSERVED


def test_csp_destination_rules():
    rows = _evaluate(
        200,
        ("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none' *"),
        ("Content-Security-Policy-Report-Only", "base-uri 'none'; form-action 'none'"),
        ("X-Frame-Options", "DENY"),
    )
    assert rows["base-uri"][0] == rows["form-action"][0] == ev.MISSING
    assert rows["object-src"][0] == rows["connect-src"][0] == ev.RESTRICTED
    assert "default-src" in rows["object-src"][1]
    assert rows["framing"][0] == ev.WEAK
    assert rows["upgrade-insecure-requests"][0] == ev.NOT_SET
    rows = _evaluate(
        200,
        (
            "Content-Security-Policy",
            "object-src *; base-uri https:; form-action *; connect-src *; upgrade-insecure-requests",
        ),
        ("Content-Security-Policy", "object-src 'none'; form-action 'self'; frame-ancestors 'self'"),
    )
    assert rows["object-src"][0] == rows["form-action"][0] == rows["framing"][0] == ev.RESTRICTED
    assert rows["base-uri"][0] == ev.WEAK
    assert rows["connect-src"][0] == rows["upgrade-insecure-requests"][0] == ev.OBSERVED
    assert _evaluate(200, ("Content-Security-Policy", "default-src *"))["object-src"][0] == ev.WEAK
    unknown = _evaluate(200, ("Content-Security-Policy", "frame-ancestors 'bogus'"), ("X-Frame-Options", "DENY"))
    assert unknown["framing"][0] == ev.NOT_CHECKABLE


@pytest.mark.parametrize(
    ("value", "state"),
    [
        ("0", ev.WEAK),
        ("1", ev.WEAK),
        (str(180 * 86400 - 1), ev.WEAK),
        (str(180 * 86400), ev.NOTICE),
        (str(365 * 86400 - 1), ev.NOTICE),
        (str(365 * 86400), ev.OBSERVED),
        ("99999999", ev.OBSERVED),
        ("²", ev.UNUSABLE),
        ('"600', ev.UNUSABLE),
        ("1; max-age=2", ev.UNUSABLE),
        ("31536000; includeSubDomains=false", ev.UNUSABLE),
    ],
)
def test_hsts_duration(value, state):
    header = ("Strict-Transport-Security", f"max-age={value}")
    row = _evaluate(200, header)["hsts"]
    assert row[0] == state
    if state == ev.OBSERVED:
        assert "only this host" in row[1] and "one-year target" in row[1]
    assert (
        _evaluate(200, ("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload"))["hsts"][0]
        == ev.OBSERVED
    )


@pytest.mark.parametrize(
    ("origin", "credentials", "expected"),
    [
        ("*", "true", ev.UNUSABLE),
        ("*", None, ev.OBSERVED),
        ("null", "true", ev.WEAK),
        ("https://web.test/", None, ev.UNUSABLE),
        ("https://web.test?MARKQUERY", None, ev.UNUSABLE),
        ("https://MARKQUERY@web.test", None, ev.UNUSABLE),
        ("https://web.test", "TRUE", ev.UNUSABLE),
        ("https://web.test", "true", ev.OBSERVED),
        (None, "true", ev.NOT_CHECKABLE),
    ],
)
def test_passive_cors_limits(origin, credentials, expected):
    headers = []
    if origin:
        headers.append(("Access-Control-Allow-Origin", origin))
    if credentials:
        headers.append(("Access-Control-Allow-Credentials", credentials))
    state, summary = _evaluate(200, *headers)["cors"]
    assert state == expected and "MARKQUERY" not in summary
    if origin == "*" and credentials:
        assert "block credentialed reads" in summary and "without credentials" in summary


def test_browser_policy_context():
    keys = {"permissions-policy", "coop", "coep", "corp"}
    absent = _evaluate(200)
    assert all(absent[key][0] == ev.NOT_SET for key in keys)
    headers = [
        ("Permissions-Policy", "geolocation=*, camera=(), microphone=(self)"),
        ("Cross-Origin-Opener-Policy", 'same-origin; report-to="MARKSTATE"'),
        ("Cross-Origin-Embedder-Policy", "require-corp"),
        ("Cross-Origin-Resource-Policy", "same-site"),
    ]
    rows = _evaluate(200, *headers)
    assert all(rows[key][0] == ev.OBSERVED for key in keys)
    assert "camera disabled" in rows["permissions-policy"][1]
    assert "microphone same origin" in rows["permissions-policy"][1]
    assert "geolocation all origins" in rows["permissions-policy"][1]
    assert "MARKSTATE" not in str(rows)
    assert not keys.intersection(_evaluate(302, *headers))
    assert keys.intersection(_evaluate(200, *headers, media="application/json")) == {"corp"}
    unknown = _evaluate(200, *((name, "MARKSTATE") for name, _ in headers))
    assert all(unknown[key][0] == ev.NOT_CHECKABLE for key in keys)
    assert "MARKSTATE" not in str(unknown)


def test_browser_policy_projection(tmp_path):
    from jsonschema import Draft202012Validator
    from renderers import compose_threat_model as compose

    from appsec_analyzer import resource_root
    from tests.test_compose_threat_model_cov import _mk_ctx

    url = "http://app.test/"
    http, rows = ev.evaluate(
        200,
        [
            ("content-type", "text/html"),
            (
                "content-security-policy",
                "default-src 'self'; script-src-elem 'unsafe-inline'; object-src 'none'; base-uri *",
            ),
            ("content-security-policy-report-only", "script-src 'nonce-MARKNONCE'"),
            ("permissions-policy", 'camera=("https://MARKSTATE.test")'),
            ("cross-origin-opener-policy", "same-origin"),
            ("cross-origin-embedder-policy", "credentialless"),
            ("cross-origin-resource-policy", "same-origin"),
        ],
        parse_target(url),
    )
    doc = _completed(target=url, http=http, headers=rows, tls=None)
    block = phase.deployment_block(url, None, doc)
    assert len(rows) == 19
    assert {row["id"] for row in rows} == set(ev.HEADERS) - {"content-type", "cache-control"}
    assert block["https_check"]["headers"] == rows
    schema = yaml.safe_load((resource_root() / "schemas/threat-model.output.schema.yaml").read_text())
    validator = Draft202012Validator(schema["properties"]["meta"]["properties"]["deployment"])
    validator.validate(block)
    report = compose._render_appendix_platform_deployment(
        _mk_ctx(tmp_path, yaml_data={"meta": {"deployment": block}}), None, {}
    )
    text = " ".join(render_text(doc, width=120).split())
    for item in (
        "allows arbitrary inline scripts",
        "credentialless",
        "Cross-Origin-Opener-Policy",
        "CSP object-src",
        "restricted",
    ):
        # The report starts a result with a capital letter, and "restricted" is a protection in place.
        shown = {"restricted": "✅ In place"}.get(item, item).lower()
        assert shown in report.lower() and item in text
    assert all(mark not in json.dumps(block) + report + text for mark in MARKS)
    assert "Content-Security-Policy" in start_check(doc)[1]


def test_hsts_on_ip_and_uncertain_csp_are_not_reported_as_protection():
    http, rows = ev.evaluate(
        200,
        [("content-type", "text/html"), ("strict-transport-security", "max-age=31536000")],
        parse_target("https://192.0.2.18/"),
    )
    assert rows[0]["id"] == "hsts" and rows[0]["state"] == ev.NOT_APPLICABLE
    _, policies = ev.evaluate(
        200,
        [("content-type", "text/html"), ("content-security-policy", "script-src 'unrecognized'")],
        parse_target("https://app.test/"),
    )
    csp = next(row for row in policies if row["id"] == "csp")
    assert start_check(_completed(http=http, headers=[csp], tls={"days_remaining": 60}))[0] == "·"


# --- Cookie attributes, response evidence, and report links (REQ-053) ---


def test_cookie_attributes_are_rated_without_reading_values():
    secure = ("Set-Cookie", "session=MARKCOOKIE; Secure; HttpOnly; SameSite=Lax")
    assert _evaluate(200, secure)["cookies"] == (
        ev.OBSERVED,
        "1 cookie: session (Secure, HttpOnly, SameSite=Lax)",
    )
    assert _evaluate(200)["cookies"] == (ev.NOT_SET, "this response sets no cookies")
    state, summary = _evaluate(200, ("Set-Cookie", "prefs=MARKCOOKIE; Secure; SameSite=Strict"))["cookies"]
    assert state == ev.NOTICE and "no HttpOnly" in summary
    state, summary = _evaluate(200, ("Set-Cookie", "session=MARKCOOKIE; HttpOnly"))["cookies"]
    assert state == ev.WEAK and "no Secure" in summary and "SameSite not set" in summary
    state, summary = _evaluate(200, ("Set-Cookie", "x=MARKCOOKIE; HttpOnly; SameSite=None"))["cookies"]
    assert state == ev.WEAK and "SameSite=None without Secure" in summary
    assert _evaluate(200, ("Set-Cookie", "x=1; Secure; HttpOnly; SameSite=bogus"))["cookies"][1].endswith(
        "SameSite invalid)"
    )
    # Over unencrypted HTTP a missing Secure is no separate gap: the redirect row covers transport.
    _, rows = ev.evaluate(200, [("set-cookie", "session=MARKCOOKIE; HttpOnly")], parse_target("http://app.test/"))
    assert next(row for row in rows if row["id"] == "cookies")["state"] == ev.OBSERVED
    # Hostile names are replaced; many cookies stay within the summary limit; values never appear.
    many = [("Set-Cookie", f"name{i}=MARKCOOKIE") for i in range(20)] + [("Set-Cookie", "x|<b>`=MARKCOOKIE; Secure")]
    state, summary = _evaluate(200, *many)["cookies"]
    assert state == ev.WEAK and len(summary) <= 300 and "more" in summary
    assert "MARKCOOKIE" not in summary and not set("|<>`") & set(summary)
    assert "unnamed" in _evaluate(200, ("Set-Cookie", "x|y=1; Secure; HttpOnly"))["cookies"][1]


def test_the_evidence_keeps_only_evaluated_headers_masked_and_bounded():
    from appsec_analyzer.https_check import evidence

    headers = [
        ("set-cookie", "session=MARKCOOKIE"),
        ("location", "https://sso.test/cb?state=MARKSTATE"),
        ("authorization", "Bearer MARKSTATE"),
        ("x-api-key", "MARKSTATE"),
        ("content-security-policy", "script-src 'nonce-MARKNONCE' 'sha256-MARKNONCE'; report-uri /csp?t=MARKQUERY"),
        ("permissions-policy", 'camera=("https://cam.test/x?k=MARKQUERY")'),
        ("server", "nginx/1.25 \x07`<b>"),
        ("strict-transport-security", "max-age=63072000"),
        ("content-type", "text/html"),
        ("x-frame-options", "A" * 900),
    ]
    found = evidence.excerpt(200, headers)
    assert found["status_line"] == "HTTP 200"
    names = [line["name"] for line in found["headers"]]
    # The fixed order of the check, not the order of the response.
    assert names == [
        "Content-Type",
        "Strict-Transport-Security",
        "Content-Security-Policy",
        "X-Frame-Options",
        "Permissions-Policy",
        "Server",
    ]
    text = json.dumps(found)
    assert all(mark not in text for mark in MARKS)
    values = {line["name"]: line["value"] for line in found["headers"]}
    assert values["Content-Security-Policy"] == "script-src 'nonce-…' 'sha256-…'; report-uri /csp?…"
    assert values["Server"] == "nginx/1.25 ??<b>"
    assert len(values["X-Frame-Options"]) == evidence.MAX_VALUE and values["X-Frame-Options"].endswith("…")
    assert evidence.validated(found) == found
    # Many repeated headers stop at the line limit.
    assert len(evidence.excerpt(200, [("server", "x")] * 50)["headers"]) == evidence.MAX_LINES
    # An edited record keeps only lines in the fixed form.
    edited = {
        "status_line": "HTTP 200",
        "headers": [
            {"name": "Set-Cookie", "value": "session=MARKCOOKIE"},
            {"name": "Server", "value": "bad `value`"},
            {"name": "Server", "value": "ok"},
        ],
    }
    assert evidence.validated(edited) == {"status_line": "HTTP 200", "headers": [{"name": "Server", "value": "ok"}]}
    assert evidence.validated({"status_line": "HTTP/1.1 200 OK MARKSTATE", "headers": []}) is None
    assert evidence.validated(None) is None


def test_a_check_returns_masked_evidence_from_its_one_request(net, capsys):
    server = net["serve"]()
    assert cli.main(["check-https", "--base-url", "https://app.test/?q=MARKQUERY", "--json"]) == 0
    document = json.loads(capsys.readouterr().out)
    assert len(server.requests) == 1
    lines = {line["name"]: line["value"] for line in document["evidence"]["headers"]}
    assert document["evidence"]["status_line"] == "HTTP 200"
    assert "Set-Cookie" not in lines and "Content-Length" not in lines
    assert lines["Content-Security-Policy"].endswith(
        "script-src 'self' 'nonce-…'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
    )
    text = render_text(document)
    assert (
        "Request and response (evaluated" in text
        and "Strict-Transport-Security: max-age=31536000; includeSubDomains" in text
    )
    assert all(mark not in json.dumps(document) + text for mark in MARKS)
    cookies = next(row for row in document["headers"] if row["id"] == "cookies")
    assert cookies["state"] == ev.OBSERVED and "session" in cookies["summary"]
    # The start check of assess names results only, never header values.
    assert "max-age" not in start_check(document)[1]


def test_the_report_shows_evidence_and_older_records_stay_valid(tmp_path):
    from jsonschema import Draft202012Validator
    from renderers import compose_threat_model as compose

    from appsec_analyzer import resource_root
    from appsec_analyzer.https_check.evidence import excerpt
    from tests.test_compose_threat_model_cov import _mk_ctx

    schema = yaml.safe_load((resource_root() / "schemas/threat-model.output.schema.yaml").read_text())
    validator = Draft202012Validator(schema["properties"]["meta"]["properties"]["deployment"])
    headers = [("content-type", "text/html"), ("content-security-policy", "script-src 'self'\n```\n# injected")]
    http, rows = ev.evaluate(200, headers, parse_target("https://app.test/"))
    document = _completed(http=http, headers=rows, evidence=excerpt(200, headers))
    block = phase.deployment_block("https://app.test/", None, document)
    validator.validate(block)
    report = compose._render_appendix_platform_deployment(
        _mk_ctx(tmp_path, yaml_data={"meta": {"deployment": block}}), None, {}
    )
    fenced = report.split("```text\n", 1)[1].split("\n```", 1)[0].splitlines()
    assert fenced[0] == "HTTP 200" and fenced[1] == "Content-Type: text/html"
    assert fenced[2].startswith("Content-Security-Policy: script-src 'self'") and len(fenced) == 3
    # A failed check and a record from before the excerpt render without one.
    older = _completed()
    older.pop("evidence", None)
    for previous in (older, _failed()):
        old_block = phase.deployment_block("https://app.test/", None, previous)
        validator.validate(old_block)
        assert "evidence" not in old_block["https_check"]
        rendered = compose._render_appendix_platform_deployment(
            _mk_ctx(tmp_path, yaml_data={"meta": {"deployment": old_block}}), None, {}
        )
        assert "Recorded request and response" not in rendered and "```" not in rendered


def _linked_model():
    url = "https://app.test/"
    http, rows = ev.evaluate(
        200,
        [("content-type", "text/html"), ("set-cookie", "session=MARKCOOKIE"), ("access-control-allow-origin", "null")],
        parse_target(url),
    )
    block = phase.deployment_block(url, "public", _completed(target=url, http=http, headers=rows))
    threats = [
        {"id": "T-001", "cwe": "CWE-79", "title": "Stored XSS"},
        {"id": "T-002", "cwe": "CWE-1004", "title": "Session cookie readable by scripts"},
        {"id": "T-003", "cwe": "CWE-89", "title": "SQL injection"},
        {"id": "T-004", "cwe": "CWE-942", "title": "Permissive CORS"},
    ]
    return {"meta": {"deployment": block}, "threats": threats}


def test_open_check_results_link_to_findings_and_controls():
    from renderers import deployment_check_links as links

    model = _linked_model()
    open_ids = [row["id"] for row in links.open_rows(model)]
    assert {"csp", "cookies", "cors", "hsts"} <= set(open_ids)
    xss, cookie, sql, cors = model["threats"]
    assert "Content-Security-Policy missing" in links.finding_note(xss, model)
    assert "Set-Cookie attributes weak" in links.finding_note(cookie, model)
    assert "CORS" not in links.finding_note(xss, model) and links.finding_note(sql, model) == ""
    assert "Access-Control-Allow-Origin weak" in links.finding_note(cors, model)
    # The note names the result and links to the check; the check section says once that ratings are unchanged.
    assert links.finding_note(xss, model).endswith(
        "([Platform and Deployment Checks](#appendix-platform-and-deployment-checks))."
    )
    # CWE-311 also names unencrypted stored data, so it is not on the transport topic.
    assert links.finding_note({"id": "T-009", "cwe": "CWE-311"}, model) == ""
    assert "Strict-Transport-Security" in links.finding_note({"id": "T-009", "cwe": "CWE-319"}, model)
    related = links.related_findings(model)
    assert related["csp"] == ["T-001"] and related["cookies"] == ["T-002"] and related["cors"] == ["T-004"]
    assert "Set-Cookie attributes weak" in links.cluster_note("auth_session", model)
    assert links.cluster_note("observability", model) == ""
    notes = links.section_notes(model)
    assert "Set-Cookie attributes weak" in notes["Session and Token Controls"]
    assert "Content-Security-Policy missing" in notes["Browser and Cross-Origin Controls"]
    assert links.group_topics(["F-001", "F-003"], model) == ["Content Security Policy"]
    # No completed check, or nothing open: no notes anywhere.
    for empty in (
        {"threats": model["threats"]},
        {"meta": {"deployment": phase.deployment_block("https://app.test/", None, _failed())}, "threats": []},
    ):
        assert links.open_rows(empty) == []
        assert links.finding_note(xss, empty) == "" and links.section_notes(empty) == {}


def test_the_report_links_never_change_ratings(tmp_path):
    from renderers import compose_threat_model as compose

    from tests.test_compose_threat_model_cov import _mk_ctx

    model = _linked_model()
    before = json.dumps(model["threats"], sort_keys=True)
    ctx = _mk_ctx(tmp_path, yaml_data=model)
    report = compose._render_appendix_platform_deployment(ctx, None, {})
    status, result = _cells(report, "Content-Security-Policy")
    assert status == "⚠️ Missing" and "Related findings:" in result and '<a href="#f-001">F-001</a>' in result
    assert "MARKCOOKIE" not in report
    routing = {"6.3 Session and Token Controls": {"cwes": []}}
    contract = {"sections": {"security_architecture": {"schema_v2": {"finding_routing": routing}}}}
    ctx = _mk_ctx(tmp_path, yaml_data=model, contract=contract)
    controls = 'Controls: <a href="#63-session-and-token-controls">§6.3</a> Session and Token Controls'
    assert controls in _cells(compose._render_appendix_platform_deployment(ctx, None, {}), "Set-Cookie attributes")[1]
    md = compose._inject_security_architecture_links(ctx, "### 6.3 Session and Token Controls\n\nBody.\n")
    note = "**Deployment check:** Set-Cookie attributes weak ([Platform and Deployment Checks]"
    assert note in md and md.index("### 6.3 Session and Token Controls") < md.index(note) < md.index("Body.")
    assert json.dumps(model["threats"], sort_keys=True) == before


@pytest.mark.parametrize(
    ("status", "media", "extra", "kind", "representative"),
    [
        (200, "text/html", [], "html", True),
        (200, "application/xhtml+xml", [], "html", True),
        (201, "application/json; charset=utf-8", [], "json", True),
        (200, "application/vnd.test+json", [], "json", True),
        (200, "application/problem+json", [], "json", False),
        (403, "application/problem+json", [], "json", False),
        (302, "text/html", [("content-length", "0"), ("location", "/signin")], "redirect", False),
        (204, "text/html", [], "no_content", False),
        (205, "application/json", [], "no_content", False),
        (304, "text/html", [], "no_content", False),
        (200, "text/html", [("content-length", "0")], "no_content", False),
        (200, "text/plain", [], "other", False),
        (200, None, [], "unknown", False),
        (200, "invalid", [], "unknown", False),
        (200, "text/html", [("content-type", "application/json")], "unknown", False),
        *((status, "text/html", [], "html", False) for status in (401, 403, 404, 405, 429, 500, 502, 503, 504)),
    ],
)
def test_response_context_and_report_links(tmp_path, status, media, extra, kind, representative):
    from renderers import compose_threat_model as compose
    from renderers import deployment_check_links as links

    from tests.test_compose_threat_model_cov import _mk_ctx

    model = _linked_model()
    url = "https://app.test/api"
    headers = [("set-cookie", "session=MARKCOOKIE"), *extra]
    if media:
        headers.append(("content-type", media))
    http, rows = ev.evaluate(status, headers, parse_target(url))
    assert (http["response_kind"], http["representative"]) == (kind, representative)
    doc = _completed(target=url, http=http, headers=rows)
    if kind != "html":
        assert _row(doc, "csp")["state"] == _row(doc, "framing")["state"] == ev.NOT_APPLICABLE
    if kind == "no_content":
        assert _row(doc, "content-type-options")["state"] == ev.NOT_APPLICABLE
    assert bool(http["limitation"]) is not representative
    model["meta"]["deployment"] = phase.deployment_block(url, None, doc)
    check = model["meta"]["deployment"]["https_check"]
    assert check["http"] == http
    summary = _summary(tmp_path, model)
    assert ("⚠️" in summary) is representative and ("❔ Unknown." in summary) is not representative
    assert bool(links.finding_note(model["threats"][0], model)) is (kind == "html" and representative)
    assert bool(links.finding_note(model["threats"][1], model)) is representative
    assert bool(links.cluster_note("auth_session", model)) is representative
    assert bool(links.group_topics(["F-002"], model)) is representative
    assert bool(links.section_notes(model)) is representative
    section = compose._render_appendix_platform_deployment(_mk_ctx(tmp_path, yaml_data=model), None, {})
    assert ("Related findings:" in section) is representative
    # A limited response keeps its observations and their advice, without an open protection.
    status, result = _cells(section, "Set-Cookie attributes")
    assert status == ("⚠️ Weak" if representative else "Observation")
    assert "Set Secure on every cookie" in result and ("open protection" in section) is representative
    if not representative:
        assert http["limitation"] in section and "limited" in start_check(doc)[1]
        assert http["limitation"] in " ".join(render_text(doc).split())
        # A changed private record cannot promote an error into a representative response.
        http.update(representative=True, limitation="MARKSTATE")
        assert phase.deployment_block(url, None, doc)["https_check"]["http"] == check["http"]


@pytest.mark.parametrize(
    ("cache", "expected"),
    [
        (None, "For sensitive JSON"),
        ("private, no-cache", "For sensitive JSON"),
        ("private, NO-STORE", "asks caches"),
        ('test="x,no-store,y"', "Verify no-store"),
    ],
)
def test_json_cache_guidance_and_evidence(net, capsys, tmp_path, cache, expected):
    from jsonschema import Draft202012Validator
    from renderers import compose_threat_model as compose

    from appsec_analyzer import resource_root
    from tests.test_compose_threat_model_cov import _mk_ctx

    header = f"Cache-Control: {cache}\r\n" if cache else ""
    server = net["serve"](
        response=(
            f"HTTP/1.1 200 OK\r\nContent-Type: application/vnd.test+json; charset=UTF-8\r\n{header}\r\nMARKBODY"
        ).encode()
    )
    url = "https://app.test/api"
    assert cli.main(["check-https", "--base-url", url, "--json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["http"]["response_kind"] == "json" and "JSON" in start_check(doc)[1]
    assert _row(doc, "content-type")["state"] == ev.OBSERVED
    assert _row(doc, "cache-control")["state"] not in (ev.MISSING, ev.WEAK, ev.UNUSABLE)
    assert expected in _row(doc, "cache-control")["summary"]
    values = {row["name"]: row["value"] for row in doc["evidence"]["headers"]}
    assert values.get("Cache-Control") == cache
    block = phase.deployment_block(url, None, doc)
    assert "MARKBODY" not in json.dumps(block)
    assert block["https_check"]["headers"] == doc["headers"]
    schema = yaml.safe_load((resource_root() / "schemas/threat-model.output.schema.yaml").read_text())
    Draft202012Validator(schema["properties"]["meta"]["properties"]["deployment"]).validate(block)
    report = compose._render_appendix_platform_deployment(
        _mk_ctx(tmp_path, yaml_data={"meta": {"deployment": block}}), None, {}
    )
    assert expected in report and expected in " ".join(render_text(doc).split())
    assert len(server.requests) == 1


def test_no_unnamed_cookie_or_query_values_reach_results(tmp_path, net):
    from renderers import compose_threat_model as compose

    from tests.test_compose_threat_model_cov import _mk_ctx

    server = net["serve"](
        response=(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
            b"Set-Cookie: MARKCOOKIE; Secure; HttpOnly\r\n"
            b"Server: Example/1.0 (https://a.test/p?t=MARKSTATE)\r\n"
            b"Content-Security-Policy: report-uri /r?a=x,MARKQUERY;y=MARKQUERY'abc\r\n"
            b"Cache-Control: private, extension=MARKBODY\r\n\r\n"
        )
    )
    url = "https://app.test/login"
    messages = []

    def run():
        return phase.run_phase(url, None, tmp_path, resume=True, say=lambda *args: messages.append(args))

    doc = run()
    assert "unnamed" in _row(doc, "cookies")["summary"]
    assert "Example/1.0" in _row(doc, "version-headers")["summary"]
    saved = (tmp_path / phase.ARTIFACT).read_text()
    block = phase.deployment_block(url, None, doc)
    assert phase.deployment_block(url, None, run()) == block
    assert len(server.requests) == 1
    section = compose._render_appendix_platform_deployment(
        _mk_ctx(tmp_path, yaml_data={"meta": {"deployment": block}}), None, {}
    )
    output = section + saved + render_text(doc) + json.dumps([doc, messages, block])
    assert all(mark not in output for mark in MARKS)
    legacy = json.loads(saved)
    legacy["schema_version"] = 2
    (tmp_path / phase.ARTIFACT).write_text(json.dumps(legacy))
    run()
    assert len(server.requests) == 2


@pytest.mark.parametrize("status", [502, 503, 504])
def test_gateway_failure_does_not_establish_reachability(net, monkeypatch, capsys, status):
    proxy = HttpProxy(f"HTTP/1.1 {status} Error\r\nContent-Type: text/html\r\n\r\n".encode())
    net["dns"]["proxy.test"] = ["192.0.2.8"]
    net["ports"]["192.0.2.8"] = proxy.port
    monkeypatch.setenv("HTTP_PROXY", "http://proxy.test:8080")
    url = "http://app.test/api"
    try:
        assert cli.main(["check-https", "--base-url", url, "--json"]) == 0
        doc = json.loads(capsys.readouterr().out)
        assert doc["http"]["reachability"] == "unknown"
        assert _row(doc, "https-redirect")["state"] == ev.NOT_CHECKABLE
        assert "reachability unknown" in start_check(doc)[1]
        assert "Reachable: unknown" in " ".join(render_text(doc).split())
        saved = phase.deployment_block(url, None, doc)["https_check"]
        assert "could not confirm" in saved["answer"] and saved["http"] == doc["http"]
        assert net["resolved"] == ["proxy.test"]
    finally:
        proxy.close()


def test_quick_check_omits_absent_controls(tmp_path):
    from renderers import compose_threat_model as compose

    from tests.test_compose_threat_model_cov import _mk_ctx

    ctx = _mk_ctx(tmp_path, yaml_data=_linked_model(), eval_context={"render_security_architecture": False})
    check = compose._render_appendix_platform_deployment(ctx, None, {})
    assert "Controls:" not in check and '<a href="#f-001">F-001</a>' in check


def _deployment_model(headers, *, exposure="public", url="https://app.test/", status=200, media="text/html"):
    from appsec_analyzer.https_check.evidence import excerpt
    from appsec_analyzer.https_check.transport import request_lines

    target = parse_target(url)
    received = [("content-type", media), *headers]
    http, rows = ev.evaluate(status, received, target)
    document = _completed(
        target=target.display,
        http=http,
        headers=rows,
        evidence=excerpt(status, received, request=request_lines(target, "agent/1")),
        **({"tls": None} if url.startswith("http:") else {}),
    )
    return {
        "meta": {"deployment": phase.deployment_block(url, exposure, document)},
        "threats": [{"id": "T-007", "cwe": "CWE-79", "title": "Stored XSS", "risk": "High", "source": "stride"}],
        "mitigations": [{"id": "M-003", "title": "Encode output", "threat_ids": ["T-007", "T-011"]}],
    }


_PROTECTED = [
    ("strict-transport-security", "max-age=31536000"),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "no-referrer"),
    (
        "content-security-policy",
        "default-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
    ),
]


def _summary(tmp_path, model):
    """The Management Summary table on the checks beyond the source code."""
    from renderers import platform_deployment_checks as checks_beyond

    from tests.test_compose_threat_model_cov import _mk_ctx

    return checks_beyond.summary(_mk_ctx(tmp_path, yaml_data=model))


def _summary_row(summary, area):
    """What one area of the summary shows in place, and what it leaves open or unknown."""
    row = next(line for line in summary.splitlines() if f"<strong>{area}</strong>" in line)
    return re.findall(r"<td[^>]*>(.*?)</td>", row)[1:]


def test_the_summary_shows_what_is_in_place_next_to_what_is_open(tmp_path):
    headers = [
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "SAMEORIGIN"),
        ("access-control-allow-origin", "*"),
    ]
    model = _deployment_model(headers, exposure="internal", url="http://app.test/")
    _finding(model)
    summary = _summary(tmp_path, model)
    assert summary.startswith("### Platform & Deployment Checks\n") and "`http://app.test/`" in summary
    assert "#appendix-platform-and-deployment-checks" in summary and summary.count("<tr><td") == 3
    # Without HTTPS nothing about TLS is claimed, and a missing redirect is open on an internal address too.
    in_place, rest = _summary_row(summary, "Connection")
    assert in_place == "–" and rest == (
        'No TLS, because the checked address uses HTTP<br/>⚠️ Redirect to HTTPS weak → <a href="#f-012">F-012</a>'
    )
    in_place, rest = _summary_row(summary, "Browser protection")
    assert in_place == "✅ Framing protection, X-Content-Type-Options"
    assert rest == (
        '⚠️ Content-Security-Policy missing → <a href="#f-012">F-012</a>'
        "<br/>CORS open to any site, without credentials (no finding)"
    )
    assert _summary_row(summary, "Server") == ["✅ No software versions disclosed", "–"]

    protected = _deployment_model([*_PROTECTED, ("access-control-allow-origin", "https://shop.test")])
    summary = _summary(tmp_path, protected)
    assert _summary_row(summary, "Connection") == ["✅ TLS 1.3, valid certificate (26 days left), HSTS", "–"]
    in_place, rest = _summary_row(summary, "Browser protection")
    assert in_place == (
        "✅ Content-Security-Policy, Framing protection, X-Content-Type-Options, Referrer-Policy, "
        "CORS limited to one site"
    )
    assert rest == "–" and "⚠️" not in summary and "❔" not in summary

    versions = _deployment_model([*_PROTECTED, ("server", "nginx/1.2")])
    in_place, rest = _summary_row(_summary(tmp_path, versions), "Server")
    assert (in_place, rest) == ("–", "Software versions disclosed (no finding)")
    # A response without CORS headers does not show how the server answers another origin.
    assert _summary_row(_summary(tmp_path, versions), "Browser protection")[1] == "❔ Not checkable: CORS"


def test_the_summary_never_shows_unknown_protections_as_in_place(tmp_path):
    def summary(document):
        block = phase.deployment_block("https://app.test/login", None, document)
        return _summary(tmp_path, {"meta": {"deployment": block}})

    # A redirect says something about the connection, not about the pages behind it.
    limited = summary(_completed())
    assert _summary_row(limited, "Connection")[0] == "✅ TLS 1.3, valid certificate (26 days left)"
    in_place, rest = _summary_row(limited, "Browser protection and server")
    assert in_place == "–" and rest.startswith("❔ Unknown. Only the redirect was checked.")
    assert "<strong>Server</strong>" not in limited

    expired = summary(_failed())
    assert _summary_row(expired, "Connection") == [
        "–",
        "⚠️ Check failed: The certificate has expired. All other protections are unknown.",
    ]
    unreachable = summary(_failed("dns", "resolution_failed", "the host could not be resolved"))
    assert "❔ Check failed:" in unreachable
    for failed in (expired, unreachable):
        assert "✅" not in failed and failed.count("<tr><td") == 1 and "one anonymous request" not in failed

    tls = {**_completed()["tls"], "days_remaining": 3}
    in_place, rest = _summary_row(summary(_completed(tls=tls)), "Connection")
    assert in_place == "✅ TLS 1.3" and "⚠️ Certificate: renew now (3 days left)" in rest
    assert summary(None) == ""


def test_an_internal_http_address_counts_only_the_protections_of_its_finding(tmp_path):
    """The Juice Shop case of 2026-12-22: the summary named three open protections, the finding one."""
    from renderers import compose_threat_model as compose
    from renderers import deployment_check_links as links

    from tests.test_compose_threat_model_cov import _mk_ctx

    headers = [("x-content-type-options", "nosniff"), ("x-frame-options", "SAMEORIGIN")]
    model = _deployment_model(headers, exposure="internal", url="http://app.test/")
    model["threats"].append({"id": "T-008", "cwe": "CWE-319", "title": "Listener without TLS", "source": "stride"})
    finding = _finding(model)
    assert finding["open_protections"] == ["https-redirect", "csp"]
    assert "Redirect to HTTPS weak" in links.finding_note(model["threats"][1], model)
    assert set(links.section_notes(model)) >= {
        "Browser and Cross-Origin Controls",
        "Output Encoding and Rendering Controls",
    }
    assert links.cluster_note("http_stack", model).count("missing") == 1
    ctx = _mk_ctx(tmp_path, yaml_data=model)
    section = compose._render_appendix_platform_deployment(ctx, None, {})
    assert (
        "**Result:** ⚠️ 2 open protections ([F-012](#f-012)) · 1 observation without a finding · 1 not checkable "
        "· 3 protections in place" in section
    )
    status, result = _cells(section, "Referrer-Policy")
    assert status == "Observation" and "No finding, because this default limits what other sites receive." in result
    assert _cells(section, "Redirect to HTTPS")[0] == "⚠️ Weak"
    assert "declared this deployment internal" not in section and "Set Referrer-Policy" not in section
    # Open protections come first, protections in place last.
    order = [
        section.index(f">{name}</td>") for name in ("Content-Security-Policy", "Referrer-Policy", "Framing protection")
    ]
    assert order == sorted(order)
    # A public address without a redirect is a gap and named as one.
    public = _deployment_model(headers, exposure="public", url="http://app.test/")
    _finding(public)
    assert _summary_row(_summary(tmp_path, public), "Connection")[1].endswith(
        '⚠️ Redirect to HTTPS weak → <a href="#f-012">F-012</a>'
    )


def test_the_deployment_finding_is_classified_as_a_misconfiguration(tmp_path):
    from renderers import compose_threat_model as compose

    from tests.test_compose_threat_model_cov import _mk_ctx

    model = _deployment_model(_without("content-security-policy"))
    finding = _finding(model)
    taxonomy = {"TH-12": {"title": "Denial of Service", "owasp_top10_2025": "A06"}}
    finding["_category"] = "TH-12"
    card = compose._build_threat_card(finding, "Medium", taxonomy, {}, None, _mk_ctx(tmp_path, yaml_data=model))
    assert "**Classification:** Security Misconfiguration · STRIDE: Tampering" in card and "OWASP A02:2025" in card
    assert "Denial of Service" not in card


@pytest.mark.parametrize(
    ("document", "expected"),
    [
        (_completed(), "got a limited response, so its protections are unknown"),
        (_failed(), "**Deployment:** the check of `https://app.test/login` failed, so its protections are unknown"),
    ],
)
def test_the_scope_names_the_deployment_check(tmp_path, document, expected):
    from renderers import platform_deployment_checks as checks_beyond

    from tests.test_compose_threat_model_cov import _mk_ctx

    def scope(model):
        md = "## 1. System Overview\n\n### Scope\n\nCovers.\n\n**Basis:** Source.\n"
        return checks_beyond.add_scope_lines(_mk_ctx(tmp_path, yaml_data=model), md)

    text = scope({"meta": {"deployment": phase.deployment_block("https://app.test/login", None, document)}})
    assert expected in text and text.index("Covers.") < text.index(expected) < text.index("**Basis:**")
    assert "#appendix-platform-and-deployment-checks" in text
    protected = _deployment_model(_PROTECTED)
    assert "found no open protection; see" in scope(protected)
    assert scope({"meta": {}}).count("**") == 2


def _without(*names):
    return [(name, value) for name, value in _PROTECTED if name not in names]


def _finding(model):
    from model import deployment_finding

    added = deployment_finding.add(model)
    found = [t for t in model["threats"] if t.get("source") == deployment_finding.SOURCE]
    assert [t["id"] for t in found] == ([added] if added else [])
    return found[0] if found else None


def test_open_protections_become_one_deployment_finding(tmp_path):
    from exporters.export_sarif import build_sarif
    from model import deployment_finding
    from renderers import compose_threat_model as compose
    from renderers import deployment_check_links as links

    from tests.test_compose_threat_model_cov import _mk_ctx

    url = "https://app.test/login?token=MARKQUERY"
    model = _deployment_model([("set-cookie", "sid=MARKCOOKIE"), ("server", "MARKSERVER/1.2")], url=url)
    before = json.dumps(model["threats"][0])
    finding = _finding(model)
    # Several open protections are one finding; its number is above every ID the model mentions.
    assert finding["id"] == "T-012" and finding["mitigation_ids"] == ["M-004"]
    assert {"hsts", "csp", "framing", "cookies", "content-type-options"} <= set(finding["open_protections"])
    assert not {"version-headers", "referrer-policy"} & set(finding["open_protections"])
    assert finding["risk"] == "Medium" and finding["cwe"] == "CWE-693" and finding["evidence"] == []
    fix = model["mitigations"][-1]
    assert fix["threat_ids"] == ["T-012"] and len(fix["steps"]) >= 2
    # Repeating the step replaces the finding, and no other finding changes.
    assert deployment_finding.add(model) == "T-012" and len(model["threats"]) == 2
    assert json.dumps(model["threats"][0]) == before

    text = deployment_finding.exchange_text(model["meta"]["deployment"]["https_check"])
    assert text.startswith("TLSv1.3, TLS_AES_128_GCM_SHA256\n\nGET /login?… HTTP/1.1\nHost: app.test\n")
    assert "\n\nHTTP 200\nContent-Type: text/html" in text
    section = compose._render_appendix_platform_deployment(_mk_ctx(tmp_path, yaml_data=model), None, {})
    assert "They add [F-012](#f-012) and change no other finding, severity, or score." in section
    # The fix stands with the finding; the table points to it instead of repeating the advice.
    assert "Fix: <a" in _cells(section, "Content-Security-Policy")[1] and "enforce a script-src policy" not in section
    # What the finding does not list is an observation, and the summary counts only the finding's protections.
    assert _cells(section, "Server and framework versions")[0] == "Observation"
    count = len(finding["open_protections"])
    assert f"⚠️ {count} open protections ([F-012](#f-012))" in section
    summary = _summary(tmp_path, model)
    named = [row["header"] for row in links.open_rows(model)]
    assert len(named) == count and all(name in summary for name in named)
    assert "Referrer-Policy" not in summary and "MARK" not in summary
    for marker in ("MARKQUERY", "MARKCOOKIE"):
        assert marker not in json.dumps(model) + section

    result = build_sarif(model)["runs"][0]["results"][-1]
    assert result["ruleId"] == "T-012" and result["level"] == "warning"
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "deployment"
    assert result["locations"][0]["logicalLocations"][0]["fullyQualifiedName"] == "https://app.test/login"


@pytest.mark.parametrize(
    ("missing", "extra", "row", "cwe", "risk"),
    [
        ("content-security-policy", [("x-frame-options", "DENY")], "csp", "CWE-693", "Medium"),
        ("strict-transport-security", [], "hsts", "CWE-319", "Medium"),
        ("x-content-type-options", [], "content-type-options", "CWE-693", "Low"),
        ("", [("access-control-allow-origin", "null")], "cors", "CWE-942", "Medium"),
        ("", [("set-cookie", "sid=x")], "cookies", "CWE-614", "Medium"),
    ],
)
def test_one_open_protection_sets_class_and_rating(missing, extra, row, cwe, risk):
    finding = _finding(_deployment_model([*_without(missing), *extra]))
    assert (finding["open_protections"], finding["cwe"], finding["risk"]) == ([row], cwe, risk)


def test_an_http_address_without_redirect_is_a_finding_for_every_exposure():
    headers = _without("strict-transport-security")
    for exposure in ("public", "internal", "unknown"):
        finding = _finding(_deployment_model(headers, exposure=exposure, url="http://app.test/"))
        assert finding["open_protections"] == ["https-redirect"]
        assert (finding["cwe"], finding["risk"]) == ("CWE-319", "Medium")


@pytest.mark.parametrize("other_gap", [True, False])
def test_a_saved_internal_report_keeps_the_redirect_as_an_observation(tmp_path, other_gap):
    """Until 2026-12-23 an internal address was exempt; rendering such a report again must match its findings."""
    from renderers import compose_threat_model as compose

    from tests.test_compose_threat_model_cov import _mk_ctx

    headers = [] if other_gap else _without("strict-transport-security")
    model = _deployment_model(headers, exposure="internal", url="http://app.test/")
    finding = _finding(model)
    if other_gap:
        finding["open_protections"].remove("https-redirect")
    else:
        model["threats"].remove(finding)
    section = compose._render_appendix_platform_deployment(_mk_ctx(tmp_path, yaml_data=model), None, {})
    status, result = _cells(section, "Redirect to HTTPS")
    assert status == "Observation" and "the operator declared this deployment internal" in result
    assert _summary_row(_summary(tmp_path, model), "Connection")[1].endswith("(declared internal, no finding)")


@pytest.mark.parametrize(
    "headers",
    [
        _PROTECTED,
        _without("referrer-policy"),
        [*_without("referrer-policy"), ("referrer-policy", "bogus")],
        [*_PROTECTED, ("server", "nginx/1.2.3")],
        [
            *_PROTECTED,
            ("access-control-allow-origin", "*"),
            ("access-control-allow-credentials", "true"),
        ],
        [*_PROTECTED, ("content-security-policy-report-only", "")],
    ],
)
def test_results_that_stay_observations_add_no_finding(headers):
    model = _deployment_model(headers)
    assert _finding(model) is None and len(model["threats"]) == len(model["mitigations"]) == 1


def test_a_limited_failed_or_absent_check_adds_no_finding():
    assert _finding(_deployment_model([], status=404)) is None
    assert _finding(_deployment_model([], media="image/png")) is None
    failed = {"deployment": phase.deployment_block("https://app.test/login", "public", _failed())}
    assert _finding({"meta": failed, "threats": [], "mitigations": []}) is None
    assert _finding({"meta": {}, "threats": [], "mitigations": []}) is None


def test_the_recorded_request_never_shows_credentials_or_foreign_lines():
    from appsec_analyzer.https_check.evidence import validated

    stored = {"status_line": "HTTP 200", "headers": []}
    good = ["GET /a?… HTTP/1.1", "Host: app.test"]
    assert validated({**stored, "request": good})["request"] == good
    for bad in ([*good, "Proxy-Authorization: Basic x"], ["POST / HTTP/1.1"], ["GET /`a HTTP/1.1"], [], "GET /"):
        assert "request" not in validated({**stored, "request": bad})
