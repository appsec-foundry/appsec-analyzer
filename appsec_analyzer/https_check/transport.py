"""One anonymous HTTPS GET to the selected target (REQ-053).

The connection goes to an address that passed the destination check, or through the operator's
HTTP proxy as Git retrieval does. Nothing follows a redirect, and the connection closes after the
response headers.
"""

from __future__ import annotations

import base64
import ipaddress
import re
import socket
import ssl
import threading
import time
import urllib.request
from concurrent.futures import Future
from dataclasses import dataclass, field
from datetime import UTC, datetime
from urllib.parse import unquote, urlsplit

from appsec_analyzer.https_check.target import Target, prohibited

CONNECT_SECONDS = 10
TOTAL_SECONDS = 20
MAX_HEADER_BYTES = 65_536
ACCEPT = "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8"

# Network primitives. Tests replace them to reach local servers; the address check stays in force.
_resolve = socket.getaddrinfo
_connect = socket.create_connection

_STATUS = re.compile(rb"HTTP/1\.[01] ([1-5]\d\d)(?: [^\r\n]*)?")
_TOKEN = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
_ISSUER = re.compile(r"[^A-Za-z0-9 .,'()&-]")
# OpenSSL verification codes that a user can act on.
_VERIFY = {
    9: ("certificate_not_yet_valid", "the certificate is not valid yet"),
    10: ("certificate_expired", "the certificate has expired"),
    62: ("hostname_mismatch", "the certificate is not valid for this host name"),
    64: ("hostname_mismatch", "the certificate is not valid for this IP address"),
}
_UNTRUSTED = {2, 18, 19, 20, 21}
_OLD_PROTOCOL = {"TLSV1_ALERT_PROTOCOL_VERSION", "UNSUPPORTED_PROTOCOL", "NO_PROTOCOLS_AVAILABLE"}


class CheckFailure(Exception):
    """The target could not be checked; the stage and reason say where and why."""

    def __init__(self, stage: str, reason: str, detail: str, tls: dict | None = None):
        super().__init__(detail)
        self.stage, self.reason, self.detail, self.tls = stage, reason, detail, tls


@dataclass
class Route:
    kind: str
    proxy: str | None = None
    # The proxy URL can carry credentials for the proxy; it is used for CONNECT and never shown.
    proxy_url: str | None = field(default=None, repr=False)
    address: str | None = None
    # Why the selected proxy cannot be used; the check then stops before any connection.
    unusable: CheckFailure | None = field(default=None, repr=False)

    def public(self) -> dict:
        return (
            {"kind": "proxy", "proxy": self.proxy}
            if self.kind == "proxy"
            else {"kind": "direct", "address": self.address}
        )

    def describe(self) -> str:
        return f"through the proxy {self.proxy}" if self.kind == "proxy" else "directly"


@dataclass
class Exchange:
    route: Route
    # None for an http:// target, which uses no TLS.
    tls: dict | None
    status: int
    headers: list[tuple[str, str]]
    ignored_lines: int


def plan_route(target: Target) -> Route:
    """The route the operator's environment selects for the target, like Git retrieval, without network access."""
    if target.scheme == "http":
        # Plain HTTP follows HTTP_PROXY and NO_PROXY, as Git over HTTP does.
        url = urllib.request.getproxies_environment().get("http")
        if not url or urllib.request.proxy_bypass_environment(target.host):
            return Route("direct")
        try:
            parsed = urlsplit(url)
            parsed.port  # noqa: B018 - rejects an invalid port
            usable = bool(parsed.hostname)
        except ValueError:
            usable = False
        if not usable or any(ord(c) <= 32 or ord(c) == 127 for c in url):
            return Route(
                "proxy", unusable=CheckFailure("proxy", "invalid_proxy", "HTTP_PROXY must be a URL with a host")
            )
        return _proxy_route(url, "HTTP_PROXY")
    from appsec_analyzer.engine import initialize

    initialize()
    from runtime.remote_repositories import Remote, RemoteError, _proxy

    try:
        url = _proxy(Remote(target.display, "https", target.host, target.port, "https-check"))
    except RemoteError as exc:
        return Route("proxy", unusable=CheckFailure("proxy", "invalid_proxy", str(exc)))
    if not url:
        return Route("direct")
    return _proxy_route(url, "HTTPS_PROXY")


def _proxy_route(url: str, variable: str) -> Route:
    parsed = urlsplit(url)
    host = f"[{parsed.hostname}]" if ":" in (parsed.hostname or "") else parsed.hostname
    route = Route("proxy", f"{host}:{parsed.port or 80}", url)
    if parsed.scheme != "http":
        route.unusable = CheckFailure(
            "proxy",
            "unsupported_proxy",
            f"{variable} uses {parsed.scheme}://, but the HTTPS check supports only http:// proxies",
        )
    return route


def _deadline_timeout(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError
    return min(remaining, CONNECT_SECONDS)


def _addresses(host: str, port: int, deadline: float) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    """Bound the wait for getaddrinfo. A late resolver can never open a connection."""
    result = Future()

    def lookup():
        try:
            result.set_result(_resolve(host, port, type=socket.SOCK_STREAM))
        except Exception as exc:
            result.set_exception(exc)

    threading.Thread(target=lookup, daemon=True).start()
    rows = result.result(timeout=max(0, deadline - time.monotonic()))
    return list(dict.fromkeys(ipaddress.ip_address(row[4][0].split("%", 1)[0]) for row in rows))


def _direct(target: Target, deadline: float) -> tuple[socket.socket, str]:
    try:
        addresses = _addresses(target.host, target.port, deadline)
    except TimeoutError:
        raise CheckFailure("dns", "timeout", "the host name could not be resolved in time") from None
    except (OSError, UnicodeError, ValueError):
        raise CheckFailure("dns", "not_resolved", "the host name could not be resolved") from None
    if not addresses:
        raise CheckFailure("dns", "not_resolved", "the host name could not be resolved")
    if any(prohibited(a) for a in addresses):
        raise CheckFailure(
            "address",
            "prohibited_address",
            "the host name resolves to a loopback, link-local, metadata, or other address the check never contacts",
        )
    failure = CheckFailure("connect", "unreachable", "no address of the host accepted a connection")
    for address in addresses:
        try:
            return _connect((str(address), target.port), timeout=_deadline_timeout(deadline)), str(address)
        except TimeoutError:
            failure = CheckFailure("connect", "timeout", f"the connection timed out after {CONNECT_SECONDS} seconds")
        except ConnectionRefusedError:
            failure = CheckFailure("connect", "refused", f"the host refused the connection on port {target.port}")
        except OSError:
            pass
    raise failure


def _read_head(sock, deadline: float, buffer: bytes = b"") -> tuple[bytes, bytes]:
    """Read up to the end of one header block within the time and size limits."""
    while b"\r\n\r\n" not in buffer:
        if len(buffer) > MAX_HEADER_BYTES:
            raise CheckFailure(
                "http", "headers_too_large", f"the response headers exceed {MAX_HEADER_BYTES // 1024} KiB"
            )
        sock.settimeout(_deadline_timeout(deadline))
        chunk = sock.recv(16_384)
        if not chunk:
            raise CheckFailure("http", "incomplete_response", "the connection closed before the response headers ended")
        buffer += chunk
    head, _, rest = buffer.partition(b"\r\n\r\n")
    if len(head) > MAX_HEADER_BYTES:
        raise CheckFailure("http", "headers_too_large", f"the response headers exceed {MAX_HEADER_BYTES // 1024} KiB")
    return head, rest


def _proxy_socket(route: Route, deadline: float) -> socket.socket:
    parsed = urlsplit(route.proxy_url)
    port = parsed.port or 80
    try:
        # Resolve only the proxy here. The proxy still resolves the deployment.
        addresses = _addresses(parsed.hostname, port, deadline)
        for index, address in enumerate(addresses):
            try:
                return _connect((str(address), port), timeout=_deadline_timeout(deadline))
            except TimeoutError:
                if index + 1 == len(addresses) or time.monotonic() >= deadline:
                    raise
            except OSError:
                continue
    except TimeoutError:
        raise CheckFailure(
            "proxy", "proxy_timeout", f"the proxy {route.proxy} did not accept a connection in time"
        ) from None
    except (OSError, UnicodeError, ValueError):
        pass
    raise CheckFailure("proxy", "proxy_unreachable", f"the proxy {route.proxy} could not be reached")


def _proxy_authorization(route: Route) -> str:
    """The header line for proxy credentials; it goes to the proxy only."""
    parsed = urlsplit(route.proxy_url)
    if parsed.username is None:
        return ""
    secret = f"{unquote(parsed.username)}:{unquote(parsed.password or '')}".encode()
    return f"Proxy-Authorization: Basic {base64.b64encode(secret).decode('ascii')}\r\n"


def _tunnel(target: Target, route: Route, deadline: float) -> socket.socket:
    sock = _proxy_socket(route, deadline)
    host = f"[{target.host}]" if ":" in target.host else target.host
    request = f"CONNECT {host}:{target.port} HTTP/1.1\r\nHost: {host}:{target.port}\r\n" + _proxy_authorization(route)
    try:
        sock.sendall((request + "\r\n").encode("ascii"))
        head, rest = _read_head(sock, deadline)
    except CheckFailure:
        sock.close()
        raise CheckFailure(
            "proxy", "proxy_refused", f"the proxy {route.proxy} gave no usable answer to CONNECT"
        ) from None
    except (TimeoutError, OSError):
        sock.close()
        raise CheckFailure(
            "proxy", "proxy_timeout", f"the proxy {route.proxy} did not answer CONNECT in time"
        ) from None
    match = _STATUS.fullmatch(head.split(b"\r\n", 1)[0])
    status = int(match.group(1)) if match else 0
    if status != 200 or rest:
        sock.close()
        reason = "proxy_auth_required" if status == 407 else "proxy_refused"
        shown = f" with HTTP {status}" if status else ""
        raise CheckFailure(
            "proxy", reason, f"the proxy {route.proxy} refused the connection to {target.authority}{shown}"
        )
    return sock


def _handshake(sock: socket.socket, target: Target, deadline: float) -> ssl.SSLSocket:
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        sock.settimeout(_deadline_timeout(deadline))
        return context.wrap_socket(sock, server_hostname=target.host)
    except ssl.SSLCertVerificationError as exc:
        code = getattr(exc, "verify_code", None)
        if code in _VERIFY:
            reason, detail = _VERIFY[code]
        elif code in _UNTRUSTED:
            reason, detail = "untrusted_issuer", "the certificate is not issued by a CA in the local trust store"
        else:
            reason, detail = "certificate_invalid", "the certificate did not pass validation"
        raise CheckFailure("tls", reason, detail) from None
    except ssl.SSLError as exc:
        name = exc.reason if isinstance(exc.reason, str) and re.fullmatch(r"[A-Z0-9_]{1,60}", exc.reason) else None
        if name in _OLD_PROTOCOL:
            raise CheckFailure(
                "tls", "protocol_not_supported", "the server offers no TLS version from 1.2 up that Analyzer accepts"
            ) from None
        if name == "WRONG_VERSION_NUMBER":
            raise CheckFailure("tls", "not_tls", "the port does not answer with TLS") from None
        detail = f"the TLS handshake failed ({name})" if name else "the TLS handshake failed"
        raise CheckFailure("tls", "handshake_failed", detail) from None
    except TimeoutError:
        raise CheckFailure("tls", "timeout", "the TLS handshake did not finish in time") from None
    except OSError:
        raise CheckFailure("tls", "connection_closed", "the connection closed during the TLS handshake") from None


def _issuer(cert: dict) -> str | None:
    names = {key: value for rdn in cert.get("issuer", ()) for key, value in rdn}
    parts = [names.get("commonName"), names.get("organizationName")]
    text = ", ".join(_ISSUER.sub("?", str(p))[:60] for p in parts if p)
    return text or None


def _tls_facts(sock: ssl.SSLSocket, target: Target, now: datetime) -> dict:
    cert = sock.getpeercert() or {}
    facts = {
        "version": sock.version(),
        "cipher": (sock.cipher() or ("",))[0],
        "host": target.host,
        "issuer": _issuer(cert),
    }
    try:
        expires = datetime.fromtimestamp(ssl.cert_time_to_seconds(cert["notAfter"]), UTC)
    except (KeyError, ValueError):
        facts.update(not_after=None, days_remaining=None)
    else:
        facts.update(not_after=expires.strftime("%Y-%m-%dT%H:%M:%SZ"), days_remaining=(expires - now).days)
    return facts


def _response(sock: ssl.SSLSocket, deadline: float) -> tuple[int, list[tuple[str, str]], int]:
    buffer = b""
    while True:
        head, buffer = _read_head(sock, deadline, buffer)
        status_line, _, block = head.partition(b"\r\n")
        match = _STATUS.fullmatch(status_line)
        if not match:
            raise CheckFailure("http", "invalid_response", "the server did not answer with HTTP/1.x")
        status = int(match.group(1))
        if status >= 200:
            break
        # 1xx interim answers, such as 103 Early Hints, precede the real response.
    headers, ignored = [], 0
    for line in block.split(b"\r\n") if block else ():
        name, colon, value = line.partition(b":")
        if not colon or not _TOKEN.fullmatch(name):
            ignored += 1
            continue
        headers.append((name.decode("ascii").lower(), value.strip().decode("latin-1")))
    return status, headers, ignored


def request_lines(target: Target, user_agent: str, *, absolute: bool = False) -> list[str]:
    """The one GET as it is sent, without the credentials a proxy may need."""
    # Plain HTTP through a proxy: the absolute form names the target.
    path = f"http://{target.authority}{target.request_path}" if absolute else target.request_path
    return [
        f"GET {path} HTTP/1.1",
        f"Host: {target.authority}",
        f"User-Agent: {user_agent}",
        f"Accept: {ACCEPT}",
        "Accept-Encoding: identity",
        "Connection: close",
    ]


def _get(conn, target: Target, route: Route, user_agent: str, deadline: float, facts: dict | None):
    """Send the one GET and read the response headers."""
    absolute = target.scheme == "http" and route.kind == "proxy"
    extra = _proxy_authorization(route) if absolute else ""
    request = "\r\n".join(request_lines(target, user_agent, absolute=absolute)) + f"\r\n{extra}\r\n"
    try:
        conn.settimeout(_deadline_timeout(deadline))
        conn.sendall(request.encode("ascii"))
        status, headers, ignored = _response(conn, deadline)
    except CheckFailure as failure:
        failure.tls = facts
        raise
    except TimeoutError:
        raise CheckFailure(
            "http", "timeout", f"the response headers did not arrive within {TOTAL_SECONDS} seconds", facts
        ) from None
    except (OSError, ssl.SSLError):
        raise CheckFailure(
            "http", "connection_closed", "the connection failed before the response headers", facts
        ) from None
    if target.scheme == "http" and route.kind == "proxy" and status == 407:
        raise CheckFailure("proxy", "proxy_auth_required", f"the proxy {route.proxy} requires other credentials")
    return status, headers, ignored


def exchange(target: Target, route: Route, *, user_agent: str, now: datetime) -> Exchange:
    """Connect, validate the certificate of an https:// target, send one GET, and return the status and headers."""
    if route.unusable is not None:
        raise route.unusable
    deadline = time.monotonic() + TOTAL_SECONDS
    if target.scheme == "http":
        if route.kind == "proxy":
            sock = _proxy_socket(route, deadline)
        else:
            sock, route.address = _direct(target, deadline)
        with sock:
            status, headers, ignored = _get(sock, target, route, user_agent, deadline, None)
        return Exchange(route, None, status, headers, ignored)
    if route.kind == "proxy":
        sock = _tunnel(target, route, deadline)
    else:
        sock, route.address = _direct(target, deadline)
    try:
        tls = _handshake(sock, target, deadline)
    except CheckFailure:
        sock.close()
        raise
    with tls:
        facts = _tls_facts(tls, target, now)
        status, headers, ignored = _get(tls, target, route, user_agent, deadline, facts)
    return Exchange(route, facts, status, headers, ignored)
