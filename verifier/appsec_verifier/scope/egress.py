"""Process-wide egress tripwire beneath the ScopeGuard (VER-001, VER-018).

The ScopeGuard decides on every request the GuardedHttpClient sends, and the
address check in tools/httpx_transport.py on every connection it makes. Both
hold only for code that goes through them. This module is the second layer: a
Python audit hook (PEP 578) sees every name resolution and every connection
any code of this process makes through the `socket` module, whichever library
or new code path opens it, and refuses those the run did not authorise with
EgressViolation, before a packet is sent.

While a run has armed it (`armed(policy)`):

- a host name may be resolved only when the policy names it: the scope's
  hosts, authentication hosts, proxy, `no_proxy` hosts and callback; the API
  host of the model profile; and, for an API profile, the proxy its client
  takes from HTTPS_PROXY, HTTP_PROXY or ALL_PROXY. IP literals and `localhost`
  resolve freely; their connection is checked below.
- a connection or datagram may go to an address and port the transport's own
  address check allowed (`permit`); to an address in the scope's `networks`;
  to the model client's proxy; or to a public address after this thread last
  resolved a name the policy allows (and no IP literal since). Loopback,
  link-local, metadata and other non-public addresses are refused otherwise,
  so a local forward proxy is no way around it. Unix sockets are local and not
  checked.

The hook is installed once, the first time a run arms it, and cannot be
removed; disarmed it lets everything through, so tests and commands that
contact nothing are unaffected. It guards against code paths that bypass the
guard by mistake, not against code that disables it deliberately: the model
runs no code in this process. What a proxy forwards is beyond it. Child
processes (agent CLIs, Chrome, the login program) are outside it. A refused
connection raises EgressViolation, a ScopeViolation, so callers that handle a
refused request handle it too; each refusal is also kept in `violations()`
and written to the run's action log (`policy.log`).
"""

from __future__ import annotations

import os
import sys
import threading
from collections.abc import Callable, Iterable, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field

from ..tools.http import ScopeViolation
from .guard import _METADATA, _auth_entry, _ip, _safe_dissect, is_loopback, parse_network

_MAX_VIOLATIONS = 100
_PROXY_VARS = ("HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy", "http_proxy", "all_proxy")
_DEFAULT_PORTS = {"http": 80, "https": 443, "socks5": 1080, "socks5h": 1080}


class EgressViolation(ScopeViolation):
    """A resolution or connection the run's egress policy does not allow."""


@dataclass
class EgressPolicy:
    names: frozenset[str]
    networks: tuple = ()
    proxies: frozenset[tuple[str, int]] = frozenset()   # (host or address, port) of the model client's proxy
    permitted: set = field(default_factory=set)          # (address, port) the guarded transport checked
    log: Callable[[dict], None] | None = None            # the run's action log, once it is open
    lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    @classmethod
    def from_scope(cls, scope: dict, extra_hosts: Iterable[str] = (),
                   environ: Mapping[str, str] | None = None) -> EgressPolicy:
        """What a run with this scope may reach: everything the scope authorises any purpose for, the model
        profile's API hosts (`extra_hosts`) and, when there are any, the proxy their client reads from
        `environ`."""
        scope = scope or {}
        names: set[str] = set()
        base = _safe_dissect(scope.get("base_url") or "")
        if base and base[1]:
            names.add(base[1])
        names.update(str(h) for h in scope.get("hosts") or [])
        for entry in scope.get("auth_hosts") or []:
            parsed = _auth_entry(entry)
            if parsed:
                names.add(parsed[0])
        proxy = scope.get("proxy") or {}
        parts = _safe_dissect(proxy.get("url") or "")
        if parts and parts[1]:
            names.add(parts[1])
        names.update(str(h) for h in proxy.get("no_proxy") or [])
        callback = scope.get("callback") or {}
        if callback.get("host"):
            names.add(str(callback["host"]))
        parts = _safe_dissect(callback.get("base_url") or "")
        if parts and parts[1]:
            names.add(parts[1])
        extra = [h for h in extra_hosts if h]
        names.update(str(h) for h in extra)
        proxies = set()
        if extra:
            env = os.environ if environ is None else environ
            for var in _PROXY_VARS:
                parts = _safe_dissect(env.get(var) or "")
                if parts and parts[1]:
                    port = parts[2] or _DEFAULT_PORTS.get(parts[0])
                    if port:
                        proxies.add((_norm(parts[1]), int(port)))
                        names.add(parts[1])
        networks = tuple(n for n in map(parse_network, scope.get("networks") or []) if n is not None)
        return cls(names=frozenset(_norm(n) for n in names if _norm(n)), networks=networks,
                   proxies=frozenset(proxies))

    def name_allowed(self, host) -> bool:
        host = _norm(host)
        return host in self.names or is_loopback(host) or _ip(host) is not None

    def connection_allowed(self, address: str, port, resolved: tuple | None) -> bool:
        """`resolved` is (name, port) of this thread's last allowed name resolution, None after a literal."""
        ip = _ip(address)
        if ip is None:
            return False
        with self.lock:
            if (str(ip), port) in self.permitted:
                return True
        if any(ip.version == n.version and ip in n for n in self.networks):
            return True
        if ip.is_link_local or ip in _METADATA:
            return False
        if (str(ip), port) in self.proxies:                                   # a proxy given as an address
            return True
        if resolved is not None and (resolved[0], port) in self.proxies:      # a proxy given by name
            return True
        return resolved is not None and ip.is_global


def _norm(host) -> str:
    if isinstance(host, bytes):
        host = host.decode("ascii", "replace")
    return str(host or "").strip().strip("[]").lower().rstrip(".")


_policy: EgressPolicy | None = None
_installed = False
_install_lock = threading.Lock()
_local = threading.local()
_violations: list[str] = []
_generation = 0          # a thread's last resolution counts only within the arming that saw it


def permit(address, port) -> None:
    """Record an address and port the transport's address check allowed, so a connection there passes."""
    policy = _policy
    ip = _ip(str(address))
    if policy is not None and ip is not None:
        with policy.lock:
            policy.permitted.add((str(ip), port))


def violations() -> list[str]:
    return list(_violations)


def _refuse(policy: EgressPolicy, message: str) -> None:
    if len(_violations) < _MAX_VIOLATIONS:
        _violations.append(message)
        if policy.log is not None:
            try:
                policy.log({"finding": None, "step": None, "egress_refused": message})
            except Exception:  # noqa: BLE001 - a failed log line never lets the connection through
                pass
    raise EgressViolation(f"egress refused: {message} (VER-001, VER-018)")


def _check_address(policy: EgressPolicy, address, what: str) -> None:
    if not isinstance(address, tuple) or len(address) < 2:
        return                                         # AF_UNIX path or abstract name: local
    host = address[0].decode("ascii", "replace") if isinstance(address[0], bytes) else str(address[0])
    last = getattr(_local, "resolved", None)
    resolved = last[1] if last is not None and last[0] == _generation else None
    if not policy.connection_allowed(host, address[1], resolved):
        _refuse(policy, f"{what} to {host}:{address[1]} is not authorised for this run")


def _port(value) -> int | None:
    """A getaddrinfo port argument as a number: an int, or digits as str or bytes; None for a service name."""
    if isinstance(value, bytes):
        value = value.decode("ascii", "replace")
    if isinstance(value, str):
        return int(value) if value.isdigit() else None
    return value if isinstance(value, int) else None


def _resolved(policy: EgressPolicy, host, port) -> None:
    host = _norm(host)
    if not policy.name_allowed(host):
        _refuse(policy, f"name resolution of {host!r} is not authorised for this run")
    # A name opens the way for the connections that follow it; a literal closes it again.
    literal = _ip(host) is not None or host == "localhost"
    _local.resolved = None if literal else (_generation, (host, port))


def _hook(event: str, args) -> None:
    policy = _policy
    if policy is None or not event.startswith("socket.") or getattr(_local, "busy", False):
        return
    _local.busy = True
    try:
        if event == "socket.getaddrinfo":
            if args[0] is not None:
                _resolved(policy, args[0], _port(args[1]))
        elif event in ("socket.gethostbyname", "socket.gethostbyname_ex"):
            _resolved(policy, args[0], None)
        elif event == "socket.connect":
            _check_address(policy, args[1], "connection")
        elif event in ("socket.sendto", "socket.sendmsg"):
            if args[1] is not None:
                _check_address(policy, args[1], "datagram")
    finally:
        _local.busy = False


def _install() -> None:
    global _installed
    with _install_lock:
        if not _installed:
            sys.addaudithook(_hook)
            _installed = True


@contextmanager
def armed(policy: EgressPolicy):
    """Enforce `policy` for every socket of this process until the block ends."""
    global _policy, _generation
    _install()
    _generation += 1
    previous, _policy = _policy, policy
    _violations.clear()
    try:
        yield policy
    finally:
        _policy = previous


def is_armed() -> bool:
    return _policy is not None


__all__ = ["EgressPolicy", "EgressViolation", "armed", "is_armed", "permit", "violations"]
