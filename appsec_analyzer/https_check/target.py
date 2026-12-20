"""The one HTTPS target a user selected for the deployment check (REQ-053).

Everything here runs before any network access, so a rejected selection never reaches DNS.
"""

from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass
from urllib.parse import quote, urlsplit

EXPOSURES = ("public", "internal", "unknown")
# Cloud metadata services outside the link-local range, which is rejected as a whole.
METADATA_ADDRESSES = frozenset(ipaddress.ip_address(a) for a in ("fd00:ec2::254", "100.100.100.200"))
_HOST = re.compile(
    r"(?=.{1,253}\.?$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.?"
)
# RFC 3986 path characters; everything else is percent-encoded, so the path is safe in a table or code span.
_PATH_SAFE = "/-._~!$&'()*+,;=:@%"
_DISPLAY_PATH = 200
MAX_DISPLAY_URL = 300


class TargetError(ValueError):
    """The selection cannot be checked; raised before any network access."""


@dataclass(frozen=True)
class Target:
    host: str
    port: int
    # Path and query as sent; never shown, because the query may hold a secret.
    request_path: str
    # scheme://host[:port]/path without query and fragment.
    display: str
    # "http" only to see whether the address leads to HTTPS; such a target never carries a query.
    scheme: str = "https"

    @property
    def authority(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        return host if self.port == (443 if self.scheme == "https" else 80) else f"{host}:{self.port}"


def prohibited(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """An address the check never contacts, like the destination check of Git retrieval plus metadata services."""
    return (
        address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
        or getattr(address, "ipv4_mapped", None) is not None
        or address in METADATA_ADDRESSES
    )


def _parts(url: str, schemes: tuple[str, ...]):
    if any(char.isspace() or ord(char) < 32 or 127 <= ord(char) <= 159 for char in url):
        raise TargetError("the URL must not contain spaces or control characters")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise TargetError("the URL is not valid") from None
    if port == 0:
        raise TargetError("the port must be between 1 and 65535")
    if parts.scheme.lower() not in schemes:
        raise TargetError(
            "the HTTPS check needs an https:// URL" if schemes == ("https",) else "the URL must use https:// or http://"
        )
    if parts.username is not None or parts.password is not None:
        raise TargetError("the URL must not contain credentials")
    if not parts.hostname:
        raise TargetError("the URL must name a host")
    try:
        literal = ipaddress.ip_address(parts.hostname)
    except ValueError:
        literal = None
    if literal is not None:
        host = literal.compressed
    else:
        try:
            host = parts.hostname.encode("idna").decode("ascii").lower()
        except UnicodeError:
            raise TargetError("the host name is not valid") from None
        if not _HOST.fullmatch(host):
            raise TargetError("the host name is not valid")
    return parts, host, port, literal


def _display(scheme: str, host: str, port: int | None, path: str) -> str:
    shown = quote(path or "/", safe=_PATH_SAFE)
    authority = f"[{host}]" if ":" in host else host
    default = 443 if scheme == "https" else 80
    prefix = f"{scheme}://{authority}{'' if port in (None, default) else f':{port}'}"
    limit = min(_DISPLAY_PATH, MAX_DISPLAY_URL - len(prefix) - 3)
    if len(shown) > limit:
        shown = re.sub(r"%[0-9a-fA-F]?$", "", shown[:limit]) + "..."
    return prefix + shown


def base_url_display(url: str) -> str:
    """A --base-url as recorded deployment metadata: host, port, and path, without query or fragment."""
    parts, host, port, _ = _parts(url, ("https", "http"))
    return _display(parts.scheme.lower(), host, port, parts.path)


def validate_options(base_url: str | None, expected_exposure: str | None) -> None:
    """The deployment options of assess, checked before the run: --base-url names a URL the check may contact."""
    if not base_url:
        if expected_exposure:
            raise TargetError("--expected-exposure needs --base-url URL")
        return
    if expected_exposure not in (None, *EXPOSURES):
        raise TargetError(f"--expected-exposure must be one of {', '.join(EXPOSURES)}")
    try:
        parse_target(base_url)
    except TargetError as exc:
        raise TargetError(f"--base-url: {exc}") from None


def parse_target(url: str) -> Target:
    """Validate the URL of a check; the allow-list and literal addresses are checked here, DNS answers later."""
    parts, host, port, literal = _parts(url, ("https", "http"))
    scheme = parts.scheme.lower()
    if scheme == "http" and parts.query:
        raise TargetError("an http:// URL must not contain a query, because it would travel unencrypted")
    if literal is not None and prohibited(literal):
        raise TargetError("the URL names a loopback, link-local, metadata, or other address the check never contacts")
    allowed = os.environ.get("APPSEC_URL_ALLOWLIST", "")
    if allowed and host not in {h.strip().lower() for h in allowed.split(",")}:
        raise TargetError(f"{host} is not in APPSEC_URL_ALLOWLIST")
    path = quote(parts.path or "/", safe=_PATH_SAFE)
    query = f"?{quote(parts.query, safe=_PATH_SAFE + '?')}" if parts.query else ""
    return Target(
        host, port or (443 if scheme == "https" else 80), path + query, _display(scheme, host, port, parts.path), scheme
    )
