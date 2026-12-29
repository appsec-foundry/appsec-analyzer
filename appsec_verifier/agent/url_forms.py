"""Spellings of a URL or address that a target may read as one although they are not written as one (VER-012).

HTTP libraries and browsers differ in what they accept: many read `http:/host`, `http:\\host` or `/\\host` as
`http://host`, and a fetch function given a bare `127.1` or `2130706433` may contact that address. The checks in
`tools.py` judge the value these functions return; the value the agent chose is what is sent."""

from __future__ import annotations

import ipaddress
import re
import unicodedata

_LABELS = r"[\w-]+(?:\.[\w-]+)+"
# One or more slashes in either direction after a web scheme, or none before something that reads as a host.
_SCHEME = re.compile(r"(?i)\b(https?|ftp|wss?):(?:[\\/]+(?=[^\s\\/])|"
                     rf"(?=\[|localhost\b|0x[0-9a-f]|\d{{8,10}}\b|{_LABELS}))")
# Two leading slashes of which one is reversed, before a whole host: `\\host\share`, not an escape such as `\\d+`.
_LEADING = re.compile(r"^(?=[\\/]*\\)[\\/]{2,}(?=(?:[\w.-]+|\[[\w:.]+\])(?::\d+)?(?:[\\/?#]|$))")
_BARE = re.compile(r"^(?:[^\s/\\?#@]*@)?(?P<host>\[[^\s\]]+\]|[^\s/\\?#@:]+|[0-9a-f:.]*:[0-9a-f:.]*:[0-9a-f:.]*)"
                   r"(?::(?P<port>\d{1,5}))?(?P<rest>[/\\?#].*)?$", re.I | re.S)
_LOCAL_NAMES = frozenset({"localhost", "metadata", "metadata.google.internal", "metadata.goog", "instance-data",
                          "instance-data.ec2.internal"})
_PART = re.compile(r"0x[0-9a-f]*|\d+", re.I)


def spelled_out(value: str) -> str:
    """`value`, already percent-decoded, with a missing or reversed slash after a web scheme and at its start
    written as `://` and `//`."""
    text = _SCHEME.sub(lambda m: m[1] + "://", value.lstrip())
    return _LEADING.sub("//", text)


def _ipv4(host: str) -> tuple[ipaddress.IPv4Address, bool] | None:
    """The address `host` stands for in the notation of inet_aton (1 to 4 parts, each decimal, octal or
    hexadecimal), and whether it is also an ordinary number such as `42`, `10.5` or `1.2.3`."""
    parts = host.split(".")
    if len(parts) > 4 or not all(p.isascii() and _PART.fullmatch(p) for p in parts):
        return None
    numbers = []
    for p in parts:
        try:
            numbers.append(int(p[2:] or "0", 16) if p[:2].lower() == "0x" else int(p, 8 if p[0] == "0" else 10))
        except ValueError:          # an 8 or 9 after a leading zero
            numbers.append(int(p))
    *head, last = numbers
    if any(n > 255 for n in head) or last >= 256 ** (4 - len(head)):
        return None
    number = sum(n << (24 - 8 * i) for i, n in enumerate(head)) + last
    return ipaddress.IPv4Address(number), len(parts) <= 3 and "x" not in host.lower()


def bare_address(value: str) -> str | None:
    """`value` as `host[:port][/…]` when the whole of it names an IP address in any notation, localhost or a cloud
    metadata host without a scheme, else None. A number, price or version such as `42`, `10.5` or `1.2.3`
    counts only as a loopback address, or without a dot as an internal one; with a port or path it is an address,
    except a whole number too small to be one (`12:30`), save 0, which reaches the local machine."""
    m = _BARE.match(unicodedata.normalize("NFKC", value.strip()).replace("\u3002", "."))
    if m is None:
        return None
    host = m["host"].rstrip(".").lower()
    tail = (":" + m["port"] if m["port"] else "") + (m["rest"] or "")
    if host in _LOCAL_NAMES or host.endswith(".localhost"):
        return host + tail
    literal = host.strip("[]")
    if ":" in literal:
        try:
            return f"[{ipaddress.IPv6Address(literal.split('%')[0])}]{tail}"
        except ValueError:
            return None
    found = _ipv4(literal) if literal else None
    if found is None:
        return None
    address, number = found
    if number and "." not in literal:
        if int(address) < 1 << 24 and not (tail and int(address) == 0):
            return None
        if not tail and not address.is_private and not address.is_link_local:
            return None
    elif number and not tail and not address.is_loopback:
        return None
    return f"{address}{tail}"
