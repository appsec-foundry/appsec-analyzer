"""The address of the application in the example requests of the report (REQ-070)."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

# Stands for the host wherever neither the user nor the source names exactly one.
PLACEHOLDER = "https://<application-host>"

_CHECK = re.compile(r"(?:\*\*Check:\*\*|_Check:_) ")
_STEP = re.compile(r"\d+\. ")
_PATH = re.compile(r"(?<!`)`((?:[A-Z]+ )?)(/[^`\s]*)`(?!`)")
_PARAMETER = re.compile(r":\w+|\{[^{}]+\}|<[^<>]+>|\[[^\[\]]+\]")
_LITERAL = re.compile(r"[\w.~%@+-]+")


def base_address(model: dict) -> str:
    """Scheme and host for the examples; '' for a result that has neither an address nor the search for one.

    The address the user named wins. An address of the source is used only if it is the only one: with several, nothing
    shows which is the test system, and a guess could lead a tester to production.
    """
    meta = (model or {}).get("meta") or {}
    if named := (meta.get("deployment") or {}).get("base_url"):
        parts = urlsplit(named)
        return f"{parts.scheme}://{parts.netloc}"
    found = meta.get("declared_addresses")
    if not isinstance(found, dict):
        return ""
    # A full address replaces the plain name of the same host; a wildcard names no single host.
    by_host: dict[str, str] = {}
    for address in (entry["address"] for entry in found["entries"]):
        if address and "*" not in address:
            host = address.split("://")[-1]
            if host not in by_host or "://" in address:
                by_host[host] = address
    if len(by_host) != 1:
        return PLACEHOLDER
    address = next(iter(by_host.values()))
    # A WebSocket address names the same host as its HTTP requests.
    return re.sub(r"^ws", "http", address) if "://" in address else f"https://{address}"


def _routes(model: dict) -> list[list[str | None]]:
    """The segments of every HTTP route of the application, None for a parameter."""
    routes = []
    for entry in model.get("attack_surface") or []:
        path = str(entry.get("entry_point") or "").split(" ")[-1]
        segments = path.strip("/").split("/")
        known = [None if _PARAMETER.fullmatch(part) else part for part in segments]
        # A route of parameters alone fits every path, also a file such as /etc/passwd.
        if path.startswith("/") and any(known) and all(part is None or _LITERAL.fullmatch(part) for part in known):
            routes.append(known)
    return routes


def _is_route(path: str, routes: list[list[str | None]]) -> bool:
    """Whether the path is a route, or its start when the text goes on after a closing slash."""
    plain = re.split(r"[?#]", path)[0]
    parts = plain.strip("/").split("/")
    for route in routes:
        if len(route) == len(parts) or (plain.endswith("/") and len(route) > len(parts)):
            pairs = list(zip(route, parts, strict=False))
            if any(known for known, _ in pairs) and all(known in (None, part) for known, part in pairs):
                return True
    return False


def name_address(model: dict, text: str) -> str:
    """The report with full URLs in attack steps and checks; every other path, and the saved result, stay as they are."""
    base = base_address(model)
    routes = _routes(model) if base else []
    if not routes:
        return text

    def full(match: re.Match) -> str:
        method, path = match.groups()
        return f"`{method}{base}{path}`" if _is_route(path, routes) else match.group()

    lines = text.split("\n")
    steps = fenced = False
    for index, line in enumerate(lines):
        if line.startswith("```"):
            fenced = not fenced
        elif line.startswith(("**", "#")):
            steps = line == "**Attack Steps**"
        if not fenced and (_CHECK.match(line) or (steps and _STEP.match(line))):
            lines[index] = _PATH.sub(full, line)
    return "\n".join(lines)
