"""The table of declared addresses and entry points that opens chapter 5 of the report (REQ-070)."""

from __future__ import annotations

from urllib.parse import urlsplit

from renderers.compact_tables import fixed_table
from renderers.compromise_check import _count, _place

HEADING = "### Declared Addresses and Entry Points"
# Stands for the host wherever neither the user nor the source names exactly one.
PLACEHOLDER = "https://<application-host>"
_SHOWN = 12
_SHOWN_SOURCES = 2
_FORMS = {
    "published-port": "Published port in Docker Compose",
    "ingress": "Ingress, route or gateway",
    "load-balancer": "Load balancer",
    "node-port": "Kubernetes node port",
    "cdn": "Content delivery network",
    "api-gateway": "API gateway",
    "function-url": "Public function URL",
    "public-address": "Public IP address or public access",
    "dns-record": "DNS record",
    "router-rule": "Host rule of a proxy",
    "web-server": "Host name of a web server",
    "own-address": "Own address or allowed host",
    "sign-in-redirect": "Redirect address of a sign-in",
    "api-description": "Server in the API description",
}


def _row(entry: dict) -> list[str]:
    # The detail holds names from the repository, so it is code like the path and cannot form markup.
    what = _place(entry["address"]) if entry["address"] else ""
    detail = _place(entry["detail"]) if entry["detail"] else ""
    kind = "Deployment file" if entry["kind"] == "deployment" else "Setting"
    sources = [_place(row["path"], row["line"]) for row in entry["sources"][:_SHOWN_SOURCES]]
    if (more := entry["sources_total"] - len(sources)) > 0:
        sources.append(f"and {_count(more, 'more place')}")
    return ["<br/>".join(filter(None, (what, detail))), f"{kind}: {_FORMS[entry['form']]}", "<br/>".join(sources)]


def base_address(model: dict) -> str:
    """The line that says which host the paths of the chapter belong to.

    The address the user named wins. An address of the source is used only if it is the only one: with several, nothing
    shows which is the test system, and a guess could lead a tester to production.
    """
    meta = (model or {}).get("meta") or {}
    named = (meta.get("deployment") or {}).get("base_url")
    if named:
        parts = urlsplit(named)
        return f"**Base address of the paths below:** `{parts.scheme}://{parts.netloc}`, given for this assessment."
    entries = meta["declared_addresses"]["entries"]
    addresses = {entry["address"] for entry in entries if entry["address"] and "*" not in entry["address"]}
    by_host = {address.split("://")[-1]: address for address in sorted(addresses, key=lambda a: "://" in a)}
    if len(by_host) == 1:
        (address,) = by_host.values()
        return (
            f"**Base address of the paths below:** {_place(address)}, the only address the source names. "
            "Check that it is the system you want to test."
        )
    reason = "the source names several addresses" if by_host else "the source names no address"
    return (
        f"**Base address of the paths below:** `{PLACEHOLDER}`, a placeholder because {reason}. "
        "Replace it with your test system, or name that with `--base-url` in the next assessment."
    )


def section(model: dict) -> str:
    """The subsection with its heading; '' for a result without the check."""
    found = ((model or {}).get("meta") or {}).get("declared_addresses")
    if not isinstance(found, dict):
        return ""
    lines = [HEADING, ""]
    if not found["entries_total"]:
        text = "Fixed rules found no address or published entry point of the application in the source. "
        text += "Where it can be reached is therefore not known from the source."
        return "\n".join([*lines, text, "", base_address(model), ""])
    lines += [
        "Where the source says the application can be reached. Deployment files declare what accepts traffic; settings "
        "only mention an address. Neither proves that the application is reachable there, and Analyzer contacted none "
        "of these addresses. Names that could mean another service are left out.",
        "",
    ]
    head, widths = ("Address or entry point", "Declared as", "Source"), (40, 28, 32)
    rows = [_row(entry) for entry in found["entries"]]
    lines.append(fixed_table(head, rows[:_SHOWN], widths))
    if len(rows) > _SHOWN:
        rest = rows[_SHOWN:]
        lines += [
            "",
            f"<details><summary>{_count(len(rest), 'more row')}</summary>",
            "",
            fixed_table(head, rest, widths),
        ]
        lines += ["", "</details>"]
    if (more := found["entries_total"] - len(rows)) > 0:
        lines += ["", f"{_count(more, 'further row')} beyond the limit of this list."]
    return "\n".join([*lines, "", base_address(model), ""])


def insert(model: dict, chapter: str) -> str:
    """Chapter 5 with the subsection before its first subsection; unchanged without the check."""
    if not (text := section(model)):
        return chapter
    head, mark, rest = chapter.partition("\n### ")
    return f"{head.rstrip()}\n\n{text.rstrip()}\n{mark}{rest}" if mark else f"{head.rstrip()}\n\n{text}"
