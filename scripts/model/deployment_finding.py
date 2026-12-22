"""The one finding an assessment derives from the HTTPS check of its deployment (REQ-053).

It is added after all model work from fixed tables, so no model role sees it. It has no
source location: its evidence is the recorded exchange in `meta.deployment.https_check`.
"""

from __future__ import annotations

import re

SOURCE = "deployment-check"
COMPONENT = "deployment"
COMPONENT_NAME = "Deployment"
_OPEN = ("weak", "missing", "unusable")
# Per protection whose absence is a finding: its CWE, whether it alone rates Medium, and what its absence allows.
# A Referrer-Policy is absent on purpose: without one the browser default applies, which protects cross-origin
# requests. Version names and an empty report-only policy protect nothing, so they stay observations too.
_PROTECTIONS = {
    "https-redirect": ("CWE-319", True, "Someone on the network path can read or change unencrypted requests."),
    "hsts": ("CWE-319", True, "Browsers may contact this host without encryption."),
    "csp": ("CWE-693", True, "Injected scripts can run without restriction by a content security policy."),
    "framing": ("CWE-1021", True, "Other sites can embed this page and trick users into clicking its controls."),
    "cookies": ("CWE-614", True, "Browsers may send or accept a cookie of this response without protection."),
    "cors": ("CWE-942", True, "Sandboxed pages of any site may read this response."),
    "object-src": ("CWE-693", False, "The content security policy leaves embedded objects open."),
    "base-uri": ("CWE-693", False, "An injected base URL could redirect relative links."),
    "form-action": ("CWE-693", False, "An injected form could submit data to another site."),
    "content-type-options": ("CWE-693", False, "Browsers may guess the content type of a response."),
}
_TITLES = {
    "https-redirect": "Deployment does not redirect HTTP to HTTPS",
    "hsts": "Deployment does not enforce HTTPS in browsers",
    "csp": "Deployment lacks an effective content security policy",
    "framing": "Deployment allows framing by other sites",
    "cookies": "Deployment sets cookies without protection",
    "cors": "Deployment lets sandboxed pages read responses",
}
_ID = re.compile(r"\b([TM])-(\d{3,})\b")


def open_protections(check: dict | None, exposure: str | None) -> list[dict]:
    """The rows of a representative response that lack an expected browser or transport protection."""
    if not isinstance(check, dict) or check.get("outcome") != "completed":
        return []
    if (check.get("http") or {}).get("representative") is not True:
        return []
    rows = []
    for row in check.get("headers") or []:
        key, state = row.get("id"), row.get("state")
        if key not in _PROTECTIONS or state not in _OPEN:
            continue
        if key == "cors" and state != "weak":
            continue  # Browsers refuse the read, so nothing is exposed.
        if key == "https-redirect" and exposure == "internal":
            continue
        rows.append(row)
    return rows


def _next_id(model: dict, prefix: str) -> str:
    """The first number above every ID the model mentions, also for findings it no longer lists."""
    highest = 0
    stack: list = [model]
    while stack:
        value = stack.pop()
        if isinstance(value, dict):
            stack.extend(value.values())
        elif isinstance(value, list):
            stack.extend(value)
        elif isinstance(value, str):
            highest = max([highest, *(int(number) for kind, number in _ID.findall(value) if kind == prefix)])
    return f"{prefix}-{highest + 1:03d}"


def remove(model: dict) -> None:
    """Take out a deployment finding of an earlier pass, so that a repeated step adds it once."""
    model["threats"] = [t for t in model.get("threats") or [] if t.get("source") != SOURCE]
    model["mitigations"] = [m for m in model.get("mitigations") or [] if m.get("auto_source") != SOURCE]


def add(model: dict) -> str | None:
    """Add the finding and its fix for the check in `meta.deployment`; return its ID, or None without one."""
    remove(model)
    deployment = (model.get("meta") or {}).get("deployment") or {}
    check = deployment.get("https_check")
    rows = open_protections(check, deployment.get("expected_exposure"))
    if not rows:
        return None
    specs = [_PROTECTIONS[row["id"]] for row in rows]
    medium = any(spec[1] for spec in specs)
    rating = "Medium" if medium else "Low"
    cwes = {spec[0] for spec in specs}
    single = rows[0]["id"] if len(rows) == 1 else None
    threat_id, fix_id = _next_id(model, "T"), _next_id(model, "M")
    names = ", ".join(f"{row['header']} {row['state']}" for row in rows)
    transport_only = cwes == {"CWE-319"}
    model["threats"].append(
        {
            "id": threat_id,
            "component": COMPONENT,
            "component_name": COMPONENT_NAME,
            "source": SOURCE,
            "stride": "Information Disclosure" if transport_only else "Tampering",
            "cwe": cwes.pop() if len(cwes) == 1 else "CWE-693",
            "title": _TITLES.get(single, "Deployment lacks browser or transport protections"),
            "scenario": f"One anonymous request to {check['target']} found open protections: {names}. "
            + " ".join(dict.fromkeys(spec[2] for spec in specs)),
            "likelihood": rating,
            "impact": rating,
            "risk": rating,
            "effective_severity": rating,
            "evidence": [],
            "open_protections": [row["id"] for row in rows],
            "mitigation_ids": [fix_id],
        }
    )
    model["mitigations"].append(
        {
            "id": fix_id,
            "title": "Set the missing protections in the deployment's responses",
            "kind": "fix",
            "priority": "P2" if medium else "P3",
            "severity": rating,
            "effort": "Low",
            "threat_ids": [threat_id],
            "auto_emitted": True,
            "auto_source": SOURCE,
            "steps": [f"{row['header']}: {row['recommendation']}" for row in rows if row.get("recommendation")]
            + [
                "Configure this in one place, such as the reverse proxy or shared middleware, so every response gets it."
            ],
            "verification": "Run `appsec-analyzer check-https` for this address and confirm that it reports none of "
            "these protections as weak, missing or unusable.",
        }
    )
    return threat_id


def exchange_text(check: dict) -> str:
    """The recorded request and response, for HTTPS after the negotiated TLS version and cipher suite."""
    evidence = check.get("evidence") or {}
    lines = []
    tls = check.get("tls")
    if isinstance(tls, dict) and tls.get("version"):
        lines += [f"{tls['version']}, {tls.get('cipher') or 'cipher suite unknown'}", ""]
    if evidence.get("request"):
        lines += [*evidence["request"], ""]
    if evidence.get("status_line"):
        lines += [evidence["status_line"], *(f"{h['name']}: {h['value']}" for h in evidence.get("headers") or [])]
    return "\n".join(lines).strip().replace("`", "'")
