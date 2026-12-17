"""shared/_injection.py — which findings are injection findings (REQ-009).

An injection finding inserts a value into a query, command, expression,
template, browser context, outbound request or file path. REQ-009 confirms one
only with a traced input from outside the system and rates it by the source of
its inserted values. Every producer and consumer of that rule asks here.
"""

from __future__ import annotations

import re

# CWE-78/77 OS command, CWE-79 XSS, CWE-89 SQL, CWE-90 LDAP, CWE-94/95 code,
# CWE-643 XPath, CWE-917 expression language (SpEL, OGNL), CWE-943 NoSQL,
# CWE-918 SSRF, CWE-1336 template, CWE-22/23 path traversal.
INJECTION_CWES: frozenset[str] = frozenset(
    {
        "CWE-22",
        "CWE-23",
        "CWE-77",
        "CWE-78",
        "CWE-79",
        "CWE-89",
        "CWE-90",
        "CWE-94",
        "CWE-95",
        "CWE-643",
        "CWE-917",
        "CWE-918",
        "CWE-943",
        "CWE-1336",
    }
)


def finding_cwes(finding: dict) -> set[str]:
    """The finding's CWE IDs, normalized; a finding may carry one or a list."""
    value = finding.get("cwe") if isinstance(finding, dict) else None
    values = value if isinstance(value, list) else [value]
    return {
        re.sub(r"^CWE-0+(?=[0-9])", "CWE-", item.strip().upper())
        for item in values
        if isinstance(item, str) and item.strip()
    }


def is_injection(finding: dict) -> bool:
    """True when the finding names an injection CWE."""
    return bool(finding_cwes(finding) & INJECTION_CWES)


def has_unprotected_input(values: list[dict]) -> bool:
    """External influence and missing or failed protection must coincide on the same path."""
    return any(row.get("kind") == "outside" and row.get("safeguard") in ("absent", "ineffective") for row in values)
