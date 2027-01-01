"""Reporting only (VER-076). Classify completed observations after the probe has returned.

The step numbers refer to one variant. The classification contains no account
identifiers, fingerprints or response contents.
"""

from __future__ import annotations

import json
from typing import NamedTuple

SUPPORTING = "supporting-evidence"  # display group only, never a verdict
LABEL = "undecided · supporting evidence"
OBSERVED = ("Two accounts received the same record. Anonymous access was refused and the second account "
            "received different content for another record.")
MISSING = "The test did not establish that the first record was private to one account."
ALTERNATIVE = "Both accounts may be entitled to read it."


def explanation(evidence: dict) -> str:
    steps = ", ".join(map(str, evidence["steps"]))
    return f"{OBSERVED} {MISSING} {ALTERNATIVE} See steps {steps}."


class _Read(NamedTuple):
    step: int
    identity: int
    digest: str
    content: str | None


def _record(response: dict, identifier: str) -> str | None:
    """A complete JSON record at the requested ID, with more than just the ID echoed."""
    if not response.get("complete") or "access_observation" in response:
        return None
    try:
        body = json.loads(response.get("body", ""))
        if not isinstance(body, dict) or "error" in body:
            return None
        record = body if "id" in body else body.get("data")
        if not isinstance(record, dict) or "error" in record:
            return None
        key = record.pop("id", None)
        if type(key) not in (int, str) or str(key) != identifier or not record:
            return None
        return json.dumps(record, sort_keys=True, allow_nan=False)
    except (ValueError, RecursionError):
        return None


def _reads(ctx, history, start, template, roles):
    """Keep only comparable reads of this plan. A conflicting repeat rules out the comparison."""
    from ..agent.experiments import _record_id

    reads: dict[str, dict[str | None, _Read]] = {}
    for step, entry in enumerate(history[start:], start + 1):
        args = entry.get("args") or {}
        if entry.get("tool") != "http_request" or (args.get("method") or "GET").upper() != "GET":
            continue
        path = args.get("path", "")
        identifier = _record_id(template, path)
        if not identifier or args.get("prerequisite"):
            continue
        if "?" in path or "#" in path or any(args.get(k) for k in ("params", "json", "form")):
            return {}
        role = args.get("role") or None
        if role and role not in roles:
            continue
        response = ctx.responses.get(step, {})
        status = (entry.get("result") or {}).get("status")
        if response.get("identity") is None or not response.get("digest"):
            return {}
        if role is None:
            if status not in (401, 403):
                return {}
            record = None
        else:
            record = _record(response, identifier)
            if status != 200 or record is None:
                return {}
        read = _Read(step, response["identity"], response["digest"], record)
        previous = reads.setdefault(path, {}).setdefault(role, read)
        if previous[1:] != read[1:]:
            return {}
    return reads


def supporting_evidence(ctx, result) -> dict | None:
    """An existing-record comparison (VER-067) may show cross-account access without proving a violation."""
    from ..agent.access_policy import access_rule
    from ..agent.experiments import RECORD_CWES, latest_plan, normal_roles

    if (result.verdict != "inconclusive" or ctx.plan.cls != "access-control" or ctx.plan.cwe not in RECORD_CWES
            or (result.technical_review or {}).get("status") == "needs-attention"):
        return None
    history = getattr(ctx, "agent_history", [])
    start, plan = latest_plan(history)
    roles = normal_roles(ctx.identities)
    first = plan.get("existing")
    if plan.get("kind") != "access-control" or first not in roles or plan.get("change"):
        return None
    scope = ctx.scope or {}
    if any(p.get("finding_id") == ctx.plan.id for p in scope.get("access_policies", [])):
        return None  # Do not infer access expectations in place of a declared policy.
    reads = _reads(ctx, history, start, plan["path"], roles)
    for path, accounts in reads.items():
        if first not in accounts or None not in accounts:
            continue
        rule = access_rule(scope, "GET", path)
        owner_only = rule["may"] == "owner" if rule else ctx.assume_restrictions is True
        if not owner_only:
            continue
        original, anonymous = accounts[first], accounts[None]
        for role, second in accounts.items():
            if role in (None, first) or second.digest != original.digest:
                continue
            if len({original.identity, second.identity, anonymous.identity}) != 3:
                continue
            for other in reads.values():
                contrast = other.get(role)
                if (contrast and contrast.identity == second.identity and contrast.digest != original.digest
                        and contrast.content != original.content):
                    return {"kind": "cross-account-read",
                            "steps": [original.step, anonymous.step, second.step, contrast.step]}
    return None
