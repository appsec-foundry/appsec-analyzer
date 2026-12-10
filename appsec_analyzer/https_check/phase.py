"""The HTTPS check in an assessment and the report block it publishes (REQ-053).

The check runs only for a --base-url the user gave on the command line. Its result
never reaches a model role: the block is added to the model after all model work is done.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from appsec_analyzer.https_check.evaluate import HEADERS, STATES
from appsec_analyzer.https_check.service import (
    SCHEMA_VERSION,
    STAGES,
    answer,
    check,
    limits,
    route_text,
    scheme_of,
    start_check,
)
from appsec_analyzer.https_check.target import EXPOSURES, base_url_display, parse_target

ARTIFACT = "https-check.json"
# The start check of a run without --base-url; nothing is contacted.
NOT_REQUESTED = (
    "skipped, no --base-url given; add --base-url URL to check the deployed application's TLS, "
    "certificate, and security headers with one anonymous GET"
)
_TEXT = re.compile(r"[^\x00-\x1f\x7f|`<>]{1,800}")
_TIME = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ")
_URL = re.compile(r"https?://[^\s|`<>]{1,290}")
_HOST = re.compile(r"[a-z0-9.-]{1,253}|\[[0-9a-f:.]{2,45}\]")
_ADDRESS = re.compile(r"[0-9a-f:.]{2,45}")
_REASON = re.compile(r"[a-z_]{1,40}")
_STATES = set(STATES)


def _reusable(path: Path, target: str, exposure: str) -> dict | None:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(document, dict):
        return None
    same = (document.get("schema_version"), document.get("target"), document.get("expected_exposure"))
    if same != (SCHEMA_VERSION, target, exposure) or document.get("outcome") != "completed":
        return None
    return document


def run_phase(
    url: str,
    exposure: str | None,
    directory: Path,
    *,
    resume: bool,
    say: Callable[[str, str], None],
) -> dict:
    """Check the deployment once per run and keep a completed result for a resumed run."""
    from appsec_analyzer.https_check.transport import plan_route

    exposure = exposure or "unknown"
    # The command line validated the URL before the run started.
    target = parse_target(url)
    path = directory / ARTIFACT
    if resume and (document := _reusable(path, target.display, exposure)) is not None:
        say("·", "reusing the HTTPS check of the interrupted run")
        return document
    route = plan_route(target).public()
    say("·", f"sending one anonymous GET to {target.display} {route_text(route)}; no source code or credentials")
    try:
        document = check(url, exposure)
    except Exception:  # noqa: BLE001 - a defect in the check must not stop the source analysis
        document = {
            "schema_version": SCHEMA_VERSION,
            "target": target.display,
            "checked_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "expected_exposure": exposure,
            "route": route,
            "outcome": "failed",
            "failure": {"stage": "check", "reason": "check_failed", "detail": "the check could not finish"},
            "tls": None,
            "http": None,
            "headers": [],
            "limits": limits(route["kind"], target.scheme),
        }
    say(*start_check(document))
    from shared._atomic_io import atomic_write_json

    directory.mkdir(mode=0o700, exist_ok=True)
    atomic_write_json(path, document)
    return document


def _text(value, limit: int = 300):
    return value if isinstance(value, str) and len(value) <= limit and _TEXT.fullmatch(value) else None


def _tls(tls) -> dict | None:
    if not isinstance(tls, dict):
        return None
    days = tls.get("days_remaining")
    return {
        "version": _text(tls.get("version"), 20),
        "cipher": _text(tls.get("cipher"), 80),
        "host": tls.get("host") if isinstance(tls.get("host"), str) and _HOST.fullmatch(tls["host"]) else None,
        "issuer": _text(tls.get("issuer"), 130),
        "not_after": tls.get("not_after")
        if isinstance(tls.get("not_after"), str) and _TIME.fullmatch(tls["not_after"])
        else None,
        "days_remaining": days if type(days) is int else None,
    }


def _http(http) -> dict | None:
    if not isinstance(http, dict) or type(http.get("status")) is not int or not 100 <= http["status"] <= 599:
        return None
    redirect = http.get("redirect")
    if isinstance(redirect, dict):
        host = redirect.get("host")
        redirect = {
            "scheme": redirect.get("scheme") if redirect.get("scheme") in ("https", "http", "other") else None,
            "same_host": redirect.get("same_host") if isinstance(redirect.get("same_host"), bool) else None,
            "host": host if isinstance(host, str) and _HOST.fullmatch(host) else None,
        }
    else:
        redirect = None
    ignored = http.get("ignored_header_lines")
    return {
        "status": http["status"],
        "content_type": _text(http.get("content_type"), 130),
        "redirect": redirect,
        "ignored_header_lines": ignored if type(ignored) is int and ignored >= 0 else 0,
    }


def _check(document) -> dict | None:
    """The stored observation reduced to validated fixed values."""
    if not isinstance(document, dict) or document.get("outcome") not in ("completed", "failed"):
        return None
    target, at = document.get("target"), document.get("checked_at")
    if not (isinstance(target, str) and _URL.fullmatch(target) and isinstance(at, str) and _TIME.fullmatch(at)):
        return None
    route = document.get("route") if isinstance(document.get("route"), dict) else {}
    if route.get("kind") == "proxy":
        route = {"kind": "proxy", "proxy": _text(route.get("proxy"), 260)}
    else:
        address = route.get("address")
        route = {
            "kind": "direct",
            "address": address if isinstance(address, str) and _ADDRESS.fullmatch(address) else None,
        }
    failure = document.get("failure")
    if document["outcome"] == "failed":
        failure = failure if isinstance(failure, dict) else {}
        failure = {
            "stage": failure.get("stage") if failure.get("stage") in (*STAGES, "check") else "check",
            "reason": failure.get("reason")
            if isinstance(failure.get("reason"), str) and _REASON.fullmatch(failure["reason"])
            else "check_failed",
            "detail": _text(failure.get("detail")) or "the check could not finish",
        }
    else:
        failure = None
    headers = [
        {
            "id": row["id"],
            "header": HEADERS[row["id"]],
            "state": row["state"],
            "summary": _text(row.get("summary")) or "",
        }
        for row in document.get("headers") or []
        if isinstance(row, dict) and row.get("id") in HEADERS and row.get("state") in _STATES
    ]
    observed = {
        "target": target,
        "checked_at": at,
        "route": route,
        "outcome": document["outcome"],
        "failure": failure,
        "tls": _tls(document.get("tls")),
        "http": _http(document.get("http")) if document["outcome"] == "completed" else None,
        "headers": headers,
        "limits": limits(route["kind"], scheme_of(document)),
    }
    # The same sentence as the command's output, built from the validated values only.
    observed["answer"] = answer(observed)
    return observed


def deployment_block(base_url: str | None, exposure: str | None, document: dict | None) -> dict | None:
    """The `meta.deployment` block: the selected address and, after a check, its observation."""
    if not base_url:
        return None
    block = {
        "base_url": base_url_display(base_url),
        "expected_exposure": exposure if exposure in EXPOSURES else "unknown",
    }
    if document is not None and (observed := _check(document)) is not None:
        block["https_check"] = observed
    return block
