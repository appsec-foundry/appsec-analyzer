"""Share working preparation between the findings of a run (VER-085).

When a finding's test sends the request that creates its own test record, the run remembers whether the target
answered it with success or an error. A later finding of a class that uses such records (OWN_RECORD_CLASSES) starts
with that: the request, the account, the reads sent before it and, on success, the record. It is a starting point, no
evidence and no permission: every request still passes the checks of its own finding, and only that finding's steps
prove anything.

A finding that only reads may use such a record once the account that created it has read it back in that finding
(`refusal`, called by Controller); one that writes creates its own. The memory lasts for the run and is never saved.
Values that look like a credential or guard one request, such as a CAPTCHA answer, are left out, and so is every value
that carried the finding's marker, a payload included.
"""

from __future__ import annotations

import re
import threading
from urllib.parse import parse_qsl, unquote, urlsplit

from ..auth.model_data import model_data
from ..tools.http import SAFE_METHODS
from .derivation import OWN_RECORD_CLASSES
from .experiments import EXPOSURE_CWES

MAX_HANDED = 4      # preparations a finding starts with
MAX_READS = 4
MAX_FIELDS = 12
MAX_VALUE = 80
MAX_ANSWER = 200
# Field names a sign-in commonly uses. Their values never leave the finding, and a write to the test identity's own
# account never changes such a field, in addition to those its form login named (VER-008, controller.sign_in_fields).
SIGN_IN = re.compile(r"(?i)pass|pwd|secret|token|e-?mail|login|otp|totp|mfa|credential")
# A field that guards the request itself and changes no account: a CSRF token, a CAPTCHA answer.
REQUEST_GUARD = re.compile(r"(?i)csrf|xsrf|authenticity|verification_?token|captcha|nonce")
_MARKED = "<value with your marker>"
_FRESH = "<read it anew>"
_LEFT_OUT = "<left out>"
NOTE = ("what earlier findings of this run learned about creating a test record; a starting point, neither evidence "
        "nor permission. A finding that writes creates its own record, with its own marker and fresh one-time values. "
        "A finding that only reads may use a record listed here after created_by has read it back in this finding")


class Preparations:
    """What the run's findings learned about creating a test record: per request the last success, else the last
    error."""

    def __init__(self):
        self._lock = threading.Lock()
        self._known: dict[tuple, dict] = {}

    def record(self, entry: dict) -> None:
        key = entry["method"], entry["path"]
        with self._lock:
            known = self._known.get(key)
            if known is not None and known["worked"] and not entry["worked"]:
                return
            self._known.pop(key, None)
            self._known[key] = entry        # the newest last

    def for_finding(self, plan, *, writes: bool) -> list[dict]:
        """What a finding starts with, the requests that share a path word with its own first, then the newest. One
        that cannot write gets only what left a record it can read."""
        if getattr(plan, "cls", None) not in OWN_RECORD_CLASSES or getattr(plan, "cwe", None) in EXPOSURE_CWES:
            return []
        with self._lock:
            known = [e for e in reversed(self._known.values()) if writes or e.get("record")]
        own = {w for e in getattr(plan, "endpoints", ()) for w in _words(e.path)}
        return sorted(known, key=lambda e: not own & _words(e["path"]))[:MAX_HANDED]


def _words(path: str) -> set[str]:
    return {w.lower() for w in urlsplit(path).path.split("/") if len(w) > 3}


def entry(ctx, args: dict, result: dict, *, ids=(), reads=(), filtered: bool = False) -> dict:
    """One answered creating request as later findings may see it."""
    status = result["status"]
    marker = (getattr(ctx, "marker", None) or ("",))[0]
    worked = 200 <= status < 300
    parsed = urlsplit(args.get("path", "/"))
    inputs = {k: args.get(k) for k in ("params", "json", "form") if args.get(k)}
    if query := parse_qsl(parsed.query, keep_blank_values=True):
        inputs["params"] = {**dict(query), **(inputs.get("params") or {})}
    out = {"finding": ctx.plan.id, "method": args.get("method", "GET").upper(),
           "path": args.get("path", "/").split("?", 1)[0], "created_by": args.get("role") or None,
           "worked": worked, "status": status,
           **{k: _shape(v, marker) for k, v in inputs.items()}}
    if reads:
        out["reads_before"] = [_text(r.split("?", 1)[0], marker) for r in reads[-MAX_READS:]]
    if worked:
        if filtered:
            out["stored"] = "the target removed or changed the marked value"
        elif record := {**({"ids": sorted(ids)[:2]} if ids else {}), **({"marker": marker} if marker else {})}:
            out["record"] = record
    elif not result.get("body_withheld") and result.get("body_excerpt"):
        out["answer"] = _text(result["body_excerpt"], marker, MAX_ANSWER)
    return model_data(out, getattr(ctx, "sessions", None))


def _shape(value, marker: str, name: str = "", depth: int = 0):
    """An input with its harmless values, so a later finding sees which fields and forms the target took."""
    if name and REQUEST_GUARD.search(name):
        return _FRESH
    if name and SIGN_IN.search(name):
        return _LEFT_OUT
    if isinstance(value, dict) and depth < 4:
        return {str(k)[:MAX_VALUE]: _shape(v, marker, str(k), depth + 1) for k, v in list(value.items())[:MAX_FIELDS]}
    if isinstance(value, list | tuple) and depth < 4:
        return [_shape(v, marker, "", depth + 1) for v in value[:3]]
    if value is None or isinstance(value, bool | int | float):
        return value
    text = str(value)
    return _MARKED if marker and marker in text else _text(text, marker)


def _text(value, marker: str, limit: int = MAX_VALUE) -> str:
    text = " ".join(str(value).split())
    if marker:
        text = text.replace(marker, "<marker>")
    return text if len(text) <= limit else text[:limit - 1] + "…"


def for_prompt(prepared: list[dict]) -> dict:
    """What the test agent reads, without the finding each one came from."""
    return {"note": NOTE, "requests": [{k: v for k, v in e.items() if k != "finding"} for e in prepared]}


def provenance(prepared: list[dict]) -> list[dict]:
    """What the report records: the finding each preparation came from, its request and how the target answered."""
    return [{"finding": e["finding"], "request": f"{e['method']} {e['path']}", "status": e["status"]} for e in prepared]


def refusal(ctx, name: str, args: dict) -> str | None:
    """Why a request that uses a handed record is not sent yet: a write creates its own record, and a read waits until
    the record's creator has read it back in this finding. A plan whose reads are sent one by one passes here."""
    for e in getattr(ctx, "prepared", None) or []:
        record = e.get("record")
        if not record or not _names(ctx, e, args):
            continue
        method = args.get("method", "GET").upper()
        if method not in SAFE_METHODS:
            return "a finding that writes creates its own test record; do not use one another finding created (VER-085)"
        creator = e.get("created_by")
        if name == "plan_test":
            if getattr(ctx.plan, "cls", None) == "access-control":
                continue
        elif name == "http_request" and (args.get("role") or None) == creator:
            continue        # the read back itself
        if not _read_back(ctx, e):
            return (f"read this record back first, as {creator or 'a request without role'}: another finding of this "
                    "run created it, and it may have changed since (VER-085)")
    return None


def _path(ctx, path: str) -> str:
    return unquote(urlsplit(path if urlsplit(path).scheme
                            else ctx.target_base.rstrip("/") + "/" + path.lstrip("/")).path).rstrip("/")


def _names(ctx, e: dict, args: dict) -> bool:
    """Whether a request names the record: its path below the creating one, or its marker in any input."""
    marker, path = e["record"].get("marker"), _path(ctx, args.get("path", "/"))
    if any(path == f"{_path(ctx, e['path'])}/{i}" for i in e["record"].get("ids", ())):
        return True
    sent = [unquote(args.get("path", "")), args.get("baseline"),
            *(args.get(k) for k in ("params", "json", "form", "path_inputs"))]
    return bool(marker) and any(marker in str(v) for v in sent if v)


def _read_back(ctx, e: dict) -> bool:
    marker, creator = e["record"].get("marker"), e.get("created_by")
    for n, step in enumerate(getattr(ctx, "agent_history", None) or [], 1):
        args, result = step.get("args") or {}, step.get("result") or {}
        if (step.get("tool") != "http_request" or args.get("method", "GET").upper() != "GET"
                or (args.get("role") or None) != creator or type(result.get("status")) is not int
                or not 200 <= result["status"] < 300):
            continue
        body = ((getattr(ctx, "responses", None) or {}).get(n) or {}).get("body") or result.get("body_excerpt") or ""
        if marker and marker in body:
            return True
    return False


def created_ids(ctx, before: set) -> set[str]:
    """The identifiers the target returned for what one request created: what it added to ctx.written
    (agent/tools.py), without their path."""
    return {unquote(w.rsplit("/", 1)[-1]) for w in (getattr(ctx, "written", None) or set()) - before}
