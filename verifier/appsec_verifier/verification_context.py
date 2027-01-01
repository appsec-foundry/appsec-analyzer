"""Bounded, source-grounded planning context, never authority (VER-005, VER-008, VER-019, VER-026, VER-089, VER-090)."""

from __future__ import annotations

import json
import re
from functools import lru_cache
from urllib.parse import unquote, urlsplit

from jsonschema import Draft202012Validator

from .version_info import resource_root


@lru_cache(maxsize=1)
def context_validator():
    schema = json.loads((resource_root() / "schemas/verification-context.schema.json").read_text())
    return Draft202012Validator(schema)


# Rules about a value, as opposed to the structure and the types a context must have (VER-005).
_VALUE_RULES = ("const", "enum", "minLength", "maxLength", "minItems", "maxItems", "uniqueItems", "pattern", "minimum")


def _known(value, schema: dict):
    """`value` without the fields `schema` does not name, at every level."""
    if isinstance(value, dict) and "properties" in schema:
        fields = schema["properties"]
        return {k: _known(v, fields[k]) for k, v in value.items() if k in fields}
    if isinstance(value, list) and "items" in schema:
        return [_known(v, schema["items"]) for v in value]
    return value


def read_context(value) -> tuple[dict | None, list[str], list[str]]:
    """What this version reads of a finding's context, what it left out of it, and why it cannot be read at all.

    The Analyzer may be newer than the schema here. A field the schema does not name is ignored (VER-005), so it
    reaches neither a test nor the model. The context only helps to plan a test, so a value outside the schema's
    rules, such as an input location added later, costs the variant or optional field that holds it, which is
    listed, not the run. Wrong structure, wrong types and another format version are errors."""
    validator = context_validator()
    schema = validator.schema
    context = _known(value, schema)
    notes, errors, variants, fields, limit = [], [], set(), set(), None
    for e in validator.iter_errors(context):
        path, said = list(e.path), f"verification_context/{'/'.join(map(str, e.path))}: invalid {e.validator}"
        if e.validator not in _VALUE_RULES or not path or path[0] == "version":
            errors.append(said)
            continue
        notes.append(said)
        if path == ["variants"]:
            limit = schema["properties"]["variants"]["maxItems"]
        elif path[0] == "variants":
            variants.add(path[1])
        else:
            fields.add(path[0])
    if errors:
        return None, [], errors[:10]
    kept = [v for n, v in enumerate(context["variants"]) if n not in variants][:limit]
    if len({v["id"] for v in kept}) != len(kept):
        return None, [], ["verification_context: variant ids must be unique"]
    context = {**{k: v for k, v in context.items() if k not in fields}, "variants": kept}
    if left := len(value["variants"]) - len(kept):
        context["unknowns"] = [*context.get("unknowns", []),
                               f"{left} recorded test variant(s) left out: they use values this version cannot read."]
    return context, notes, []


def context_errors(value) -> list[str]:
    return read_context(value)[2]


def bounded(value, *, depth=0):
    """Bound legacy context by field, preserving JSON structure and signalling omissions."""
    if depth > 8:
        return "[context depth limit]"
    if isinstance(value, str):
        return value if len(value) <= 3000 else value[:3000] + " [truncated]"
    if isinstance(value, list):
        return [bounded(v, depth=depth + 1) for v in value[:12]] + (["[more entries]"] if len(value) > 12 else [])
    if isinstance(value, dict):
        return {str(k)[:128]: bounded(v, depth=depth + 1) for k, v in list(value.items())[:20]}
    return value if value is None or isinstance(value, int | float | bool) else None


def finding_context(threat: dict) -> dict:
    keys = (
        "affected_parameter",
        "mechanism_trace",
        "evidence_summary",
        "evidence_basis",
        "controls_in_place",
        "verification_contradicted",
        "evidence_review_unproven",
        "evidence_review_contradicted",
        "evidence",
        "instances",
        "scenario",
        "attack_steps",
        "boundary_refs",
    )
    return {key: bounded(threat[key]) for key in keys if threat.get(key) is not None}


_PLACEHOLDER = re.compile(r":\w+|\{\w+\}|<\w+>")
_RECORD_ID = re.compile(r"\d+|[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}")


def route_matches(template: str, path: str) -> bool:
    """Match literal route segments and one-segment placeholders, never a model regex."""
    try:
        expected, actual = urlsplit(template), urlsplit(path)
    except ValueError:
        return False
    if expected.netloc and expected.netloc != actual.netloc:
        return False
    a, b = expected.path.split("/"), actual.path.split("/")
    return len(a) == len(b) and all(
        x == y or (bool(y) and bool(_PLACEHOLDER.fullmatch(x))) for x, y in zip(a, b, strict=True)
    )


def path_values(template: str, path: str) -> dict[str, str]:
    """The segments `path` gives the placeholders of its route `template`, by placeholder name; empty when it does
    not request that route. A segment that is itself a placeholder gives no value."""
    if not route_matches(template, path):
        return {}
    a, b = urlsplit(template).path.split("/"), urlsplit(path).path.split("/")
    return {x.strip(":{}<>"): y for x, y in zip(a, b, strict=True)
            if _PLACEHOLDER.fullmatch(x) and not _PLACEHOLDER.fullmatch(y)}


def planned_route(template: str, path: str) -> bool:
    """`path` requests the route a test plan names: its path and any `#` route match as in route_matches. A query
    is not part of the route, so a plan may show one as a template (`/#/search?q=<test>`)."""
    if not route_matches(template, path):
        return False
    expected, actual = urlsplit(template).fragment, urlsplit(path).fragment
    return not expected or route_matches(expected, actual)


def record_segments(template: str, path: str | None = None) -> list[str]:
    """The segments of a request path that name an existing record (VER-014): those at a placeholder of its route
    template, and those of digits or a UUID. Without `path`, the template's own. An unparseable path counts as
    naming one."""
    try:
        expected = urlsplit(template).path.split("/")
        actual = urlsplit(path).path.split("/") if path is not None else expected
    except ValueError:
        return [template if path is None else path]
    return [segment for i, segment in enumerate(actual)
            if (i < len(expected) and _PLACEHOLDER.fullmatch(expected[i])) or _RECORD_ID.fullmatch(unquote(segment))]


def record_segment(template: str, path: str | None = None) -> str | None:
    """The first segment of a request path that names an existing record, or None (record_segments)."""
    return next(iter(record_segments(template, path)), None)


def proof_limitations(plan) -> list[str]:
    """Known limits of declared paths, not blockers of evidenced alternatives (VER-008, VER-043)."""
    variants = getattr(plan, "verification_context", {}).get("variants", [])
    notes = []
    if any(i.get("location") == "header" and not _is_auth_header(i.get("name", ""))
           for v in variants for i in v["request"].get("inputs", [])):
        notes.append("The declared input needs a custom header, which the test tools cannot set; "
                     "an evidenced alternative is needed.")
    methods = {v["request"].get("method", "GET") for v in variants}
    if not variants:
        methods.update(e.method for e in getattr(plan, "endpoints", ()))
    if getattr(plan, "cls", None) == "xss" and methods & {"POST", "PUT", "PATCH"}:
        notes.append("The proof browser navigates with GET; a payload in the write's own response is proven by "
                     "rendering that recorded response, a stored payload by a page that renders it.")
    return notes


# The input locations the Verifier's requests can carry; a cookie or any other location they cannot. A header
# is carried subject to VER-090 (see below). `body` is a raw request body (XML, SOAP, XML-RPC) the agent fills
# from the accepted experiment's template (VER-088), so a variant that names it as its input is sendable.
SENDABLE_INPUTS = ("query", "json", "form", "path", "body")

# The request headers that carry a test identity's session (VER-016, VER-028). When a variant names one of these
# as its input, the value comes from the identity, not the model, so the session already sends it. A name may
# carry the cookie it sets, such as "Cookie: token"; only the header name before the colon is matched.
_AUTH_HEADERS = ("authorization", "cookie")


def _is_auth_header(name: str) -> bool:
    """Whether a header-input name is a session authentication header the test identity supplies."""
    return _header_name(name) in _AUTH_HEADERS


# Header names whose value the model may never choose (VER-017, VER-090): the session-identity and proxy
# headers and the Host header, which decides the target. `Authorization` and `Cookie` reach the target only
# as a test identity's session supplies them (VER-016, VER-028); the others are never sent for a header input.
# Any other header is an ordinary request header: the Verifier may send it with the finding's declared name and
# the model-chosen value, routed through the same scope and steering checks as a query or body input.
_PROTECTED_HEADERS = ("authorization", "cookie", "proxy-authorization", "host")


def _header_name(name: str) -> str:
    """The header name of an input, lower-cased; a name may carry its value, such as `Cookie: token`."""
    return name.split(":", 1)[0].strip().lower()


def sendable_header_input(name: str) -> bool:
    """Whether the Verifier may send a header input of this name with a model-chosen value (VER-090): any
    ordinary header, never a session-identity, proxy or host header (those reach the target only VER-028)."""
    return _header_name(name) not in _PROTECTED_HEADERS


def _header_input_available(name: str, identities: bool) -> bool:
    """Whether this header input can be exercised: an ordinary header the model fills, or a session
    authentication header a test identity supplies when the run has one."""
    return sendable_header_input(name) or (_is_auth_header(name) and identities)


def is_upload_finding(plan) -> bool:
    """Whether a finding is tested by uploading a file (VER-089): its weakness is unrestricted file upload
    (CWE-434), or a declared request sends a multipart body. Such a finding is offered the `files` upload part
    and not the raw-body input (VER-088), so the model sends a multipart upload rather than a raw request body.
    Keyed on the weakness and the declared content type, never on a target's field names or routes."""
    if getattr(plan, "cwe", None) == "CWE-434":
        return True
    variants = getattr(plan, "verification_context", {}).get("variants", [])
    return any((v["request"].get("content_type") or "").lower().startswith("multipart/") for v in variants)


def unsendable_input(variant: dict) -> bool:
    """Whether a variant declares an input the Verifier cannot send, such as a host or proxy header (VER-026).

    An ordinary header the model fills (VER-090) and a session authentication header its identity supplies
    (VER-028) are sendable; `Host`, `Proxy-Authorization` and a model-chosen identity header are not."""
    return any(i.get("location") not in SENDABLE_INPUTS and not (i.get("location") == "header"
                                                                 and _header_input_available(i.get("name", ""), True))
               for i in (variant.get("request") or {}).get("inputs", []))


def missing_capabilities(variant: dict, *, safe: bool, browser: bool, identities: bool) -> list[str]:
    """What a variant needs that this run lacks. The "header" capability covers an ordinary header input the
    model fills with the finding's declared name (VER-090) and, with a test identity (`identities`), a session
    authentication header (`Authorization` or `Cookie`) whose value comes from the identity, not the model
    (VER-028). A `Host` or `Proxy-Authorization` input, or a model-chosen identity header, still cannot be sent,
    because the Verifier never chooses the value of an identity, proxy or host header (VER-017)."""
    request = variant["request"]
    required = set(variant.get("required_capabilities", []))
    required.update(i["location"] for i in request.get("inputs", []))
    if request["method"] not in ("GET", "HEAD", "OPTIONS"):
        required.add("state-change")
    supported = set(SENDABLE_INPUTS)
    if not safe:
        supported.add("state-change")
    if browser:
        supported.add("browser-navigation")
    header_inputs = [i for i in request.get("inputs", []) if i["location"] == "header"]
    if header_inputs:
        if all(_header_input_available(i.get("name", ""), identities) for i in header_inputs):
            supported.add("header")
    elif identities:
        # A variant that declares the header capability without naming a header input needs a session to carry it.
        supported.add("header")
    missing = required - supported
    if request["method"] == "DELETE":
        missing.add("DELETE")
    return sorted(missing)
