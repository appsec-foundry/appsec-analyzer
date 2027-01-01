"""The exact, narrow tool surface the verification agent is confined to
(VER-017, VER-049, VER-061, VER-062, VER-066, VER-067, VER-078, VER-086, VER-088, VER-089).
The agent never gets a shell or raw
network: it can issue an HTTP request to the target as one of the configured identities (scope-guarded),
read the evidenced source (repository-confined), and, for XSS findings, load a
page in the proof browser whose requests go through the same guard (VER-009,
VER-018); for a single-page application that keeps its session in web storage
the browser is seeded with it for the target origin (VER-083). Request
derivation checks recorded evidence without contacting the
target (VER-008, VER-043). A read the finding's own request needs but the
assessment never names is sent as a bounded GET prerequisite (VER-047).

An identity's credentials go only to the origin it is bound to (its
`target_origin`, by default the target base URL), never to another host in the
scope (VER-018, VER-028). Only GET, HEAD and OPTIONS are sent in safe mode, and
POST, PUT and PATCH only in intrusive mode, with the finding's marker and
without naming an existing record in the path (agent/controller.py). In safe
mode, where the operator can be asked, a write that passes every other check
and that the finding did not name before the run (a variant, a request the
assessment names, an input or resource the scope file declares), or a plan
that needs such writes and no access-control proof's created resource, is put
to the operator first, and a yes turns the finding intrusive (VER-052,
write_prompt.py); DELETE and
every other method are never sent (VER-014). A privileged account (--admin-account) only reads, in any
mode (VER-041). An access-control plan without an operator test resource is
accepted only when the run allows its proof: a resource a normal account
creates (two normal accounts, intrusive mode), for which plan_test returns the
finding's marker, a comparison with a privileged account (VER-010), or a
comparison without credentials with any account of the run, which the
Verifier sends itself with a random path next to the finding's (VER-057).
For missing authentication and exposure the agent's own requests reach only an
operator-declared resource; the comparison's answers are compared in code by
their digest. The answer without credentials to the finding's path is then kept
and shown like any other response, so the agent can present what anyone can read
(VER-059); the account's answer and the random path's reach neither the model,
the recorded body nor the proof of concept. A failing identity or transport ends the call as a tool
error for the agent, never as an exception past the loop. A response body is
redacted of every credential value before it is cut to the excerpt (VER-016).
The agent's path is appended to the target base URL as written, without
resolving dot segments, so the guard decides on the path the agent chose and
refuses an ambiguous one (VER-018). http_request does not follow redirects: a
3xx answer is returned with its `location`, which is what an open-redirect
proof observes (VER-012); any further hop is a request of its own.

Path traversal and SSRF are steered to harmless markers (VER-012). In a
path-traversal probe a parameter or body value that names a file (`..`, an
absolute path, a NUL) must name the scope's marker file; in an SSRF probe a
value that holds a URL must point at the callback listener. Values are
percent-decoded up to three times before the check. This is a floor, not a
parser of every encoding; the prompt states the same rule. The marker file's
content never reaches the model: it is replaced by "[marker-file]" in every
tool result, and http_request reports `marker_read` instead. An SSRF probe's
http_request reports `callback_hit` once the listener has seen the finding's
marker. Every http_request reports `elapsed_ms`, the time httpx measured for
the exchange, for a timing proof of injection (VER-011). For an engine-error
injection experiment, http_request reports only the `engine_error` class and
withholds the response body from the model, the recorded body and the hash; the
error text stays in the owner-only proof of concept (VER-053, VER-016). The name
test of code evaluation does the same with its `name_error` class (VER-066).
A write experiment may name an observing GET (`observe_path`): the Verifier sends
it after each control as the same identity, and only the Verifier can (VER-011).
The engine-error probe counts an engine error in either answer and is not
stopped by a failed write; `revise_observation` with `answers: write` moves a
completed experiment's observation to the write's own answers (VER-055).
"""

from __future__ import annotations

import hashlib
import hmac
import json as jsonlib
import re
import secrets
from pathlib import PurePosixPath
from urllib.parse import parse_qsl, quote, unquote, urlencode, urlsplit

import httpx
from jsonschema import Draft202012Validator

from .. import graphql
from ..auth.sessions import AuthError
from ..planning import evidence_name
from ..scope.guard import ScopeGuard
from ..tools.http import ALLOWED_METHODS, SAFE_METHODS, ScopeViolation, same_origin
from ..verification_context import (
    _PLACEHOLDER,
    missing_capabilities,
    path_values,
    planned_route,
    record_segments,
    sendable_header_input,
)
from ..verify import poc
from .derivation import refused_write
from .experiments import (
    ENGINE_ERROR_CWES,
    EXPOSURE_CWES,
    PLAN_SCHEMA,
    RECORD_CWES,
    access_methods,
    agent_controls,
    bracket_params,
    brackets,
    compare_forms,
    compare_requests,
    compare_roles,
    comparison_path,
    comparison_plan,
    comparison_request,
    control_values,
    engine_error_signature,
    finding_language,
    fixed_forms,
    generates_controls,
    name_error_signature,
    normal_roles,
    observation_problem,
    pointer_value,
    privileged_roles,
    probe_first,
    record_key,
    record_requests,
    token,
)
from .source_reader import SourceAccessError
from .url_forms import bare_address, spelled_out

_COMMAND_GROUPS = ("baseline", "positive", "negative", "positive_other", "negative_other")

_BODY_EXCERPT = 600
_LOCATION_CAP = 2000
_HIDDEN = "[marker-file]"
# VER-009: the response headers the proof browser replays when it renders a recorded response, so the page's own
# content security policy and sniffing rule still decide whether the marker executes.
_RENDER_SECURITY_HEADERS = ("content-security-policy", "content-security-policy-report-only", "x-content-type-options")
# VER-049: an auth-artifact probe's body may hold a fresh session token; only its presence (computed in code) is
# kept, and this stands in for the body everywhere the model or the log could read it.
_AUTH_ARTIFACT_NOTICE = "[auth-artifact probe: body withheld; the token value never reaches the model or logs]"
_ERROR_NOTICE = ("[engine-error probe: body withheld; the error text is kept only in the owner-only proof of "
                 "concept (VER-053)]")
_NAME_NOTICE = ("[name test: body withheld; the error text is kept only in the owner-only proof of concept "
                "(VER-066)]")
# VER-057: a comparison's answers are compared in code by their digest; but for the answer without credentials to
# the finding's path, which is shown like any other, their content is not kept anywhere.
_COMPARISON_NOTICE = "[comparison without credentials: body withheld; compared in code only (VER-057)]"
_CALLBACK_WAIT_S = 1.0
_DRIVE = re.compile(r"^[A-Za-z]:")
# A URL with a scheme inside a probe value, e.g. a link, an image source or a webhook address.
_EMBEDDED_URL = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://[^\s\"'<>)\\]*")
# An XML namespace is a name no parser fetches; SVG and MathML payloads need it, and a SOAP 1.1 envelope needs
# its fixed schemas.xmlsoap.org namespace (SOAP 1.2 is a www.w3.org name, already covered) (VER-012, VER-088).
# Only these fixed namespace hosts, and only in an xmlns attribute, are exempt; any other URL in a value is held
# to the target, the listener or an .invalid host as before.
_NAMESPACE = re.compile(
    r"""\bxmlns(?::[\w.-]+)?\s*=\s*(["']?)"""
    r"""http://(?:www\.w3\.org/\d{4}/[\w/]+|schemas\.xmlsoap\.org/[\w/.\-]+)"""
    r"""(?=[\s"'>]|$)\1""")


def _variant_line(v: dict) -> str:
    """Compact single-line rendering of a variant for a tool error, so the model can pick the right one.
    Keeps the variant's id, method, path and declared inputs; omits the hypothesis and larger context."""
    req = v.get("request") or {}
    parts = [f"{v.get('id', '?')}", f"{req.get('method', 'GET')} {req.get('path', '')}".strip()]
    inputs = req.get("inputs") or []
    if inputs:
        parts.append("inputs " + ", ".join(f"{i.get('location', '?')}:{i.get('name', '?')}" for i in inputs[:6]))
    return " · ".join(p for p in parts if p)


def _variant_catalog(variants: list[dict], cap: int = 6) -> str:
    """At most `cap` variants, joined with '; ': enough for the model to recognise the one it means."""
    seen = []
    for v in variants:
        line = _variant_line(v)
        if line not in seen:
            seen.append(line)
        if len(seen) == cap:
            break
    return "; ".join(seen)


_ACCESS_FORMS = ("resource", "owner", "reference", "signed_in", "existing")


def _declaration_problems(plan: dict, cap: int = 4) -> str:
    """What makes `plan` break the experiment schema, in plain words and at most `cap` problems, so one revision
    can fix them all (VER-043). The step contract has already checked each argument; what is left are the
    conditions between arguments, such as the fields a kind requires or the one form of an access-control plan."""
    problems = []
    for error in sorted(Draft202012Validator(PLAN_SCHEMA).iter_errors(plan), key=lambda e: list(map(str, e.path))):
        where = "/".join(map(str, error.absolute_path))
        if error.validator == "oneOf" and not where and plan.get("kind") == "access-control":
            named = [f for f in _ACCESS_FORMS if f in plan]
            text = ("an access-control plan names exactly one of " + ", ".join(_ACCESS_FORMS)
                    + (f"; this one names {', '.join(named)}" if named else "; this one names none"))
        elif error.validator == "required" and not where:
            text = f"{error.message} for this plan" + (f" (kind {plan['kind']})" if plan.get("kind") else "")
        else:
            text = (f"{where}: " if where else "") + " ".join(str(error.message).split())[:160]
        if text not in problems:
            problems.append(text)
    return "; ".join(problems[:cap])


def _resolve_variant(variants: list[dict], supplied: str) -> tuple[dict | None, str]:
    """Match `supplied` to a declared variant id, forgivingly.

    Exact id wins. Otherwise accept the one declared id that is a token-boundary prefix of `supplied`
    (declared followed by '-' or '_') — this is the case a model that pads a known id with extra
    descriptive words: 'variant-002' is accepted when the model sent 'variant-002-related-search'.
    Must be unique across variants; an ambiguous or missing match returns (None, '').
    The other direction (declared longer than supplied) stays a rejection because it is not uniquely
    recoverable: the model might have meant either of several specific variants.
    """
    for v in variants:
        if v.get("id") == supplied:
            return v, ""
    candidates = []
    for v in variants:
        did = v.get("id") or ""
        if did and (supplied.startswith(did + "-") or supplied.startswith(did + "_")):
            candidates.append(v)
    if len(candidates) == 1:
        return candidates[0], f"variant {supplied!r} accepted as {candidates[0]['id']!r}"
    return None, ""


class ToolError(Exception):
    """A tool call was rejected or malformed. Surfaced to the agent as an error
    result, never raised past the loop."""

    def __init__(self, message, *, kind="refused"):
        super().__init__(message)
        self.kind = kind


def _body_text(resp) -> str:
    text = getattr(resp, "text", None)
    if text is None:
        content = getattr(resp, "content", b"") or b""
        text = content.decode("utf-8", "replace") if isinstance(content, bytes) else str(content)
    return text


def _auth_artifact_present(body: str, pointer: str | None) -> bool:
    """VER-049: whether an authenticated artifact (a token, a non-empty identity) sits at `pointer` in the body.
    Only this boolean is kept; the value is read here and discarded, never surfaced."""
    if not pointer:
        return False
    from .experiments import pointer_value
    try:
        value = pointer_value(body, pointer)
    except (ValueError, KeyError, IndexError, TypeError):
        return False
    return value not in (None, "", [], {}, False, 0)


def _elapsed_ms(resp) -> int | None:
    """How long the answer took, from sending the request to reading the body, as httpx measures it."""
    try:
        elapsed = getattr(resp, "elapsed", None)
        return round(elapsed.total_seconds() * 1000) if elapsed is not None else None
    except (AttributeError, RuntimeError):  # httpx raises RuntimeError before the body is read
        return None


def _strings(value):
    """Every string value inside params or a JSON body; keys are not values."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _strings(v)
    elif isinstance(value, list | tuple):
        for v in value:
            yield from _strings(v)


def unmarked_controls(plan, marker: str, test_resources=()) -> list[str]:
    """VER-014: the generated controls of a write plan whose request would carry no finding marker, by control name;
    values the agent chose are never sent on a write, so they are not counted here (VER-011).
    A write carries the marker in its path or a value, and every control shares the plan's path and fixed values, so
    one of those suffices. [] for a read, a finding without a marker, or an operator-declared test resource, whose
    writes are exempt; the controller checks each request again when it is sent."""
    if not marker or plan.get("method", "GET") in SAFE_METHODS or agent_controls(plan) or any(
            r.get("method", "GET") == plan.get("method") for r in test_resources):
        return []
    if any(marker in v for v in (plan.get("path") or "", *_strings(plan.get("fixed") or {})) if isinstance(v, str)):
        return []
    # VER-088: a raw-body write carries the marker at the body template's {{marker}} placeholder (checked in
    # plan_test and substituted in AgentTools._bind_body), not in each control value.
    if plan.get("input_location") == "body" and "{{marker}}" in (plan.get("body") or {}).get("template", ""):
        return []
    return [name for name, value in control_values(plan).items()
            if not any(marker in v for v in _strings(value) if isinstance(v, str))]


def _marker_place(plan, cwe) -> str:
    """Where a write plan's generated controls can carry the finding marker (VER-014), for the refusal that asks
    for it: only what that plan's own controls are built from. The control-character probe has no template; it
    appends its breaks to the baseline, except for a NoSQL JSON input, whose breaks are operator objects."""
    if not plan.get("error_probe"):
        return "fixed field of the request, or in the template outside the placeholder"
    nosql_json = cwe == "CWE-943" and plan.get("input_location") == "json"
    return "fixed field of the request" + ("" if nosql_json else ", or in the baseline")


def template_problems(plan, marker: str, test_resources=(), cwe: str = "") -> list[str]:
    """What the controls of a templated injection plan (expression, SQL, LDAP, JavaScript predicate) cannot be
    generated from, as the generators say it, and, on a write, that neither the path, the fixed values nor any
    template carries the finding marker, which every generated control keeps (VER-011, VER-014). Told with the
    plan's other refusals, so one revision fixes them all; nothing is generated or sent here. A command-injection
    write gets its marker from the Verifier, so it is not named there."""
    from .experiments import expression_controls, js_controls, ldap_controls, sql_controls

    forms = [("expression_template", expression_controls), ("js_predicate_template", js_controls),
             ("predicate_template", ldap_controls)]
    if not plan.get("predicate_template"):
        forms.append(("sql_template", sql_controls))
    problems, templates = [], [plan[key] for key, _ in forms if plan.get(key)]
    for key, generate in forms:
        if plan.get(key):
            try:
                generate(plan)
            except ValueError as exc:
                problems.append(str(exc))
            except (KeyError, TypeError, IndexError):
                pass        # what else is missing is named by the check that needs it
    body_marked = plan.get("input_location") == "body" and "{{marker}}" in (plan.get("body") or {}).get("template", "")
    if (marker and templates and cwe != "CWE-78" and plan.get("method", "GET") not in SAFE_METHODS and not body_marked
            and not any(r.get("method", "GET") == plan.get("method") for r in test_resources)
            and not any(marker in v for v in (plan.get("path") or "", *_strings(plan.get("fixed") or {}),
                                              *_strings(templates)) if isinstance(v, str))):
        problems.append(f"on a write every control must carry the finding marker {marker} (VER-014): put it in a "
                        "fixed field of the request, or in the template outside the placeholder")
    return problems


def _decoded(value: str) -> str:
    for _ in range(3):
        plain = unquote(value)
        if plain == value:
            break
        value = plain
    return value


def _file_path(value: str) -> str | None:
    """The file path a value names, up to a NUL, or None when it does not look like one."""
    d = _decoded(value)
    if ".." in d or "\x00" in d or d.startswith(("/", "\\", "~")) or _DRIVE.match(d):
        return d.split("\x00", 1)[0].replace("\\", "/")
    return None


def _hide(value, secret: str | None):
    """`value` with every occurrence of the marker file's content replaced."""
    if not secret:
        return value
    if isinstance(value, str):
        return value.replace(secret, _HIDDEN)
    if isinstance(value, dict):
        return {k: _hide(v, secret) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [_hide(v, secret) for v in value]
    return value


_WRAPPERS = ("data", "result", "item", "record", "resource", "object")


def _created_ids(body: str, location) -> set[str]:
    """The identifiers a creating answer returns (VER-010): the id field of the answer or of its data wrapper, and
    the last path segment of a Location header. An id of a nested record, such as its owner, is not the created
    record's."""
    found: set[str] = set()
    try:
        answer = jsonlib.loads(body)
    except (ValueError, RecursionError):
        answer = None
    if isinstance(answer, dict):
        for record in (answer, *(answer.get(k) for k in _WRAPPERS)):
            for key, v in (record.items() if isinstance(record, dict) else ()):
                if (isinstance(key, str) and key.lower() == "id" and isinstance(v, int | str)
                        and not isinstance(v, bool) and 0 < len(str(v)) <= 128 and "/" not in str(v)):
                    found.add(str(v))
    if location:
        try:
            segment = unquote(urlsplit(str(location)).path.rstrip("/").rsplit("/", 1)[-1])
        except ValueError:
            segment = ""
        if 0 < len(segment) <= 128:
            found.add(segment)
    return found


class AgentTools:
    """Dispatches the agent's tool calls against a ProbeContext."""

    def __init__(self, ctx):
        self.ctx = ctx
        marker_file = (getattr(ctx, "scope", None) or {}).get("marker_file") or {}
        self._marker_content = marker_file.get("content") or None
        path = str(marker_file.get("path") or "").replace("\\", "/")
        self._marker_name = PurePosixPath(path).name or None
        self._exchanges: list[dict] = []
        self._kept = 0  # body characters this finding's proof of concept holds so far
        self._last_response = None
        self._identities = {}
        self._response_chars = 0
        self._digest_key = secrets.token_bytes(32)

    def take_response(self):
        response, self._last_response = self._last_response, None
        return response

    def derive_request(self, **args):
        """Record a supported request derived from this finding's evidence (VER-008, VER-043)."""
        from .derivation import derive, derive_for_write, finding_resource

        try:
            return derive(self.ctx, **args)
        except ValueError as exc:
            # VER-008: the own-record write named here is taken from its declaration in the source, whatever step was
            # cited. Not a request on the finding's own resource: the right step makes that a request a plan may
            # use, which an own-record write is not; an access-control plan uses no creating request.
            try:
                request = None if (self.ctx.plan.cls != "access-control"
                                   and finding_resource(self.ctx, args["path"])) else derive_for_write(
                    self.ctx, method=args["method"], path=args["path"], inputs=args["inputs"])
            except ValueError:
                request = None
            if request is None:
                raise ToolError(str(exc)) from exc
            return {"accepted": True, "request": request}

    def plan_test(self, **plan) -> dict:
        # The variant schema (verification-context) and the derivation code both say "query" for a URL query
        # parameter; the plan schema (and the scope's injection_inputs) say "params". Accept the model's "query"
        # at this boundary and normalise to "params" so the one vocabulary mismatch between schemas does not
        # kill a run.
        if plan.get("input_location") == "query":
            plan = {**plan, "input_location": "params"}
        if isinstance(plan.get("fixed"), dict) and "query" in plan["fixed"] and "params" not in plan["fixed"]:
            plan = {**plan, "fixed": {("params" if k == "query" else k): v for k, v in plan["fixed"].items()}}
        # VER-086: one spelling for an argument of a GraphQL operation, whichever the agent used.
        plan = graphql.canonical("plan_test", plan, (getattr(self.ctx, "marker", None) or ("",))[0]
                                 if plan.get("method") == "POST" else "")
        if not Draft202012Validator(PLAN_SCHEMA).is_valid(plan):
            raise ToolError("invalid experiment declaration: " + _declaration_problems(plan))
        # VER-011: up to three candidate templates; the first is checked and run now, the others only when its
        # controls show that it did not form a valid statement, a server error or an engine error in an answer
        # (next_candidate). A returned-marker plan's candidates are its column counts. A write runs only the first:
        # no write is ever sent for a template the agent has not looked at in the result of its own controls.
        candidates = []
        for key in ("sql_template", "expression_template", "js_predicate_template"):
            if isinstance(plan.get(key), list):
                candidates += [(key, template) for template in plan[key][1:]]
                plan = {**plan, key: plan[key][0]}
        marker = plan.get("sql_marker")
        if isinstance(marker, dict) and isinstance(marker.get("columns"), list):
            candidates += [("sql_marker", {**marker, "columns": count}) for count in marker["columns"][1:]]
            plan = {**plan, "sql_marker": {**marker, "columns": marker["columns"][0]}}
        declared = plan
        # A strategy is optional (VER-043). When one is given, an observed prerequisite needs recorded responses
        # of this finding; one without them counts as assumed, which grants nothing (only a missing one matters,
        # proof.py), so the plan need not be declared again.
        responses = getattr(self.ctx, "responses", {})
        assumed = []
        if plan.get("strategy"):
            prerequisites = []
            for i, prerequisite in enumerate(plan["strategy"]["prerequisites"], 1):
                steps = prerequisite.get("steps", [])
                if prerequisite["status"] == "observed" and (not steps or any(n not in responses for n in steps)):
                    prerequisite = {**prerequisite, "status": "assumed"}
                    assumed.append(str(i))
                prerequisites.append(prerequisite)
            plan = {**plan, "strategy": {**plan["strategy"], "prerequisites": prerequisites}}
        # VER-052: when the operator can be asked, the plan is checked as in intrusive mode; what only intrusive
        # mode allows is collected, and the operator is asked once every other check has passed. A write the
        # finding names before the run is not asked about: --allow-intrusive decided it at the start.
        asking = ((self.ctx.safe or self.ctx.read_only) and self._ask_writes() is not None
                  and not self._foreseen_write(plan.get("method", "GET"), plan.get("path", "")))
        safe_mode = (self.ctx.safe or self.ctx.read_only) and not asking
        needs_writes: list[str] = []
        # Name every declaration problem at once, so one revision can fix them all.
        problems = []
        variants = getattr(self.ctx.plan, "verification_context", {}).get("variants", [])
        if len(variants) == 1 and not plan.get("variant"):
            # A probe tests one variant (planning.expand_variants), so a plan that names none means that one; the
            # checks below hold it to that variant's request as if the agent had named it.
            plan = {**plan, "variant": variants[0]["id"]}
        if variants and not plan.get("variant"):
            problems.append("select an evidenced finding variant for this plan; variants: "
                            + _variant_catalog(variants))
        if plan.get("variant") and not variants:
            problems.append("this finding has no variants; omit variant")
        if plan["kind"] in ("boolean", "timing"):
            is_write = plan.get("method", "GET") not in SAFE_METHODS
            if is_write and safe_mode:
                # VER-011 + VER-030: writes repeat only in intrusive mode; the agent sends each control itself.
                problems.append("an experiment sends every control twice; a write needs --allow-intrusive")
            elif is_write and asking:
                needs_writes.append(f"{plan.get('method')} {plan.get('path')}, each control twice")
        if problem := observation_problem(plan):
            problems.append(problem)
        if problem := graphql.plan_problem(plan):
            problems.append(problem)
        if plan.get("observe_path") is not None and (problem := self._observing_problem(plan)):
            problems.append(problem)
        if plan.get("fixed") and not (plan["kind"] == "access-control" and (
                plan.get("signed_in") or (plan.get("records") or plan.get("owner")) and graphql.plan_document(plan))):
            # A comparison without credentials (VER-057) takes its query inputs from fixed, and one of a record named
            # by a GraphQL argument (VER-086) its operation; checked below.
            cwe = getattr(self.ctx.plan, "cwe", "")
            if cwe == "CWE-78":
                # Command probes send nothing but the harmless arithmetic controls (_check_steering).
                problems.append("command injection probes carry no other values, so fixed is not available")
            elif not generates_controls(plan) and plan["kind"] not in ("boolean", "timing"):
                problems.append("fixed applies to generated injection controls, to the comparison without "
                                "credentials (signed_in) and, for a record named by a GraphQL argument, to owner or "
                                "to existing with records; "
                                + ("declare existing together with records, the value of the argument for each "
                                   "normal account" if plan.get("existing") and graphql.plan_document(plan)
                                   else "omit it here"))
            elif not generates_controls(plan):
                # VER-043: name the declarations that take fixed and what they keep, so the next plan is accepted.
                forms = fixed_forms(cwe, plan.get("input_location"))
                problems.append(
                    "fixed gives the request's other inputs to controls the Verifier generates; controls you choose "
                    "carry none and support only a negative verdict. "
                    + (f"Declare a boolean plan with {' or '.join(forms)} and fixed instead of your own controls, and "
                       "keep the baseline and the observation (error_probe needs no observation)" if forms else
                       "This finding's CWE has no generated controls through this input; omit fixed"))
            elif plan.get("input_name") in (plan["fixed"].get(plan.get("input_location")) or {}):
                problems.append("fixed must not set the injected input; the generated controls supply it")
        templated = self.template_problems(plan)
        if problems or any("finding marker" not in p for p in templated):
            # With another refusal, the template's and the marker's are named too; alone, the marker is named after
            # the controls are generated, with the controls that lack it.
            raise ToolError("; ".join(dict.fromkeys(problems + templated)))
        from .experiments import (
            callback_controls,
            error_controls,
            expression_controls,
            js_controls,
            ldap_controls,
            marker_controls,
            name_controls,
            operator_controls,
            sql_controls,
        )

        if any(
            plan.get(k) for k in ("expression_template", "sql_template", "predicate_template", "operator_challenge",
                                  "js_predicate_template", "sql_marker", "error_probe", "name_template")
        ):
            # VER-011: an operator-declared injection_inputs entry pins the input for this finding; without one,
            # the agent chooses it from an assessed or independently derived request.
            pinned = [r for r in self.ctx.scope.get("injection_inputs", [])
                      if r["finding_id"] == self.ctx.plan.id]
            if pinned and not any(
                r["path"] == plan["path"]
                and r["input_location"] == plan.get("input_location")
                and r["input_name"] == plan.get("input_name")
                and r["semantics"] == "literal"
                for r in pinned
            ):
                raise ToolError("the plan's input does not match a declared injection_inputs entry for this finding")
        if plan.get("operator_challenge"):
            # VER-011: a JSON field, or a query parameter the controls reach in bracket notation (q[$in][]=…).
            if (self.ctx.plan.cwe != "CWE-943" or plan.get("input_location") not in ("json", "params")
                    or plan["kind"] != "boolean"):
                raise ToolError("NoSQL operator challenges need a JSON field or query parameter in a boolean "
                                "experiment for CWE-943")
            plan = operator_controls(plan)
        if plan.get("js_predicate_template"):
            # VER-011: a NoSQL input spliced into a server-side JavaScript predicate such as $where.
            others = [k for k in ("sql_template", "expression_template", "predicate_template", "operator_challenge",
                                  "sql_marker", "error_probe", "oob_template") if plan.get(k)]
            if self.ctx.plan.cwe != "CWE-943" or plan["kind"] != "boolean" or others:
                raise ToolError("JavaScript predicate controls need a boolean experiment for CWE-943 and no other "
                                "control form in the same plan")
            try:
                plan = js_controls(plan)
            except ValueError as exc:
                raise ToolError(str(exc)) from exc
        if plan.get("predicate_template"):
            if self.ctx.plan.cwe != "CWE-90" or plan["kind"] != "boolean":
                raise ToolError("LDAP predicate controls need a boolean experiment for CWE-90")
            try:
                plan = ldap_controls(plan)
            except ValueError as exc:
                raise ToolError(str(exc)) from exc
        if plan.get("expression_template"):
            if self.ctx.plan.cwe == "CWE-78":
                baseline = plan.get("baseline")
                if not isinstance(baseline, str) or not re.fullmatch(r"[A-Za-z0-9_. -]{1,100}", baseline):
                    raise ToolError("command proof uses only a plain baseline: up to 100 letters, digits, spaces, '_', "
                                    "'.' or '-'")
                # echo, not printf: its output carries no percent sign, so the proof works through a path segment
                # too, where the scope gate refuses an encoded '%' (VER-044). The arithmetic result is matched as a
                # whole number in the answer (number_in), so the trailing newline echo adds does not matter.
                expected = baseline + "; echo $(({{expression}}))"
                if plan["expression_template"] != expected:
                    # VER-011: the one accepted form, spelled out with the agent's own baseline so it can be copied.
                    raise ToolError("command proof uses only the plain baseline followed by harmless echo "
                                    f"arithmetic: set expression_template to exactly {jsonlib.dumps(expected)}")
            if (self.ctx.plan.cwe not in ("CWE-78", "CWE-94", "CWE-95", "CWE-1336", "CWE-643")
                    or plan["kind"] != "boolean"):
                raise ToolError("expression challenges need a command, code-evaluation, template or XPath "
                                f"injection finding declared as kind \"boolean\"; this finding is "
                                f"{getattr(self.ctx.plan, 'cwe', None) or '(no CWE)'} and the plan's kind is "
                                f"{plan.get('kind')!r}")
            try:
                plan = expression_controls(plan)
            except ValueError as exc:
                raise ToolError(str(exc)) from exc
            if self.ctx.plan.cwe == "CWE-78" and plan.get("method", "GET") not in SAFE_METHODS:
                # VER-014: a command-injection write carries no fixed inputs, so its controls would reach the
                # target with no finding marker and the guard would refuse every one. Append the marker as a
                # trailing shell comment: inert to the arithmetic proof, enough to attribute the request.
                marker = "".join(self.ctx.marker or ())
                if marker:
                    plan = {**plan, **{k: f"{plan[k]} #{marker}" for k in _COMMAND_GROUPS if k in plan}}
        if plan.get("sql_template") and not plan.get("predicate_template"):
            if plan["kind"] != "boolean" or getattr(self.ctx.plan, "cwe", "") != "CWE-89":
                raise ToolError("SQL challenges apply only to boolean SQL injection experiments")
            try:
                plan = sql_controls(plan)
            except ValueError as exc:
                raise ToolError(str(exc)) from exc
        if plan.get("sql_marker"):
            # VER-053: the returned-marker form, a SQL read primitive proven with the Verifier's own constant.
            if plan["kind"] != "boolean" or getattr(self.ctx.plan, "cwe", "") != "CWE-89":
                raise ToolError("a returned-marker proof applies only to boolean SQL injection experiments (CWE-89)")
            try:
                plan = marker_controls(plan)
            except ValueError as exc:
                raise ToolError(str(exc)) from exc
        if plan.get("error_probe"):
            # VER-053: the engine-error form covers SQL, XPath, NoSQL, template and code-evaluation injection;
            # LDAP keeps its result-set contrast and command execution stays out of scope.
            cwe = getattr(self.ctx.plan, "cwe", "")
            if plan["kind"] != "boolean" or cwe not in ENGINE_ERROR_CWES:
                raise ToolError("the engine-error proof applies to boolean SQL, XPath, NoSQL, template or "
                                "code-evaluation injection (" + ", ".join(ENGINE_ERROR_CWES) + ")")
            # VER-053: a NoSQL value spliced into a server-side JavaScript predicate ($where) arrives as a string or
            # path segment and breaks on a string quote, like the other classes; only a JSON input breaks the
            # operator structure and carries no baseline.
            nosql_json = cwe == "CWE-943" and plan.get("input_location") == "json"
            part = (getattr(self.ctx, "marker", None) or ("",))[0]
            base = "" if plan.get("baseline") is None else plan["baseline"]
            if (not nosql_json and isinstance(base, str) and unmarked_controls(
                    {**plan, "error_set": [{"name": "", "break": base, "balance": base}]}, part,
                    [r for r in self.ctx.scope.get("test_resources", []) if r.get("finding_id") == self.ctx.plan.id])):
                # VER-054, VER-014: the probe has no template, so on a write its controls carry the finding marker
                # only from the path, a fixed value or the baseline. Where none does and the baseline is text, the
                # Verifier puts the marker before it, as the refusal used to ask of the agent; text before a break
                # stays literal data for the interpreter.
                plan = {**plan, "baseline": part + base}
            if not nosql_json and not isinstance(plan.get("baseline"), str | int | float):
                raise ToolError("the engine-error proof needs a baseline value to append the break metacharacter to")
            try:
                plan = error_controls(plan, cwe, marker="".join(self.ctx.marker or ()))
            except ValueError as exc:
                raise ToolError(str(exc)) from exc
        if plan.get("name_template"):
            # VER-066: the name test of code evaluation, alone in its plan; it shows the weakness without an exploit.
            others = [k for k in ("sql_template", "expression_template", "predicate_template", "operator_challenge",
                                  "js_predicate_template", "sql_marker", "error_probe", "oob_template", "auth_artifact")
                      if plan.get(k)]
            if (plan["kind"] != "boolean" or getattr(self.ctx.plan, "cwe", "") not in ("CWE-94", "CWE-95")
                    or others):
                raise ToolError("the name test applies to a boolean code-evaluation experiment (CWE-94, CWE-95) "
                                "with no other control form in the same plan")
            language = finding_language(getattr(self.ctx.plan, "instance", None))
            if language is None:
                raise ToolError("the name test needs the finding's language from its source file: JavaScript or "
                                "TypeScript, Python, Ruby or PHP")
            try:
                plan = name_controls(plan, language)
            except ValueError as exc:
                raise ToolError(str(exc)) from exc
        if plan.get("oob_template"):
            # VER-048: an out-of-band proof is the standard-run form only for blind code-evaluation and template
            # injection, where no response-side proof exists. SQL, NoSQL and XPath keep their cheaper response-side
            # forms, and command execution as the carrier stays out of scope, so none of those are accepted here.
            if getattr(self.ctx.plan, "cwe", "") not in ("CWE-94", "CWE-95", "CWE-1336") or plan["kind"] != "boolean":
                raise ToolError("out-of-band proofs need a code-evaluation or template injection finding "
                                "declared as kind \"boolean\"")
            if self.ctx.listener is None:
                raise ToolError("this run has no callback listener for an out-of-band proof")
            if plan.get("method", "GET") not in SAFE_METHODS and safe_mode:
                raise ToolError("an out-of-band proof on a write needs --allow-intrusive")
            if plan.get("method", "GET") not in SAFE_METHODS and asking:
                needs_writes.append(f"{plan.get('method')} {plan.get('path')}, an out-of-band proof")
            try:
                plan = callback_controls(plan, self.ctx.listener, self.ctx.marker)
            except ValueError as exc:
                raise ToolError(str(exc)) from exc
        if plan.get("auth_artifact"):
            from .auth_followup import declaration

            if declaration(self.ctx, plan["path"]) is None or self.ctx.sessions is None:
                # VER-054: without a declared resource, the probe that needs none is named while it has not run.
                reminder = probe_first(getattr(self.ctx.plan, "cwe", ""), plan,
                                       getattr(self.ctx, "accepted_plans", None))
                raise ToolError("login-bypass proof needs an operator-declared auth_checks protected resource"
                                + (f"; {reminder}" if reminder else ""))
        if plan.get("auth_artifact") and not (plan.get("sql_template") or plan.get("operator_challenge")):
            # VER-049: generated SQL/NoSQL controls obtain artifacts; a declared protected read tests their use.
            raise ToolError("an auth-artifact proof needs a boolean SQL or NoSQL challenge "
                            "(sql_template for CWE-89 or operator_challenge for CWE-943)")
        if plan.get("error_set") or plan.get("name_set"):
            # VER-053, VER-066: the engine-error sweep's and the name test's controls are their own sets, not the
            # five fixed groups.
            values = list(control_values(plan).values())
            if len({token(v) for v in values}) != len(values):
                raise ToolError("control values must be distinct")
        else:
            groups = [plan[k] for k in ("baseline", "positive", "negative") if k in plan]
            if plan["kind"] == "boolean" and not all(k in plan for k in ("positive", "negative")):
                raise ToolError("boolean experiments need sql_template or explicit positive and negative controls")
            if len({token(v) for v in groups}) != len(groups):
                raise ToolError("control values must be distinct")
        if plan["kind"] == "timing" and "negative" in plan:
            raise ToolError("timing uses baseline and positive only")
        if plan.get("input_location") == "form" and plan.get("method", "GET") in SAFE_METHODS:
            raise ToolError("form experiments need a body-capable write method and intrusive authorization")
        if plan.get("input_location") == "path":
            from .path_inputs import validate_path_input

            validate_path_input(plan["path"], plan.get("input_name") or "")
        if plan.get("input_location") == "body":
            # VER-088: the raw body is a template with one {{input}} placeholder for the control; on a write it also
            # carries the finding marker at one {{marker}} placeholder, so the request stays attributable (VER-014).
            body = plan.get("body")
            if not isinstance(body, dict) or (body.get("template") or "").count("{{input}}") != 1:
                raise ToolError("a raw-body experiment needs body.template with exactly one {{input}} placeholder "
                                "and a content_type (VER-088)")
            if plan.get("method", "GET") not in SAFE_METHODS and body["template"].count("{{marker}}") != 1:
                raise ToolError("a raw-body write must carry the finding marker: put one {{marker}} placeholder in "
                                "body.template (VER-088, VER-014)")
            if plan.get("fixed"):
                raise ToolError("a raw-body experiment's request is its template, so fixed is not available (VER-088)")
        variant_note = ""
        if plan.get("variant"):
            from .derivation import covers

            variant, variant_note = _resolve_variant(variants, plan["variant"])
            if variant is None:
                # Second chance: the plan's method and path already carry the intent. If exactly one declared
                # variant uses the same request, take it — the id was only an advisory label.
                pm, pp = plan.get("method", "GET"), plan.get("path", "")
                by_route = [v for v in variants
                            if ((v.get("request") or {}).get("method") == pm
                                and planned_route((v.get("request") or {}).get("path") or "", pp))]
                if len(by_route) == 1:
                    variant = by_route[0]
                    variant_note = (f"variant {plan['variant']!r} accepted as {variant['id']!r} "
                                     "by matching method and path")
                else:
                    raise ToolError(f"unknown finding variant {plan['variant']!r}; variants: "
                                    + _variant_catalog(variants))
            # The canonical id goes into the stored experiment, so later checks and the next_action
            # context use it unambiguously.
            plan = {**plan, "variant": variant["id"]}
            derived = covers(self.ctx, plan)
            vreq = variant["request"]
            # VER-010: an access-control write proof reads with GET and sends the variant's write as its change, so
            # a variant that names the write is met by the change. The schema allows only POST, PUT and PATCH there,
            # and the controller still checks it is a write this finding names and who may send it.
            change = plan.get("change") if plan["kind"] == "access-control" else None
            as_change = bool(change) and vreq["method"] == change["method"] and planned_route(vreq["path"],
                                                                                              change["path"])
            hint = ("; for an access-control write proof read with GET and name this request as change"
                    if plan["kind"] == "access-control" and vreq["method"] not in SAFE_METHODS else "")
            if not derived and not as_change and vreq["method"] != plan.get("method", "GET"):
                raise ToolError(f"the method does not match the finding variant; variant {variant['id']!r} uses "
                                f"{vreq['method']} {vreq.get('path', '')}{hint}")
            # planned_route, as the controller and the proof check use: a `#` route is part of the variant's route,
            # so a plan on /#/profile does not pass for a variant on /#/search.
            if not derived and not as_change and not planned_route(vreq["path"], plan["path"]):
                raise ToolError(f"the path does not match the finding variant; variant {variant['id']!r} uses "
                                f"{vreq['method']} {vreq.get('path', '')}{hint}")
            inputs = vreq.get("inputs", [])
            location = {"params": "query"}.get(plan.get("input_location"), plan.get("input_location"))
            if (
                plan.get("kind") in ("boolean", "timing")
                and not derived
                and inputs
                and not any(i["location"] == location and graphql.fills(i["name"], plan["input_name"]) for i in inputs)
            ):
                raise ToolError(f"the input does not match the finding variant; variant {variant['id']!r} declares "
                                + ", ".join(f"{i['location']}:{i['name']}" for i in inputs[:6]))
            # VER-052: the write a variant declares was known before the run, so --allow-intrusive decides it and
            # the operator is not asked; only a write the agent comes upon while testing is.
            missing = missing_capabilities(
                variant, safe=self.ctx.safe or self.ctx.read_only, browser=self.ctx.browser is not None,
                identities=bool(getattr(self.ctx, "identities", None)),
            )
            if missing and not derived:
                raise ToolError("this variant needs unavailable capabilities: " + ", ".join(missing))
            # VER-011: the generated controls are sent as they are, so they must carry every input the variant
            # declares; the request's other inputs come from fixed, a path input from the plan's path.
            if generates_controls(plan) and not derived and inputs:
                given = {("query" if loc == "params" else loc, name)
                         for loc, values in (plan.get("fixed") or {}).items() for name in values}
                given.add((location, plan["input_name"]))
                given |= {("path", name) for name in path_values(vreq["path"], plan["path"])}
                absent = [i for i in inputs
                          if not any(loc == i["location"] and graphql.fills(i["name"], n) for loc, n in given)]
                if absent:
                    first = absent[0]
                    example = jsonlib.dumps({"params" if first["location"] == "query" else first["location"]:
                                             {first["name"]: "..."}})
                    raise ToolError("every generated control must carry the inputs the variant declares; give "
                                    + ", ".join(f"{i['location']}:{i['name']}" for i in absent)
                                    + f" a value in fixed, e.g. fixed: {example}")
        marker = None
        if plan["kind"] == "access-control" and not plan.get("resource"):
            # VER-052: the resource an account creates, and the change to it, are known before the run as the
            # intrusive-mode proof of VER-010, so --allow-intrusive decides them and the operator is not asked; a
            # yes for an earlier write of this finding has already made it intrusive.
            methods = access_methods(self.ctx.plan.id, getattr(self.ctx.plan, "cwe", None), self.ctx.scope,
                                     self.ctx.identities, writes=not (self.ctx.safe or self.ctx.read_only))
            if "resource" in methods:
                raise ToolError("the operator-declared test resource takes precedence; plan with its resource id")
            if graphql.post_read(plan) and (plan.get("signed_in") or plan.get("records") or plan.get("owner")):
                # VER-086: many targets answer a GraphQL query only as POST; it stays a write for safe mode.
                if self.ctx.safe or self.ctx.read_only:
                    raise ToolError("a GraphQL query sent as POST counts as a write and needs --allow-intrusive "
                                    "(VER-030, VER-086); the same query as GET, in fixed.params, does not")
                if plan.get("signed_in") and self._privileged(plan["signed_in"]):
                    raise ToolError("a privileged account sends no POST (VER-041); set signed_in to a normal account")
            elif plan.get("method", "GET") != "GET":
                raise ToolError("the resource or function is read with GET, or a GraphQL query with POST under "
                                "owner, signed_in or records; a write the finding names goes into change, sent by "
                                "another account to what the owner created")
            if plan.get("owner"):
                if "owner" not in methods:
                    raise ToolError("creating a resource needs two normal accounts and --allow-intrusive (VER-010)")
                if plan["owner"] not in normal_roles(self.ctx.identities):
                    raise ToolError("the owner must be a normal account; a privileged account only reads (VER-041)")
                marker = "".join(self.ctx.marker)
                if graphql.plan_document(plan):
                    # VER-086: the agent reads what the owner created with this operation, as each identity.
                    if plan.get("change"):
                        raise ToolError("no write proof covers a record read with a GraphQL operation; declare owner "
                                        "without change, which compares who can read the record")
                    if graphql.is_variable(plan.get("input_name")) and (problem := graphql.argument_problem(plan)):
                        raise ToolError(problem)
                if plan.get("change"):
                    named = plan["change"].get("id_field")
                    if not record_segments(plan["change"]["path"]):
                        if not named:
                            # VER-010: say what the write proof covers, so one revision settles it.
                            raise ToolError("change is the finding's write that changes a record by its identifier: "
                                            "in the path, such as PUT /items/:id, or, where the path names no "
                                            "record, in a body field given as change.id_field; no write proof "
                                            "covers a write that names no single record")
                    elif named:
                        raise ToolError("change.id_field is for a change whose path names no record; this one "
                                        "names the record in its path")
                    # The Verifier's, like the first; its marker part keeps the change attributable (VER-014).
                    second = marker
                    while second == marker:
                        second = self.ctx.marker[0] + secrets.token_hex(4)
                    plan = {**plan, "second_marker": second}
            elif plan.get("existing"):
                # VER-067: a record the account already has; the plan only reads.
                if "existing" not in methods:
                    raise ToolError("comparing a record an account already has needs two normal accounts (VER-067)")
                if plan["existing"] not in normal_roles(self.ctx.identities):
                    raise ToolError("existing must be a normal account; a privileged account only reads (VER-041)")
                if plan.get("records") is not None:
                    # VER-078: with every account's record named, the Verifier sends the comparison's reads.
                    records, normal = plan["records"], normal_roles(self.ctx.identities)
                    if plan["existing"] not in records or any(role not in normal for role in records):
                        raise ToolError("records names the record of existing and of each other normal account, "
                                        "by role")
                    if graphql.is_variable(plan.get("input_name")):
                        # VER-086: the records are values of one argument of the operation in fixed.
                        if problem := graphql.argument_problem(plan):
                            raise ToolError(problem)
                        if len({str(v) for v in records.values()}) != len(records):
                            raise ToolError("each account's record is a different value of the argument")
                    elif len(set(records.values())) != len(records) or any(
                            not isinstance(p, str) or not p.startswith("/") or "?" in p or "#" in p
                            or not planned_route(plan["path"], p)
                            or any(_PLACEHOLDER.fullmatch(s) for s in p.split("/")) for p in records.values()):
                        raise ToolError("each record is one concrete path of the planned route, a different one "
                                        "per account, such as /api/items/7")
                    listed = plan.get("list_path")
                    if listed is not None and (not listed.startswith("/") or "#" in listed
                                               or listed in records.values()
                                               or any(_PLACEHOLDER.fullmatch(s)
                                                      for s in urlsplit(listed).path.split("/"))):
                        # VER-087: the Verifier sends it as each account and without credentials.
                        raise ToolError("list_path is one concrete GET path that lists an account's own records, "
                                        "such as /api/my/items, not a record itself")
            elif plan.get("signed_in"):
                # VER-057: the Verifier sends the comparison itself once the plan is accepted.
                if "signed_in" not in methods:
                    raise ToolError("a comparison without credentials needs an account of this run and a finding "
                                    "other than an IDOR (VER-057)")
                if plan["signed_in"] not in {i.get("role") for i in self.ctx.identities or []}:
                    raise ToolError("signed_in must be an account of this run")
                path = plan["path"]
                if (not path.startswith("/") or "?" in path or "#" in path
                        or any(_PLACEHOLDER.fullmatch(s) for s in path.split("/"))):
                    raise ToolError("the comparison sends one concrete GET: give path as /a/b with every placeholder "
                                    "filled in, and query inputs in fixed.params")
                if any(k != ("json" if graphql.post_read(plan) else "params") for k in plan.get("fixed") or {}):
                    raise ToolError("the comparison is a GET; fixed may give params only, or json for a GraphQL "
                                    "query sent as POST")
                part = (getattr(self.ctx, "marker", None) or ("",))[0] or "verifier-"
                plan = {**plan, "control_path": comparison_path(path, part + secrets.token_hex(4))}
            else:
                if getattr(self.ctx.plan, "cwe", None) in EXPOSURE_CWES:
                    raise ToolError("missing authentication and exposure are proven with signed_in, the comparison "
                                    "without credentials (VER-057), or a configured test_resource")
                if "reference" not in methods and getattr(self.ctx.plan, "cwe", None) in RECORD_CWES:
                    raise ToolError("an IDOR concerns another account's record, which a privileged comparison cannot "
                                    "show; it needs a test_resource, two normal accounts with --allow-intrusive "
                                    "(VER-010), or a record one of two normal accounts already has (existing, "
                                    "VER-067)")
                if "reference" not in methods:
                    raise ToolError("a privileged comparison needs a privileged and a normal account (VER-041)")
                if plan["reference"] not in privileged_roles(self.ctx.identities):
                    raise ToolError("the reference must be a privileged account")
            forms, path = compare_forms(methods), plan["path"]
            if (forms and not plan.get("owner") and not plan.get("records") and path.startswith("/")
                    and plan.get("method", "GET") == "GET"
                    and "?" not in path and "#" not in path
                    and not any(_PLACEHOLDER.fullmatch(s) for s in path.split("/"))):
                # VER-078: a function's read on one concrete path, whichever comparison the plan named. The
                # Verifier sends it as each identity and the answers decide between the comparisons; an existing
                # record on a concrete path has no second record to contrast and could never hold.
                part = (getattr(self.ctx, "marker", None) or ("",))[0] or "verifier-"
                plan = {**{k: v for k, v in plan.items() if k not in ("signed_in", "reference", "existing")},
                        "compare": forms,
                        "control_path": plan.get("control_path") or comparison_path(path, part + secrets.token_hex(4))}
        elif plan["kind"] == "access-control":
            resource = next(
                (
                    r
                    for r in self.ctx.scope.get("test_resources", [])
                    if r["id"] == plan.get("resource") and r["finding_id"] == self.ctx.plan.id
                ),
                None,
            )
            if (
                resource is None
                or resource["path"] != plan["path"]
                or resource.get("method", "GET") != plan.get("method", "GET")
            ):
                raise ToolError("the plan needs a matching operator-supplied test resource")
            if resource.get("anonymous_only"):
                if (self.ctx.plan.cwe not in EXPOSURE_CWES or resource.get("method", "GET") != "GET"
                        or not resource.get("restriction") or not resource.get("source")
                        or resource["denied_roles"] != ["anonymous"]):
                    raise ToolError("anonymous-only proof needs a declared exposure restriction and GET resource")
                plan = {**plan, "exposure": True,
                        "control_path": comparison_path(plan["path"], "vrf" + secrets.token_hex(8))}
        # VER-054: on an input the engine-error form covers, the probe is the first experiment; nothing was sent or
        # asked of the operator for the refused plan.
        gate = probe_first(getattr(self.ctx.plan, "cwe", ""), plan, getattr(self.ctx, "accepted_plans", None))
        part = (getattr(self.ctx, "marker", None) or ("",))[0]
        resources = [r for r in self.ctx.scope.get("test_resources", []) if r.get("finding_id") == self.ctx.plan.id]
        unmarked = unmarked_controls(plan, part, resources)
        if unmarked == ["baseline"] and isinstance(plan.get("baseline"), str):
            # VER-014: every control built from the template carries the marker and only the plain baseline does
            # not; the Verifier puts the marker before it instead of refusing the plan for it.
            plan, unmarked = {**plan, "baseline": part + plan["baseline"]}, []
        if unmarked:
            # VER-014: every control would be refused when sent; say so before the plan is accepted, together with
            # the probe reminder where both apply, so one revision settles both.
            gate = ((f"{gate}; also, " if gate else "") + f"on a write every control must carry the finding marker "
                    f"{part} (VER-014), and the generated controls {', '.join(unmarked[:4])} would not: put it in a "
                    + _marker_place(plan, getattr(self.ctx.plan, "cwe", "")))
        if gate:
            raise ToolError(gate)
        if needs_writes and not self._may_write(needs_writes, plan.get("owner") or plan.get("role") or ""):
            next_step = refused_write(self.ctx, plan.get("method", "GET"), urlsplit(plan.get("path") or "/").path)
            raise ToolError("this plan needs write requests, which safe mode does not send, and the operator did not "
                            "allow them for this finding (VER-030, VER-052): " + "; ".join(needs_writes)
                            + f"; {next_step}")
        login_observations = None
        if plan["kind"] == "session":
            check = next((r for r in self.ctx.scope.get("session_checks", [])
                          if r["finding_id"] == self.ctx.plan.id and r["id"] == plan.get("resource")), None)
            if check and check.get("source") == "login":
                from ..auth.sessions import AuthError

                if not self.ctx.sessions:
                    raise ToolError("login cookie observations need configured sessions")
                try:
                    login_observations = self.ctx.sessions.observe_login(check["role"])
                except AuthError as exc:
                    raise ToolError("configured login cookie observation unavailable") from exc
                login_observations = [o for o in login_observations if o["path"] == check["path"]
                                      and same_origin(o["origin"], self.ctx.target_base)]
                plan = {**plan, "login_observation": True}
        self._experiment = plan
        notes = []
        if candidates and plan.get("method", "GET") not in SAFE_METHODS:
            notes.append("send_controls uses the first template; revise the plan to try another")
            candidates = []
        self._candidates = [(key, template, declared) for key, template in candidates]
        if assumed:
            notes.append(f"prerequisite {', '.join(assumed)} counts as assumed: observed needs http_request steps "
                         "of this finding with a recorded response")
        if variant_note:
            notes.append(variant_note)
        for request in getattr(self.ctx, "derived_requests", []):
            # VER-008: the plan shows where a write the Verifier derived for it came from.
            if (request.get("for_plan") and not request.get("shown") and request["method"] == plan.get("method")
                    and planned_route(request["path"], plan["path"])):
                notes.append(f"{request['method']} {request['path']} derived by the Verifier: {request['reason']}")
                request["shown"] = True
        if needs_writes:
            notes.append("the operator allowed write requests for this finding (VER-052); every write carries the "
                         "finding's marker and creates, never changes what may belong to someone else (VER-014)")
        return {
            "accepted": True,
            **({"login_observations": login_observations} if login_observations is not None else {}),
            "kind": plan["kind"],
            "experiment": plan,
            **({"marker": marker} if marker else {}),
            **({"second_marker": plan["second_marker"]} if plan.get("second_marker") else {}),
            **({"note": "; ".join(notes)} if notes else {}),
        }

    def template_problems(self, plan) -> list[str]:
        """template_problems for this finding's marker, test resources and CWE."""
        part = (getattr(self.ctx, "marker", None) or ("",))[0]
        resources = [r for r in self.ctx.scope.get("test_resources", []) if r.get("finding_id") == self.ctx.plan.id]
        return template_problems(plan, part, resources, getattr(self.ctx.plan, "cwe", "") or "")

    def _observing_problem(self, plan) -> str | None:
        """VER-011: why a plan's observing GET is not one the Verifier may send after each control, or None. It
        reads what the write's input left, so it belongs to a boolean injection experiment on a write whose
        controls the Verifier generates, and it is one concrete GET path within the scope on the target origin."""
        reader = plan["observe_path"]
        if (self.ctx.plan.cls != "injection" or plan["kind"] != "boolean"
                or plan.get("method", "GET") in SAFE_METHODS or plan.get("auth_artifact") or plan.get("oob_template")
                or not generates_controls(plan)):
            return ("observe_path names the GET that shows what a write's input left; it applies to a boolean "
                    "injection experiment on a write (POST, PUT, PATCH) whose controls the Verifier generates, "
                    "without auth_artifact or oob_template")
        if "?" in reader or "#" in reader or any(_PLACEHOLDER.fullmatch(s) for s in reader.split("/")):
            return "observe_path is one concrete GET path, such as /profile, without query, fragment or placeholder"
        url = self.ctx.target_base.rstrip("/") + "/" + reader.lstrip("/")
        decision = self.ctx.guard.authorize(url, "target")
        if not decision.allowed:
            return f"observe_path is out of scope: {decision.reason}"
        if not same_origin(url, self.ctx.target_base):
            return "observe_path must stay on the target origin"
        return None

    def next_candidate(self):
        """The next candidate template of the accepted plan, declared and checked like the first (VER-011), as
        (the declaration, the plan_test result); None when there is none left. A candidate the checks refuse is
        skipped."""
        while getattr(self, "_candidates", None):
            key, template, declared = self._candidates.pop(0)
            remaining = self._candidates
            args = {**declared, key: template}
            try:
                result = self.plan_test(**args)
            except ToolError:
                self._candidates = remaining
                continue
            self._candidates = remaining
            return args, result
        return None

    def experiment_requests(self, *, role=None, write=False):
        """The accepted challenge's generated controls as requests, or a read plan's own controls (VER-011). A read
        plan's controls run when the
        plan is accepted (`write` False); a write plan's only when the agent asks with send_controls in intrusive
        mode (`write` True), and only once per plan. Each control is sent twice, an auth-artifact control once,
        because that proof needs no repetition (VER-049). Without a `role` the controls carry the identity the plan
        names, as on acceptance."""
        plan = getattr(self, "_experiment", {})
        if plan.get("exposure"):
            if write:
                raise ToolError("the exposure comparison already ran")
            resource = next(r for r in self.ctx.scope["test_resources"] if r["id"] == plan["resource"])
            base = {"method": "GET", "comparison": True, "params": resource.get("params", {})}
            return [{**base, "path": plan["path"]}, {**base, "path": plan["path"]},
                    {**base, "path": plan["control_path"]}]
        if plan.get("kind") == "access-control" and (plan.get("compare") or plan.get("records")):
            # VER-078: the read as each identity of the run, or each account's record as every account.
            if write:
                raise ToolError("the comparison already ran when the plan was accepted")
            return (compare_requests(plan, self.ctx.identities) if plan.get("compare")
                    else record_requests(plan))
        if plan.get("kind") == "access-control" and plan.get("signed_in"):
            # VER-057: the account's GET, the same GET without credentials, and the random path next to it.
            if write:
                raise ToolError("the comparison already ran when the plan was accepted")
            base = comparison_request(plan)
            return [{**base, "path": plan["path"], "role": plan["signed_in"]},
                    {**base, "path": plan["path"]},
                    {**base, "path": plan["control_path"]}]
        # A read plan's own controls, values the agent chose, run the same way; never a write's (VER-011).
        if not generates_controls(plan) and (write or not agent_controls(plan)):
            raise ToolError("the accepted plan is not a challenge whose controls the Verifier generates and sends")
        is_write = plan.get("method", "GET") not in SAFE_METHODS
        if is_write and not write:
            raise ToolError("a write plan's controls are sent only when you call send_controls")
        if write and not is_write:
            raise ToolError("a read plan's controls already ran when the plan was accepted")
        if write and (self.ctx.safe or self.ctx.read_only):
            raise ToolError("controls on a write need --allow-intrusive and a scope that permits state change "
                            "(VER-030)")
        if not hasattr(self, "_controls_sent"):
            self._controls_sent = set()
        if write and token(plan) in self._controls_sent:
            raise ToolError("this plan's controls were already sent; revise the plan for another experiment")
        location = {"path": "path_inputs", "header": "headers", "body": "body_inputs"}.get(
            plan.get("input_location"), plan["input_location"])
        fixed = plan.get("fixed") or {}
        role = role or plan.get("role")
        # Every control carries the same fixed values for the request's other inputs; only the declared input
        # differs (VER-011). The engine-error sweep (VER-053) has a break and a balance per metacharacter instead
        # of the five fixed groups; control_values yields whichever the plan declares.
        requests = [
            {
                "path": plan["path"],
                "method": plan.get("method", "GET"),
                **({"role": role} if role else {}),
                **{k: dict(v) for k, v in fixed.items()},
                location: {**fixed.get(location, {}),
                           **(bracket_params(plan["input_name"], value) if brackets(plan)
                              else {plan["input_name"]: str(value)
                                    if location in ("path_inputs", "headers", "body_inputs") else value})},
            }
            for _ in range(1 if plan.get("auth_artifact") else 2)
            for value in control_values(plan).values()
        ]
        if plan.get("observe_path"):
            # VER-011: right after each control, the GET that shows what it left, as the same identity; each names
            # the control it reads, so the repetition allowance counts it as its own request.
            labels = self.control_labels(observed=False)
            requests = [r for position, request in enumerate(requests) for r in (
                request, {"method": "GET", "path": plan["observe_path"],
                          **({"role": request["role"]} if request.get("role") else {}),
                          "observing": labels[position] if position < len(labels) else str(position)})]
        if write:
            self._controls_sent.add(token(plan))
        return requests

    def control_labels(self, *, observed: bool = True) -> list[str]:
        """What each request of experiment_requests is, in its order, for the console and the action log: the
        comparison's three reads, or each generated control by its group and its round, such as `true #1`, and
        under an observing GET (VER-011) that GET after each, such as `true #1, read`."""
        plan = getattr(self, "_experiment", {})
        if observed and plan.get("observe_path"):
            return [label for name in self.control_labels(observed=False) for label in (name, f"{name}, read")]
        if plan.get("exposure"):
            return ["anonymous #1", "anonymous #2", "neighbouring path"]
        if plan.get("kind") == "access-control" and plan.get("compare"):
            return [*(f"as {role}" for role in compare_roles(self.ctx.identities)),
                    "without credentials", "random path"]
        if plan.get("kind") == "access-control" and plan.get("records"):
            named, location = plan.get("input_name"), plan.get("input_location")
            return [f"{r.get('role') or 'without credentials'}: "
                    + (f"{named} {r[location][named]}" if graphql.is_variable(named) and location in r else r["path"])
                    for r in record_requests(plan)]
        if plan.get("kind") == "access-control" and plan.get("signed_in"):
            return ["as the account", "without credentials", "random path"]
        positive = "delayed" if plan.get("kind") == "timing" else "true"
        words = {"baseline": "baseline", "positive": positive, "negative": "false",
                 "positive_other": f"{positive}, second pair", "negative_other": "false, second pair",
                 # VER-066: the name test's unknown and known names
                 **{k: (f"unknown name {k[8:]}" if k.startswith("unknown:") else f"known name {k[6:]}")
                    for k in control_values(plan) if plan.get("name_set")}}
        names = [words.get(name, name.replace(":", " ", 1)) for name in control_values(plan)]
        rounds = 1 if plan.get("auth_artifact") else 2
        return [name if rounds == 1 else f"{name} #{n}" for n in range(1, rounds + 1) for name in names]

    def release_controls(self):
        """A write plan none of whose controls reached the target, all refused before sending, counts as not sent,
        so a second send_controls names the refusal instead of claiming the controls ran."""
        getattr(self, "_controls_sent", set()).discard(token(getattr(self, "_experiment", {})))

    def read_context(self, *, variant: str | None = None, field: str | None = None) -> dict:
        variants = getattr(self.ctx.plan, "verification_context", {}).get("variants", [])
        note = ""
        if variant:
            value, note = _resolve_variant(variants, variant)
            if value is None:
                raise ToolError(f"unknown finding variant {variant!r}; variants: "
                                + (_variant_catalog(variants) or "none declared"))
        else:
            value = {**getattr(self.ctx.plan, "context", {}), "prior_results": getattr(self.ctx, "prior_results", [])}
        if field:
            if field not in value:
                available = ", ".join(sorted(value.keys())) or "no fields in this context"
                raise ToolError(f"that context field is unavailable; available: {available}")
            value = {field: value[field]}
        out = {"context": value, "trust": "analysis data; assumptions need runtime checks"}
        if note:
            out["note"] = note
        return out

    def revise_observation(self, **args) -> dict:
        """VER-055: append a selector correction for existing evidence; never change or resend a request."""
        from .experiments import OBSERVATION_SCHEMA, experiment_steps, revisable_observation

        if not Draft202012Validator(OBSERVATION_SCHEMA).is_valid(args):
            raise ToolError("give plan_step and exactly one of text or pointer, and answers write only to read the "
                            "write's own answers of an experiment with observe_path; no request fields may change")
        if self.ctx.plan.cls != "injection":
            raise ToolError("observation correction applies only to injection experiments")
        start = args["plan_step"]
        plan = self.ctx.accepted_plans.get(start)
        if not plan or not revisable_observation(plan):
            raise ToolError("the plan has no revisable text or response-field observation in this finding")
        if args.get("answers") and not plan.get("observe_path"):
            raise ToolError("answers write applies to an experiment with observe_path; this plan's requests are "
                            "already read from their own answers")
        steps = experiment_steps(self.ctx.agent_history, start)
        if not steps:
            raise ToolError("the plan has no completed control experiment in this finding")
        return {"accepted": True, "plan_step": start, "steps": steps,
                "observation": {k: args[k] for k in ("text", "pointer", "answers") if k in args}}

    def read_response(self, *, steps: list[int], pointer: str | None = None, offset: int = 0) -> dict:
        out = []
        for n in steps:
            response = getattr(self.ctx, "responses", {}).get(n)
            if response is None:
                raise ToolError("no recorded response for that step in this finding")
            body = response["body"]
            if pointer is not None:
                if not response["complete"]:
                    raise ToolError(f"the answer of step {n} was cut, so pointer cannot select a JSON value in it; "
                                    "omit pointer to read its text from offset")
                try:
                    body = token(pointer_value(body, pointer))
                except jsonlib.JSONDecodeError as exc:
                    raise ToolError(f"the answer of step {n} is not JSON, such as an HTML page; omit pointer to read "
                                    "its text, 1500 characters from offset") from exc
                except (ValueError, TypeError, KeyError, IndexError, RecursionError) as exc:
                    raise ToolError(f"the JSON answer of step {n} has no value at that pointer; omit pointer to read "
                                    "its text from offset") from exc
            out.append(
                {
                    "step": n,
                    "text": body[offset : offset + 1500],
                    "length": len(body),
                    "complete": response["complete"],
                    "more": len(body) > offset + 1500,
                }
            )
        return {
            "responses": out,
            "equal": len(out) == 2
            and all(r["complete"] and not r["more"] for r in out)
            and offset == 0
            and out[0]["text"] == out[1]["text"],
        }

    def take_exchanges(self) -> list[dict]:
        """The redacted exchanges the last tool call sent and received, for the proof of concept (VER-034).
        They never go into a tool result, so the model does not see them."""
        out, self._exchanges = self._exchanges, []
        return out

    def _record(
        self, raw: dict, role: str | None, identity: dict, *, keep_body: bool = True, navigation: bool = False,
        omit: str | None = None,
    ) -> None:
        omit = omit or (None if keep_body else "body not kept for this resource type")
        if omit is None and self._kept >= poc.MAX_FINDING_BODY_CHARS:
            omit = "body not kept: the finding's proof of concept reached its size limit"
        sessions = self.ctx.sessions
        e = poc.entry(
            raw,
            redact=sessions.redact if sessions is not None else None,
            identity=identity,
            role=role,
            omit_body=omit,
            navigation=navigation,
        )
        self._kept += len(e["response"]["content"].get("text") or "")
        self._exchanges.append(e)

    def check_prerequisite(self, **args):
        from .prerequisites import check

        return check(self.ctx, **args)

    def call(self, name: str, args: dict) -> dict:
        tool = {
            "derive_request": self.derive_request,
            "archive_probe": self.archive_probe,
            "http_request": self.http_request,
            "read_source": self.read_source,
            "find_source": self.find_source,
            "search_source": self.search_source,
            "browser_check": self.browser_check,
            "plan_test": self.plan_test,
            "revise_observation": self.revise_observation,
            "read_context": self.read_context,
            "check_prerequisite": self.check_prerequisite,
            "read_response": self.read_response,
        }.get(name)
        if tool is None:
            raise ToolError(f"unknown tool {name!r}; available: http_request, read_source, browser_check")
        return _hide(tool(**args), self._marker_content)  # the model never sees the marker file's content

    def archive_probe(self, *, check_id: str, role: str | None = None) -> dict:
        from .archive_probe import run

        return run(self, check_id, role)

    def _check_steering(self, params, body) -> None:
        """Path-traversal and SSRF probes aim only at the marker file and the callback listener (VER-012)."""
        cls, values = self.ctx.plan.cls, [*_strings(params), *_strings(body)]
        if getattr(self.ctx.plan, "cwe", "") == "CWE-78":
            plan = getattr(self, "_experiment", {})
            allowed = {
                plan[k]
                for k in ("baseline", "positive", "negative", "positive_other", "negative_other")
                if k in plan and isinstance(plan[k], str)
            }
            if any(value not in allowed for value in values):
                raise ToolError("command probes use only the accepted harmless arithmetic controls")
        if cls == "path-traversal":
            name = self._marker_name
            for value in values:
                path = _file_path(value)
                if path is not None and not (name and (path == name or path.endswith("/" + name))):
                    raise ToolError(
                        "a path-traversal probe may name only the scope's marker file"
                        + (f" ({name})" if name else "; this scope names none")
                        + " (VER-012)"
                    )
            self._check_embedded_urls(values)      # file://, gopher:// and the like name no marker file
        elif cls == "ssrf":
            base = self.ctx.listener.base_url if self.ctx.listener is not None else None
            scheme = urlsplit(base).scheme if base else "http"
            port = str(urlsplit(base).port or {"https": 443}.get(scheme, 80)) if base else None
            # A target may take host and port as separate inputs: together they name the listener.
            split_port = any(str(v) == port for part in (params, body) if isinstance(part, dict) for v in part.values())
            for value in values:
                d = spelled_out(_decoded(value))
                if "://" not in d and not d.startswith("//") and (bare := bare_address(d)) is not None:
                    d = f"{scheme}://{bare}"
                    if split_port and same_origin(f"{d}:{port}", base):
                        continue
                if d.startswith("//") and base:
                    d = scheme + ":" + d
                if ("://" in d or d.startswith("//")) and not (base and same_origin(d, base)):
                    raise ToolError(
                        "an SSRF probe may point the target only at the callback listener"
                        + (f" ({base}/…)" if base else "; this run has none")
                        + " (VER-012)"
                    )
        elif cls == "injection" and getattr(self, "_experiment", {}).get("oob_template"):
            # The sink is a payload that embeds a URL, not a bare URL: check each embedded URL points at the
            # listener, so an injection proof cannot be steered at another host (VER-012, VER-048).
            base = self.ctx.listener.base_url if self.ctx.listener is not None else None
            for value in values:
                for url in re.findall(r"[A-Za-z][A-Za-z0-9+.\-]*://[^\s\"'<>)\\]+", spelled_out(_decoded(value))):
                    if not (base and same_origin(url, base)):
                        raise ToolError(
                            "an out-of-band injection probe may carry a URL only to the callback listener"
                            + (f" ({base}/…)" if base else "; this run has none")
                            + " (VER-012)"
                        )
        else:
            self._check_embedded_urls(values)

    def _check_embedded_urls(self, values) -> None:
        """A URL in any other probe names the target, the callback listener or an `.invalid` host, so no
        finding, whatever its class, makes the target fetch an internal, metadata or third-party address
        (VER-001, VER-012). SSRF and out-of-band probes are held to the listener alone above."""
        base = self.ctx.listener.base_url if self.ctx.listener is not None else None
        guard = ScopeGuard(self.ctx.scope or {})
        for value in values:
            d = spelled_out(_NAMESPACE.sub("", _decoded(value)))
            urls = _EMBEDDED_URL.findall(d) + ([d] if d.startswith("//") else [])
            for url in urls:
                if url.lower().startswith("javascript:"):
                    continue        # it runs in the page and is never fetched
                try:
                    host = (urlsplit(url).hostname or "").rstrip(".")
                except ValueError:
                    host = ""
                if host.endswith(".invalid") or guard.origin_allowed(url) or (base and same_origin(url, base)):
                    continue
                raise ToolError(
                    f"a probe value may carry a URL only to the target, the callback listener or a host under "
                    f".invalid, not {url[:80]!r}; use a placeholder such as https://example.invalid/ (VER-012)"
                )

    def browser_check(self, *, path: str, role: str | None = None, wait_ms: int = 1500,
                      response_step: int | None = None, prerequisite: bool = False) -> dict:
        # `prerequisite` is set by the controller for a page the finding does not name (VER-008, VER-047): its
        # scripts send no write, whatever the run's mode.
        from ..tools.browser import BrowserError

        if self.ctx.plan.cls != "xss":
            raise ToolError("the proof browser is only available for XSS findings")
        if self.ctx.browser is None:
            raise ToolError("no proof browser in this run; install appsec-verifier[browser] and Google Chrome",
                            kind="capability")
        headers, origin = {}, self.ctx.target_base
        if role:
            origin = self._bound_origin(role)
            headers = self._session_headers(role)
        url = self._url(path)
        # The rule http_request applies to its values (VER-012), and to the fragment, which the page's scripts read.
        parts = urlsplit(url)
        self._check_embedded_urls([v for _, v in parse_qsl(parts.query, keep_blank_values=True)] + [parts.fragment])
        web_storage = self._web_storage_items(role, origin)
        if not isinstance(wait_ms, int) or isinstance(wait_ms, bool):
            raise ToolError("wait_ms must be an integer number of milliseconds")
        # VER-009: observe execution in a response the agent already recorded for this finding (a payload that
        # surfaces only in a write's response), rendered at its own route with its own security headers. The
        # browser issues nothing to obtain it; the write that produced it went through VER-052/VER-014 already.
        document = self._render_document(response_step, path) if response_step is not None else None
        try:
            # The browser attaches the identity headers only to requests for `origin` (VER-018).
            result = self.ctx.browser.check(
                url,
                identity_headers=headers,
                target_base=origin,
                marker=self.ctx.marker,
                finding_id=self.ctx.plan.id,
                name=evidence_name(self.ctx.plan),
                wait_ms=wait_ms,
                safe=(self.ctx.safe or self.ctx.read_only or prerequisite is True
                      or bool(role and self._privileged(role))),
                role=role,
                document=document,
                web_storage=web_storage,
                # VER-009: the finding's own write stored a payload, so a late-rendering sink is still observed
                # past the short wait even when the marker is not yet in the page (a gallery not yet rotated to it).
                stored=bool(getattr(self.ctx, "written", None)) or response_step is not None,
            )
        except BrowserError as exc:
            raise ToolError(str(exc)) from exc
        for raw in result.pop("_exchanges", None) or []:
            self._record(
                raw, role, headers, keep_body=raw.get("keep_body", True), navigation=raw.get("navigation", False)
            )
        return result

    def _render_document(self, response_step, path) -> dict:
        """The recorded response of an http_request step of this finding, to render in the proof browser (VER-009).
        It must be the step's own route, a kept and complete page, so the rendered document is the finding's real
        answer at its real URL, not a model-chosen reconstruction."""
        responses = getattr(self.ctx, "responses", {}) or {}
        history = getattr(self.ctx, "agent_history", []) or []
        if type(response_step) is not int or response_step not in responses:
            raise ToolError("response_step must be the number of a recorded http_request step of this finding")
        recorded = responses[response_step]
        render = recorded.get("render")
        if render is None:
            raise ToolError("that step kept no renderable page: a withheld or code-compared body cannot be rendered")
        if not recorded.get("complete"):
            raise ToolError("that step's response body was truncated and cannot be rendered faithfully")
        sent = history[response_step - 1] if 1 <= response_step <= len(history) else {}
        sent_path = (sent.get("args") or {}).get("path") if sent.get("tool") == "http_request" else None
        if not sent_path or urlsplit(self._url(sent_path)).path != urlsplit(self._url(path)).path:
            raise ToolError("render a recorded response at its own route: browser_check path must match the "
                            "recorded request's path")
        return {"status": render.get("status"), "content_type": render.get("content_type") or "text/html",
                "headers": render.get("headers") or {}, "body": recorded.get("body") or ""}

    def _web_storage_items(self, role: str | None, origin: str) -> list[dict]:
        """The local/session storage items to set in the proof browser for the target origin before an XSS
        navigation, so a single-page application that keeps its session in web storage signs itself in (VER-083).
        Operator-declared entries (scope `web_storage`) whose `{token}` is filled from the identity's session, plus
        the target-origin web storage a browser sign-in left for `role` (VER-069). The token value is bound to the
        origin by the browser (VER-018) and never logged or shown (VER-016)."""
        from ..auth.sessions import _bearer_token

        token: str | None = None
        if role:
            try:
                token = _bearer_token(self._session_headers(role))
            except ToolError:
                token = None
        items: list[dict] = []
        seen: set[tuple[str, str]] = set()

        def add(area: str, name: str, value: str) -> None:
            area = "sessionStorage" if area == "sessionStorage" else "localStorage"
            key = (area, name)
            if name and value and key not in seen:
                seen.add(key)
                items.append({"area": area, "name": name, "value": value})

        for entry in (self.ctx.scope or {}).get("web_storage", []) or []:
            if entry.get("role") and entry.get("role") != role:
                continue
            value = str(entry.get("value", ""))
            if "{token}" in value:
                if not token:
                    continue   # no identity token to fill the template for this navigation
                value = value.replace("{token}", token)
            add(entry.get("area", "localStorage"), str(entry.get("name", "")), value)

        if role and self.ctx.sessions is not None:
            try:
                carried = self.ctx.sessions.web_storage_for(role, origin)
            except AttributeError:
                carried = []
            for area, name, value in carried or []:
                add(area, name, value)
        return items

    def _url(self, path) -> str:
        """An absolute http(s) URL as given, anything else appended below the target base URL.
        Unlike urljoin, this keeps `..` in the URL, where the guard refuses it (VER-018)."""
        path = str(path)
        try:
            scheme = urlsplit(path).scheme
        except ValueError as exc:
            raise ToolError("the path is not a parseable URL path") from exc
        if scheme in ("http", "https"):
            return path
        return self.ctx.target_base.rstrip("/") + "/" + path.lstrip("/")

    def _ask_writes(self):
        """The operator's question for write requests safe mode does not send, or None (VER-052)."""
        return getattr(self.ctx, "ask_writes", None)

    def _foreseen_write(self, method: str, path: str) -> str | None:
        """Who names the write `method path` for this finding before the run: a declared variant, the assessment
        (a request of the finding or one that prepares its test) or the scope file (an operator-declared input or
        test resource); None for a write the agent comes upon while testing. The test plan showed a foreseen write,
        so --allow-intrusive decided it at the start and the operator is not asked mid-run (VER-052)."""
        if method in SAFE_METHODS:
            return None
        plan = self.ctx.plan
        for variant in (getattr(plan, "verification_context", None) or {}).get("variants", []):
            request = variant.get("request") or {}
            if request.get("method") == method and planned_route(request.get("path") or "", path):
                return f"variant {variant.get('id')!r} names this write"
        if any(e.method in (method, "ALL") and planned_route(e.path, path)
               for e in (*getattr(plan, "endpoints", ()), *getattr(plan, "preparation", ()))):
            return "the assessment names this write for the finding"
        scope = self.ctx.scope or {}
        if any(r.get("finding_id") == plan.id and planned_route(r.get("path") or "", path)
               and (r.get("method", "GET") == method if key == "test_resources"
                    else r.get("input_location") in ("json", "form"))
               for key in ("injection_inputs", "test_resources") for r in scope.get(key, [])):
            return "the scope file names this write for the finding"
        return None

    def _may_write(self, requests: list[str], identity: str) -> bool:
        """Whether this finding may send write requests: in intrusive mode, or after the operator allowed them,
        which turns this finding intrusive (VER-052). The agent's step note is shown as its reason."""
        if not (self.ctx.safe or self.ctx.read_only):
            return True
        ask = self._ask_writes()
        if ask is None or not ask(requests, getattr(self, "note", None), identity):
            return False
        self.ctx.safe = self.ctx.read_only = False
        return True

    def _privileged(self, role: str) -> bool:
        """Whether `role` is a privileged account, which only reads (VER-041)."""
        return any(i.get("role") == role and i.get("privileged") for i in (self.ctx.identities or []))

    def _bound_origin(self, role: str) -> str:
        """The origin `role`'s credentials may be sent to (VER-018, VER-028)."""
        if self.ctx.sessions is None:
            raise ToolError("no identities are configured for this run")
        return self.ctx.sessions.origin_for(role) or self.ctx.target_base

    @staticmethod
    def _merge_headers(headers: dict, header_inputs: dict) -> dict:
        """The request headers actually sent: the identity's session headers plus the finding's declared header
        inputs (VER-090), which never override a session header the identity supplies."""
        lower = {h.lower() for h in headers}
        return {**headers, **{k: v for k, v in header_inputs.items() if k.lower() not in lower}}

    def _session_headers(self, role: str) -> dict:
        try:
            return self.ctx.sessions.headers_for(role)
        except (AuthError, ScopeViolation) as exc:
            raise ToolError(f"identity {role!r} is unavailable: {exc}") from exc
        except (httpx.HTTPError, httpx.InvalidURL, OSError) as exc:  # the message can carry a proxy URL
            raise ToolError(f"identity {role!r} is unavailable: its login failed ({type(exc).__name__})") from exc

    def http_request(
        self,
        *,
        role: str | None = None,
        method: str = "GET",
        path: str = "/",
        params: dict | None = None,
        json: dict | None = None,
        form: dict | None = None,
        files: dict | None = None,
        path_inputs: dict | None = None,
        headers: dict | None = None,
        body_inputs: dict | None = None,
        prerequisite: bool = False,
        comparison: bool = False,
        observing: str | None = None,
    ) -> dict:
        # `prerequisite` (VER-047) is read by the controller to authorise a harmless read the finding's own
        # request needs but the assessment never names; the request itself is sent and recorded normally.
        # `comparison` (VER-057) marks a request of the comparison without credentials, which only the Verifier
        # sends (experiment_requests): the agent's tool schema has no such argument.
        m = (method or "GET").upper()
        # VER-090: a header input the finding declares, sent with the model's value and the declared name. The
        # controller has already checked it is a declared sink; here the name is held to an ordinary header, so
        # an identity, proxy or host header is never set from a model-chosen value (VER-017).
        header_inputs = {str(k): str(v) for k, v in (headers or {}).items()}
        for name in header_inputs:
            if not sendable_header_input(name):
                raise ToolError(f"the {name} header is never set from a request input; the Verifier sends the "
                                "identity, proxy and host headers itself (VER-017/VER-090)")
        if comparison:
            plan = getattr(self, "_experiment", None) or {}
            roles = compare_roles(self.ctx.identities) if plan.get("compare") else [plan.get("signed_in")]
            if not (plan.get("kind") == "access-control" and comparison_plan(plan)
                    and m == plan.get("method", "GET")
                    and (json is None if m == "GET" else graphql.post_read(plan) and json == plan["fixed"]["json"])
                    and form is None and path_inputs is None
                    and (path, role or None) in (*((plan["path"], r) for r in roles), (plan["path"], None),
                                                 (plan.get("control_path"), None))):
                raise ToolError("a comparison request must be one the accepted comparison sends (VER-057)")
        # `observing` (VER-011) marks the GET an accepted experiment reads after each control, which likewise only
        # the Verifier sends.
        if observing is not None:
            plan = getattr(self, "_experiment", None) or {}
            if not (plan.get("observe_path") and m == "GET" and path == plan["observe_path"] and not params
                    and json is None and form is None and path_inputs is None):
                raise ToolError("an observing request is the GET the accepted experiment names in observe_path "
                                "(VER-011)")
        # VER-086: a GraphQL mutation in the query string is a write, whatever the method.
        write = graphql.writes(m, path, params)
        shown = f"{m} mutation" if write and m in SAFE_METHODS else m
        # VER-057: what anyone can read, the answer without credentials to the finding's path, is kept and shown.
        exposed = bool(comparison) and not role and path == (getattr(self, "_experiment", None) or {}).get("path")
        original_path = path
        if path_inputs is not None:
            self._check_steering(None, path_inputs)
            from .path_inputs import bind_path_input

            path = bind_path_input(self.ctx, getattr(self, "_experiment", {}), path, path_inputs)
        raw_body = raw_content_type = None
        if body_inputs is not None:
            # VER-088: the control goes into the accepted experiment's raw body template; json and form do not apply.
            if json is not None or form is not None:
                raise ToolError("a raw-body experiment sends its body template, not a json or form body (VER-088)")
            self._check_steering(None, body_inputs)
            raw_body, raw_content_type = self._bind_body(body_inputs)
        if getattr(self.ctx.plan, "cwe", "") == "CWE-78":
            experiment = getattr(self, "_experiment", {})
            supplied = {"params": params, "json": json, "form": form, "path": path_inputs,
                        "header": header_inputs or None}
            selected = supplied.get(experiment.get("input_location")) or {}
            if (
                original_path != experiment.get("path")
                or urlsplit(path).query
                or urlsplit(path).fragment
                or m != experiment.get("method", "GET")
                or set(selected) != {experiment.get("input_name")}
                or any(v for k, v in supplied.items() if k != experiment.get("input_location"))
            ):
                raise ToolError("command proof requests must match the declared arithmetic input exactly")
        if self.ctx.plan.cls == "session" and not any(
            r["finding_id"] == self.ctx.plan.id
            and r["path"] == path
            and m == "GET"
            and r.get("role") == role
            and not any((params, json, form))
            for r in self.ctx.scope.get("session_checks", [])
        ):
            raise ToolError("session checks use only the operator-declared read-only cookie observation")
        if getattr(self.ctx.plan, "cwe", "") in EXPOSURE_CWES and not comparison:
            resources = self.ctx.scope.get("test_resources", [])
            if not any(
                r["finding_id"] == self.ctx.plan.id
                and r["path"] == path
                and r.get("method", "GET") == m
                and m in SAFE_METHODS
                and all((r.get(k) or {}) == (v or {}) for k, v in (("params", params), ("json", json), ("form", form)))
                for r in resources
            ):
                raise ToolError("an exposure finding sends no request of its own, a prerequisite read included, "
                                "except to an operator-declared harmless resource; declare plan_test with signed_in "
                                "for any path the finding's routes allow, a new plan for each further path: the "
                                "Verifier sends it as the account and without credentials and compares the answers "
                                "without showing the account's (VER-057)")
        if m not in ALLOWED_METHODS:
            raise ToolError(f"{m} is never sent; allowed methods are {', '.join(ALLOWED_METHODS)} (VER-014)"
                            + ("; no proof covers a DELETE: where the finding's only request deletes, submit "
                               "not-attempted and say so" if m == "DELETE" else ""))
        if write and (self.ctx.safe or self.ctx.read_only) and self._ask_writes() is None:
            raise ToolError(f"{shown} is disabled in safe/read-only mode (VER-014/030); use --allow-intrusive; "
                            + refused_write(self.ctx, m, urlsplit(path).path or "/"))
        if write and role and self._privileged(role):
            raise ToolError(f"{role} is a privileged account and only reads (VER-041); write as a normal account")
        if self.ctx.http is None or not self.ctx.target_base:
            raise ToolError("no HTTP transport is wired for this run")
        if json is not None and form is not None:
            raise ToolError("choose one body format: json or form")
        if form is not None and m in SAFE_METHODS:
            raise ToolError("form bodies require POST, PUT or PATCH")
        upload = self._upload_part(files) if files else None
        if upload is not None:
            # VER-089: an upload is a write, it carries no separate JSON body, and its content is the Verifier's
            # (never the agent's): the marker-bearing harmless payload is generated in _upload_part.
            if m in SAFE_METHODS:
                raise ToolError("a file upload is a write; send it as POST, PUT or PATCH (VER-089)")
            if json is not None or path_inputs is not None:
                raise ToolError("a file upload carries no json body or path input; use form fields beside it if the "
                                "endpoint needs them (VER-089)")
        self._url(path)  # reject malformed URLs as tool errors before parsing their query
        query = parse_qsl(urlsplit(path).query, keep_blank_values=True)
        self._check_steering(dict(query), None)
        # Check every duplicate too; converting to a dict alone could hide a forbidden value.
        self._check_steering(None, [v for _, v in query])
        self._check_steering(params, json)
        self._check_steering(None, form)
        self._check_steering(None, list(header_inputs.values()))
        attempt_marker = None
        callback_cls = self.ctx.plan.cls == "ssrf" or (
            self.ctx.plan.cls == "injection" and (getattr(self, "_experiment", None) or {}).get("oob_template"))
        if callback_cls and self.ctx.listener is not None:
            from ..tools.browser import new_marker

            marker = "".join(self.ctx.marker)
            values = [*_strings(params), *_strings(json), *_strings(form), *_strings(header_inputs),
                      *(v for _, v in query)]
            if marker and any(marker in v for v in values):
                attempt_marker = "".join(new_marker())

                def replace_marker(value):
                    if isinstance(value, str):
                        return value.replace(marker, attempt_marker)
                    if isinstance(value, dict):
                        return {k: replace_marker(v) for k, v in value.items()}
                    if isinstance(value, list):
                        return [replace_marker(v) for v in value]
                    return value

                params, json, form = (replace_marker(v) for v in (params, json, form))
                header_inputs = replace_marker(header_inputs)
                path = urlsplit(path)._replace(query=urlencode([(k, replace_marker(v)) for k, v in query])).geturl()
        url = self._url(path)
        headers = {}
        if role:
            origin = self._bound_origin(role)
            if not same_origin(url, origin):
                raise ToolError(
                    f"identity {role!r} is bound to {origin}; its credentials are not sent to "
                    f"another origin (VER-018). Send this request without a role."
                )
        # VER-052: every other check has passed, so the operator is asked only for a write the run would send in
        # intrusive mode, and only for one the finding did not name before the run; before the session headers,
        # which may sign in.
        foreseen = (self.ctx.safe or self.ctx.read_only) and self._foreseen_write(m, url)
        if foreseen:
            raise ToolError(f"{m} is disabled in safe/read-only mode (VER-014/030); {foreseen} before the run, so "
                            "--allow-intrusive decides it and the operator is not asked (VER-052); "
                            + refused_write(self.ctx, m, urlsplit(url).path or "/"))
        if write and not self._may_write([f"{shown} {urlsplit(url).path or '/'}"], role or ""):
            raise ToolError(f"{shown} is disabled in safe/read-only mode (VER-014/030); the operator did not allow "
                            "write requests for this finding (VER-052); "
                            + refused_write(self.ctx, m, urlsplit(url).path or "/"))
        if role:
            headers = self._session_headers(role)
        # VER-090: the custom header inputs are added to what is sent and recorded, never to the identity headers
        # that tell one test account's answer from another's (`headers`); a model-chosen header is not identity,
        # and the session's own headers are never overridden by one.
        sent_headers = self._merge_headers(headers, header_inputs)
        operation = graphql.is_request(path, params, json)
        reads = graphql.reads_only((json or {}).get("query"))
        params, json = graphql.wire(path, params, json)      # VER-086: the arguments as the target expects them
        # VER-044: a command-injection proof whose sink is a path segment needs the one separator its generated
        # control carries; the scope gate lifts only that separator for this request, and only at the declared path
        # input (path_inputs) of a command-injection (CWE-78) finding. Every other request, and a redirect, is
        # refused a separator as before.
        exempt_path_separators = path_inputs is not None and getattr(self.ctx.plan, "cwe", "") == "CWE-78"
        try:
            resp = self._send(m, url, sent_headers, params, json, form, files=upload, raw_body=raw_body,
                              content_type=raw_content_type, exempt_path_separators=exempt_path_separators)
            from .session_proof import cookie_observations

            session_cookies = cookie_observations(resp, self.ctx.sessions)
            active = getattr(self, "_experiment", {})
            if active.get("auth_artifact"):
                from .auth_followup import artifact

                obtained = artifact(_body_text(resp), active.get("pointer"))
                if obtained and self.ctx.sessions is not None:
                    self.ctx.sessions.remember_secret(obtained, "login artifact")
            omit = ("body withheld: authentication artifact (VER-049)" if active.get("auth_artifact") else
                    "body not kept: compared in code only (VER-057)" if comparison and not exposed else None)
            self._record(self._sent(resp, m, url, sent_headers, params, json, form, raw_body=raw_body,
                                    content_type=raw_content_type), role, headers, omit=omit)
            sessions = self.ctx.sessions if role else None
            if sessions is not None:
                sessions.answered(role, getattr(resp, "status_code", None))
            # VER-028: re-obtain the session once when the target rejects it as unauthenticated (401), unless a
            # new session already met a 401 (sessions.renew). A 403 is an authorisation answer, often the very
            # result under test; a new login cannot change it.
            if not write and sessions is not None and getattr(resp, "status_code", None) == 401 \
                    and sessions.renew(role):
                headers = self._session_headers(role)
                sent_headers = self._merge_headers(headers, header_inputs)
                resp = self._send(m, url, sent_headers, params, json, form, files=upload, raw_body=raw_body,
                                 content_type=raw_content_type, exempt_path_separators=exempt_path_separators)
                session_cookies = cookie_observations(resp, self.ctx.sessions)
                self._record(self._sent(resp, m, url, sent_headers, params, json, form, raw_body=raw_body,
                                        content_type=raw_content_type), role, headers, omit=omit)
                sessions.answered(role, getattr(resp, "status_code", None))
        except ScopeViolation as exc:
            raise ToolError(f"request refused — out of scope: {exc}") from exc
        except (httpx.HTTPError, httpx.InvalidURL, OSError) as exc:
            raise ToolError(f"request failed: {type(exc).__name__}") from exc
        text = _body_text(resp)
        # VER-086: decided from the real body, before any of it is withheld.
        refused = operation and getattr(resp, "status_code", None) == 200 and graphql.refuses(text)
        from ..auth.model_data import model_data

        redacted = model_data(text, self.ctx.sessions)
        redacted = _hide(redacted, self._marker_content)  # before the cut, so no part of the marker remains
        experiment = getattr(self, "_experiment", None) or {}
        if (200 <= (getattr(resp, "status_code", None) or 0) < 300 and len(redacted) <= 256_000
                and redacted.lstrip()[:1] in ("[", "{") and "[" in redacted and not experiment.get("auth_artifact")):
            sent = record_key({"path": path, "params": params, "json": json, "form": form})
            self.ctx.lists_read[role or None, sent] = redacted          # VER-087: no answer the model gets
        # VER-053: classify the engine error from the real body before any body is withheld; the class, not the
        # text, is the signal the proof uses.
        error_probe = self.ctx.plan.cls == "injection" and experiment.get("error_probe")
        engine_error = engine_error_signature(text) if error_probe else None
        # VER-066: the name test classifies the evaluator's error for its fresh names the same way.
        name_test = self.ctx.plan.cls == "injection" and bool(experiment.get("name_set"))
        name_error = name_error_signature(text, [e["fresh"] for e in experiment["name_set"]]) if name_test else None
        auth_artifact_probe = self.ctx.plan.cls == "injection" and experiment.get("auth_artifact")
        auth_present = _auth_artifact_present(text, experiment.get("pointer")) if auth_artifact_probe else None
        auth_access = None
        if auth_artifact_probe:
            from .auth_followup import followup

            auth_access = followup(self, text, experiment)
        if auth_artifact_probe:
            # The presence is kept; the body itself stands down everywhere it could be read: the recorded body
            # (read_response), the excerpt the model sees, and the hash (VER-049, VER-016).
            text = redacted = _AUTH_ARTIFACT_NOTICE
        if error_probe:
            # VER-053/VER-016: only the engine-error class reaches the model. The error text stays in the
            # owner-only proof of concept (captured by _record above), never in the recorded body, the excerpt,
            # the hash or read_response.
            text = redacted = _ERROR_NOTICE
        if name_test:
            text = redacted = _NAME_NOTICE      # VER-066/VER-016: as for the engine-error probe
        compared = text
        if comparison and not exposed:
            # VER-057: only the digest and the size of the answer are kept; the body stands down everywhere it could
            # be read: the recorded body (read_response), the excerpt the model sees, and the proof of concept.
            text = redacted = _COMPARISON_NOTICE
        identity_key = tuple(sorted(headers.items()))
        identity = self._identities.setdefault(identity_key, len(self._identities))
        cap = min(64000, max(0, 256000 - self._response_chars))
        # Whether two answers are the same, also where redaction made them look alike (each naming its own user):
        # keyed with this finding's random key, held in memory only, so it is no hash of a credential.
        digest = hmac.new(self._digest_key, compared.encode("utf-8", "replace"), hashlib.sha256).hexdigest()
        self._last_response = {"body": redacted[:cap], "complete": len(redacted) <= cap, "identity": identity,
                               "digest": digest}
        from .access_observation import matches, selected_observation

        active = getattr(self, "_experiment", {})
        selection_path = active.get("path", path) if comparison else path
        selected = selected_observation(self.ctx, selection_path, m)
        sent_inputs = {"path": path, "params": params, "json": json, "form": form}
        if selected:
            matched = matches(compared, selected, sent_inputs)
            selected_bytes = jsonlib.dumps(selected, sort_keys=True).encode()
            self._last_response["digest"] = (hmac.new(self._digest_key, selected_bytes, hashlib.sha256).hexdigest()
                                             if matched else None)
            self._last_response["access_observation"] = {**selected, "matched": matched}
        if active.get("exposure"):
            resource = next(r for r in self.ctx.scope["test_resources"] if r["id"] == active["resource"])
            self._last_response["exposure_match"] = matches(compared, resource, sent_inputs)
        self._response_chars += min(len(redacted), cap)
        status = getattr(resp, "status_code", None)
        withheld = bool(error_probe or name_test or auth_artifact_probe or (comparison and not exposed))
        if not withheld and self._last_response is not None:
            # VER-009: keep what the proof browser needs to render this recorded response faithfully — its own
            # content type and the security headers that still govern execution (a content security policy). The
            # body is the redacted text already stored above; markers survive redaction, credentials do not.
            self._last_response["render"] = {
                "status": status,
                "content_type": resp.headers.get("content-type", "text/html"),
                "headers": {k: resp.headers[k] for k in _RENDER_SECURITY_HEADERS if k in resp.headers},
            }
        out = {
            "role": role,
            "status": status,
            # In bytes of the whole body, the unit of the report's step lines, not of the excerpt. A body withheld
            # from the model has neither size nor hash here: the notice's would read as the answer's (VER-053); a
            # comparison's keeps its own size, which the proof needs (VER-057).
            "length": len(compared.encode("utf-8", "replace")) if comparison
            else None if withheld else len(text.encode("utf-8", "replace")),
            # of the redacted body, so no hash of a credential exists; lets the proof check compare answers
            "body_sha256": None if withheld else hashlib.sha256(redacted.encode("utf-8", "replace")).hexdigest(),
            "body_excerpt": redacted[:_BODY_EXCERPT],  # redacted before the cut: no partial token (VER-016)
        }
        if withheld:
            out["body_withheld"] = True
        if refused:
            out["graphql_errors_only"] = True
        resp_headers = getattr(resp, "headers", None) or {}
        location = resp_headers.get("Location") or resp_headers.get("location")
        if isinstance(status, int) and 300 <= status < 400 and location:
            location = str(location)
            location = model_data(location, self.ctx.sessions)
            out["location"] = _hide(location, self._marker_content)[:_LOCATION_CAP]
        if self.ctx.plan.cls == "session":
            out["session_cookies"] = session_cookies
        if auth_artifact_probe:
            out["auth_access"] = auth_access
            out["auth_artifact"] = bool(auth_present)   # the code's observation; the token value is withheld
        if error_probe:
            out["engine_error"] = bool(engine_error)    # the code's observation; the error text is withheld
        if name_test:
            out["name_error"] = bool(name_error)        # likewise (VER-066)
        if m == "POST" and not reads and isinstance(status, int) and 200 <= status < 300:
            # VER-047: the record this finding's own write created, by the id its answer returns, may be read back.
            if getattr(self.ctx, "written", None) is None:
                self.ctx.written = set()
            sent = urlsplit(url).path.rstrip("/")
            self.ctx.written.update(f"{sent}/{quote(i, safe='')}" for i in _created_ids(text, location))
        plan = getattr(self, "_experiment", None) or {}
        if plan.get("change") and role == plan.get("owner") and isinstance(status, int) and 200 <= status < 300:
            # A change may name only a record the owner's write created (its answer's id) and the owner's read
            # then showed with the marker, so it is that record (VER-010, agent/controller.py).
            for name in ("created", "owned"):
                if getattr(self.ctx, name, None) is None:
                    setattr(self.ctx, name, set())
            if m in ("POST", "PUT", "PATCH"):
                self.ctx.created.update(_created_ids(text, location))
            elif m == "GET" and all(self.ctx.marker) and "".join(self.ctx.marker) in text:
                segments = [unquote(s) for s in record_segments(plan["path"], path)]
                if segments and all(s in self.ctx.created for s in segments):
                    self.ctx.owned.update(segments)
                elif plan["change"].get("id_field"):
                    # A change that names its record in the body: the read must show the created identifier in
                    # the record that holds the marker.
                    from .experiments import shown_ids

                    self.ctx.owned.update(shown_ids(text, self.ctx.created, "".join(self.ctx.marker),
                                                    plan["change"]["id_field"]))
        elapsed = _elapsed_ms(resp)
        if elapsed is not None:
            out["elapsed_ms"] = elapsed  # transport time, without the rate limit's wait (VER-011)
        if self.ctx.plan.cls == "path-traversal" and self._marker_content:
            out["marker_read"] = self._marker_content in text  # the raw body, checked in code
        if callback_cls and self.ctx.listener is not None:
            out["callback_hit"] = bool(attempt_marker and self.ctx.listener.wait_for(attempt_marker, _CALLBACK_WAIT_S))
            if attempt_marker:
                out["callback_attempt"] = attempt_marker
                records = getattr(self.ctx, "callback_records", {})
                records[attempt_marker] = self.ctx.listener.hits(attempt_marker) if out["callback_hit"] else []
                self.ctx.callback_records = records
        return out

    @staticmethod
    def _sent(resp, method, url, headers, params, body, form=None, *, raw_body=None, content_type=None) -> dict:
        """The exchange as sent: the transport's own record when it keeps one, else what this tool passed on."""
        sent_headers = dict(headers)
        if raw_body is not None:
            sent_headers.setdefault("content-type", content_type or "application/octet-stream")
        elif body is not None:
            sent_headers.setdefault("content-type", "application/json")
        if form is not None:
            sent_headers.setdefault("content-type", "application/x-www-form-urlencoded")
        try:
            full = str(httpx.URL(url, params=params)) if params else url
        except (TypeError, ValueError, httpx.InvalidURL):
            full = url
        body_text = (raw_body if raw_body is not None else
                     urlencode(form) if form is not None else None if body is None else jsonlib.dumps(body))
        return poc.capture(resp, method=method, url=full, headers=sent_headers, body=body_text)

    def _bind_body(self, body_inputs) -> tuple[str, str]:
        """VER-088: splice the accepted raw-body experiment's control into its body template at {{input}}, and on a
        write the finding marker at {{marker}}, leaving the rest of the body unchanged. Returns (body, content_type).
        The control value stays recorded in body_inputs, so the proof buckets it like any other input."""
        plan = getattr(self, "_experiment", {}) or {}
        name = plan.get("input_name", "")
        body = plan.get("body") or {}
        if (self.ctx.plan.cls != "injection" or plan.get("kind") not in ("boolean", "timing")
                or plan.get("input_location") != "body"):
            raise ToolError("body_inputs carry only an accepted raw-body injection experiment's control (VER-088)")
        if (not isinstance(body_inputs, dict) or set(body_inputs) != {name}
                or not isinstance(body_inputs.get(name), str) or len(body_inputs[name]) > 8000):
            raise ToolError(f"body input must match the accepted experiment: give only {name} (VER-088)")
        rendered = (body.get("template") or "").replace("{{input}}", body_inputs[name], 1)
        if plan.get("method", "GET") not in SAFE_METHODS:
            marker = "".join(self.ctx.marker or ())
            if not marker:
                raise ToolError("this finding has no marker, so it sends no raw-body write (VER-014)")
            rendered = rendered.replace("{{marker}}", marker, 1)
        return rendered, (body.get("content_type") or "application/octet-stream")

    def _upload_part(self, files) -> tuple | None:
        """VER-089: one multipart file part for an upload. The agent names the field, file name and content type;
        the Verifier fills the file with a small harmless payload carrying the finding marker, so the upload stays
        attributable (VER-014) and readable back, and never uploads a real or operator-supplied file."""
        if not isinstance(files, dict) or len(files) != 1:
            raise ToolError("upload exactly one file part: one form field name to its file name (VER-089)")
        field, spec = next(iter(files.items()))
        if not isinstance(spec, dict) or not isinstance(spec.get("filename"), str) or not spec["filename"]:
            raise ToolError("a file part needs a file name (VER-089)")
        marker = "".join(self.ctx.marker or ())
        if not marker:
            raise ToolError("this finding has no marker, so it sends no upload (VER-014)")
        content = f"verifier harmless test upload {marker}\n".encode()
        content_type = spec.get("content_type") or "application/octet-stream"
        return (str(field), (spec["filename"], content, content_type))

    def _send(self, method, url, headers, params, json, form=None, *, files=None, raw_body=None, content_type=None,
              exempt_path_separators=False):
        kwargs = {}
        if params:
            kwargs["params"] = params
        if json is not None:
            kwargs["json"] = json
        if form is not None:
            kwargs["data"] = form
        if files is not None:
            field, part = files
            kwargs["files"] = {field: part}
        if raw_body is not None:
            kwargs["content"] = raw_body.encode("utf-8") if isinstance(raw_body, str) else raw_body
            headers = {**headers, "content-type": content_type or "application/octet-stream"}
        self.ctx.request_attempted = True       # it may reach the target even without an answer (Controller.observe)
        # Not followed: the agent sees the redirect itself (VER-012) and sends any next hop as its own request.
        return self.ctx.http.request(method, url, headers, purpose="target", follow_redirects=False,
                                     exempt_path_separators=exempt_path_separators, **kwargs)

    def read_source(self, *, path: str, around_line: int | None = None) -> dict:
        if self.ctx.source is None:
            raise ToolError("no source checkout is available for this run", kind="capability")
        try:
            return self.ctx.source.read_window(path, around_line=around_line)
        except SourceAccessError as exc:
            raise ToolError(str(exc)) from exc

    def find_source(self, *, query: str) -> dict:
        if self.ctx.source is None:
            raise ToolError("no source checkout is available for this run", kind="capability")
        try:
            out = self.ctx.source.find(query)
        except SourceAccessError as exc:
            raise ToolError(str(exc)) from exc
        if not out.get("matches"):
            # A symbol or route string never matches a file name; say so instead of an empty answer (VER-050).
            out["note"] = ("find_source matches file names and paths only, not file contents; use search_source to "
                           "find a symbol, route or string inside files")
        return out

    def search_source(self, *, text: str) -> dict:
        """VER-050: literal content search inside the source checkout, under the same confinement as read_source."""
        if self.ctx.source is None:
            raise ToolError("no source checkout is available for this run", kind="capability")
        try:
            return self.ctx.source.search(text)
        except SourceAccessError as exc:
            raise ToolError(str(exc)) from exc
