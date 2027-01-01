"""Deterministic action authority and finite repetition allowances (VER-008, VER-010, VER-011, VER-014, VER-015,
VER-036, VER-043, VER-047, VER-052, VER-056, VER-057, VER-067, VER-078, VER-085, VER-088, VER-089).

ScopeGuard remains the connection authority. Assessment routes and independently
checked request derivations narrow that scope; model plans alone add nothing.
An injection experiment narrows requests to its route and method; under an
own-resource access-control plan its owner may also write to the finding's
routes, and to the POST collection route the assessment names for one of its
record routes, to create the resource it then reads back; the latter is
recorded as a deviation (VER-008, VER-043). Every write carries the
finding's marker and names no existing record in its path (VER-014). The one
exception is a write proof (VER-010): under a plan with a change, another
normal account may send that change to the record the owner's write created
and its read showed with the marker (ctx.owned), and a GET on the change's path
may read what the creating answer returned (ctx.created) when the finding names
no read. Both come from the target's answers (agent/tools.py), never from the
model. A comparison without credentials (VER-057) may also read the random path
next to the finding's that plan_test generated, without credentials. Under an
existing-record plan (VER-067) any identity may GET the record's collection, the
planned path before its placeholder, whose lists show whose record it is. A GET
the finding does not name is admitted without a declaration or evidence, as a
normal test identity or without credentials, also as a page of the proof browser
with scripts that send no write: at most READ_ALLOWANCE different ones per
finding, of which a privileged identity sends at most three. It is marked in the
recorded arguments, so no plan and no proof uses it (VER-008, VER-047). For a finding whose weakness
shows where stored data is rendered or evaluated, one derived POST may create the
test's own record although another file declares it, and for an access-control
finding the owner of the accepted plan, and no one else, may create the record so
(VER-010); the Verifier derives it from
the source checkout itself where the agent sends it, it is sent once, or once
more after an error or a filtered payload, changes no field the sign-in uses
and is no route of the finding (VER-008), unless an injection plan names an observing GET:
then that write may carry the plan's controls into a field of the test
identity's own account that the sign-in does not use, and the Verifier's GET after
each control needs no route of the finding (VER-011).
"""

from __future__ import annotations

import re
from collections import Counter
from urllib.parse import parse_qsl, unquote, urlsplit

from .. import graphql
from ..limits import LimitExceeded, execution_deadline
from ..tools.http import SAFE_METHODS, same_origin
from ..verification_context import _header_name as _header_key
from ..verification_context import path_values, planned_route, record_segment, record_segments
from .derivation import derive_for_plan, derive_for_write, own_record_request, refused_write, request_hint
from .experiments import (
    EXPOSURE_CWES,
    body_id,
    brackets,
    change_sender,
    comparison_plan,
    control_values,
    existing_collection,
    normal_roles,
    privileged_roles,
    take_sink,
    token,
)
from .preparation import REQUEST_GUARD, SIGN_IN, created_ids, entry, refusal
from .tools import ToolError, _strings


def _route_list(routes) -> str:
    """Compact rendering of the routes the controller will accept, for a tool error that the model reads."""
    seen, out = set(), []
    for r in routes:
        key = (r.get("method", "GET"), r.get("path", ""))
        if key in seen:
            continue
        seen.add(key)
        out.append(f"{key[0]} {key[1]}")
        if len(out) == 8:
            break
    return ", ".join(out) if out else "no route in this finding"


def _clip(text: str, limit: int = 200) -> str:
    """A failed action's reason on one line and bounded, for the message that stops a finding."""
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[:limit - 1] + "…"


def _failure_key(name, kind: str, error) -> tuple:
    """The same failure for the stagnation allowance (VER-036): the tool, its category and the stated reason, with
    numbers, case and spacing ignored. A refusal for another reason is a correction, not a repetition."""
    return name or "step", kind, re.sub(r"\d+", "#", " ".join(str(error).lower().split()))[:300]


def _field_names(value) -> list[str]:
    """Every object key of a request body, nested ones included."""
    if isinstance(value, dict):
        return [str(k) for k in value] + [n for v in value.values() for n in _field_names(v)]
    return [n for v in value for n in _field_names(v)] if isinstance(value, (list, tuple)) else []


def sign_in_fields(identities) -> set[str]:
    """VER-008: the field names the run's form logins use, in lower case, as the login named or resolved them."""
    fields = set()
    for ident in identities or []:
        auth = (ident.get("auth") or {}) if isinstance(ident, dict) else {}
        fields.update(str(auth[k]).lower() for k in ("username_field", "password_field") if auth.get(k))
    return fields

OWNER_CREATES = ("the POST that creates this finding's own test record is sent once, as the owner of an accepted "
                 "access-control plan: declare plan_test with owner, then send it as that account; the Verifier takes "
                 "it from the source (VER-008, VER-010)")
READ_ALLOWANCE = 20   # different GETs per finding beyond the requests it names (VER-047)
PRIVILEGED_READS = 3  # of those, as a privileged identity


class Controller:
    def __init__(self, ctx):
        self.ctx = ctx
        self.repetitions = Counter()
        self.failures = 0
        self.failure_reasons = Counter()  # the same failure (_failure_key) three times stops the finding (VER-036)
        self.last_failure = None  # the last failed action and why, named when failures stop the finding
        self.plan = None
        self.source_routes = []
        self.deviations = []  # preparation routes the owner used outside the finding's own (VER-008, VER-043)
        self.prerequisites = []  # reads beyond the requests the finding names (VER-008, VER-047)
        self._privileged_reads = set()  # those a privileged identity sent
        self.own_records = []  # the request that created the test's own record, declared outside its file (VER-008)
        self._own_sent = False  # whether it was sent, also without an answer (VER-014)
        self._own_origin = None  # where the Verifier derived it from, if it did
        self._own_record = None  # that request while the action before() last allowed is answered (observe)
        self._written = None  # what the finding had created before the creating request in progress (VER-085)
        self._prepares = False  # whether that request serves only to create the test's own record
        self._counted = None  # the repetition key the last before() call charged
        self._preparing = None  # the preparation route of the action before() last allowed
        self._experiment_runs = set()  # the declarations whose controls have run, bounded per finding (VER-036)
        self._declaration_token = None  # the agent declaration a Verifier-run template candidate belongs to (VER-011)
        # Non-sink inputs pinned on the first probe of an accepted boolean/timing experiment, so
        # later probes carry the same accompanying fields and only the sink value differs. Reset on
        # every freshly accepted plan.
        self._experiment_shape = None

    def check(self):
        self.ctx.guard.check_window()
        self.ctx.budget.check_time()
        self.ctx.budget.check_finding_cost()
        if self.failures >= 6 or max(self.failure_reasons.values(), default=0) >= 3:
            last = f"; the last: {self.last_failure}" if self.last_failure else ""
            raise LimitExceeded("stagnation", f"repeated tool failures without a usable observation{last}")

    def before_model(self):
        self.check()
        budget = self.ctx.budget
        if budget.requests >= budget.limits.max_requests:
            raise LimitExceeded("requests", "request cap reached")

    def run(self, operation):
        self.check()
        seconds = self.ctx.budget.remaining_time()
        window = self.ctx.guard.remaining_time()
        kind = "window" if window is not None and window <= seconds else "time"
        with execution_deadline(min(seconds, window) if window is not None else seconds, kind=kind):
            result = operation()
        self.check()
        return result

    def _routes(self, change=None):
        """The finding's routes; with `change`, a write of the finding that changes a record (VER-010), also a GET
        on its path, marked derived: it may read only what the owner created, to observe the change."""
        p = self.ctx.plan
        variants = p.verification_context.get("variants", [])
        if p.variant_id:
            variants = [v for v in variants if v["id"] == p.variant_id]
        if variants or p.variant_id:
            routes = [v["request"] for v in variants]
            routes += [{"method": e.method, "path": e.path} for e in p.endpoints
                       if not any(r["method"] == e.method and self._matches(r["path"], e.path) for r in routes)]
        else:
            routes = [{"method": e.method, "path": e.path} for e in p.endpoints]
        for key in ("test_resources", "injection_inputs", "session_checks"):
            routes.extend({"method": r.get("method", "GET"), "path": r["path"]}
                          for r in self.ctx.scope.get(key, []) if r["finding_id"] == p.id)
        routes += [r for r in self.source_routes if not any(
            v["method"] == r["method"] and self._matches(v["path"], r["path"]) for v in routes)]
        routes += getattr(self.ctx, "derived_requests", [])
        if (self.plan or {}).get("kind") == "access-control" and self.plan.get("owner"):
            routes += [{"method": e.method, "path": e.path, "preparation": True}
                       for e in getattr(p, "preparation", ())]
        accepted = self.plan or {}
        collection = existing_collection(accepted.get("path", "")) if accepted.get("existing") else None
        if accepted.get("kind") == "access-control" and collection:
            # VER-067: each account's list of the record's collection shows whose record it is; a GET only.
            routes.append({"method": "GET", "path": collection})
        if accepted.get("kind") == "access-control" and accepted.get("list_path"):
            routes.append({"method": "GET", "path": urlsplit(accepted["list_path"]).path})     # VER-087
        if change and self._names_change(routes, change):
            routes = [*routes, {"method": "GET", "path": change["path"], "derived": True}]
        return routes

    def _names_change(self, routes, change) -> bool:
        return isinstance(change, dict) and any(
            r["method"] in (change.get("method"), "ALL") and self._matches(r["path"], change.get("path", ""))
            for r in routes)

    def _resolved(self, value):
        return value if urlsplit(value).scheme else self.ctx.target_base.rstrip("/") + "/" + value.lstrip("/")

    def _matches(self, template, path):
        return planned_route(self._resolved(template), self._resolved(path))

    def _prerequisite(self, args, method, path):
        """VER-008, VER-047: admit a read the finding does not name, at most READ_ALLOWANCE different ones per
        finding and PRIVILEGED_READS of them as a privileged identity, and mark it in the recorded arguments so
        that later checks know it is none of the finding's requests."""
        if method != "GET":
            raise ToolError("a prerequisite read is a GET only (VER-047)")
        if graphql.writes(method, path, args.get("params")):
            raise ToolError("a mutation is a write, also when sent as GET, and no prerequisite read (VER-086)")
        key = f"{method} {path}"
        privileged = args.get("role") in privileged_roles(self.ctx.identities)
        if key not in self.prerequisites:
            if len(self.prerequisites) >= READ_ALLOWANCE:
                raise ToolError(f"the allowance of {READ_ALLOWANCE} reads beyond this finding's requests is "
                                "exhausted (VER-047)")
            if privileged and key not in self._privileged_reads and len(self._privileged_reads) >= PRIVILEGED_READS:
                raise ToolError(f"a privileged identity reads at most {PRIVILEGED_READS} requests the finding does "
                                "not name; send this read as a normal identity (VER-047)")
            self.prerequisites.append(key)
        if privileged:
            self._privileged_reads.add(key)
        args["prerequisite"] = True

    def _own_carrier(self, name, args, method, path, experiment) -> bool:
        """VER-008, VER-011: whether the derived write declared outside the finding's file (own_record) is used as
        the request that carries an injection experiment's controls: the plan that names it with observe_path, or
        a control the Verifier sends under that accepted plan. The plan's fields must not be ones the sign-in uses,
        so the test identity keeps its session; ToolError names such a field."""
        if getattr(self.ctx.plan, "cls", None) != "injection":
            return False
        if name == "plan_test":
            if not args.get("observe_path"):
                return False
            names = [args.get("input_name"), *(k for v in (args.get("fixed") or {}).values() for k in (v or {}))]
            used = sign_in_fields(self.ctx.identities)
            refused = [n for n in names if isinstance(n, str) and (n.lower() in used or SIGN_IN.search(n))]
            if refused:
                raise ToolError(f"{refused[0]!r} looks like a field the sign-in uses; a write to the test identity's "
                                "own account may change only another field (VER-008)")
            if not args.get("role"):
                # Without an identity there is no own account: the write and its observing GET would go out
                # without a session (as T-035's did in run 50758954267).
                roles = normal_roles(self.ctx.identities)
                raise ToolError("a write to the test identity's own account needs that identity: "
                                + (f"set role to one of {', '.join(roles[:4])} (VER-008)" if roles
                                   else "this run has no test identity, so it has no own account (VER-008)"))
            return True
        plan = self.plan or {}
        return (name == "http_request" and experiment and bool(plan.get("observe_path"))
                and method == plan.get("method", "GET") and self._matches(plan.get("path", ""), path))

    def _derive_for_plan(self, name, args, method, path) -> bool:
        """VER-008: whether the write an injection plan with observe_path names, not derived yet, is now derived by
        the Verifier from the source declaration of the own-record or own-account POST (derivation.derive_for_plan).
        The plan's own refusals for that write come first (a sign-in field, no identity), so a plan that could not
        use it derives nothing; a refused derivation is the plan's refusal."""
        if (name != "plan_test" or method != "POST" or not isinstance(args.get("input_name"), str)
                or not own_record_request(self.ctx, method, self._resolved(path))
                or not self._own_carrier(name, args, method, path, False)):
            return False
        location = {"params": "query"}.get(args.get("input_location"), args.get("input_location"))
        try:
            return derive_for_plan(self.ctx, method=method, path=path,
                                   inputs=[{"location": location, "name": args["input_name"]}]) is not None
        except ValueError as exc:
            raise ToolError(f"{exc} (VER-008)") from exc

    def _own_write_fields(self, args) -> None:
        """VER-008: the write that creates the test's own record, sent as a signed-in identity, may also be the one
        that changes that identity's account, which its path does not tell. So it carries no field the sign-in uses,
        and the test identity keeps its login. Without an identity there is no account to change: creating a user,
        which needs an e-mail address and a password, is sent that way."""
        if not args.get("role"):
            return
        used = sign_in_fields(self.ctx.identities)
        names = [n for k in ("params", "json", "form") for n in _field_names(args.get(k))]
        names += [k for k, _ in parse_qsl(urlsplit(args.get("path", "")).query, keep_blank_values=True)]
        refused = [n for n in names if n.lower() in used or SIGN_IN.search(n) and not REQUEST_GUARD.search(n)]
        if refused:
            raise ToolError(f"{refused[0]!r} looks like a field the sign-in uses, and as {args['role']} this write may "
                            "change that account: leave the field out, or send the request without role if it creates "
                            "a new account or record (VER-008)")

    def _own_record_filtered(self, args, result) -> bool:
        """VER-008: whether the answered own-record write shows the target removed or changed the payload on storage,
        so one further create with an alternative representation is allowed. The write carried the marker in a body
        field (VER-014), the write succeeded, and its recorded response echoes the stored field (its name appears in
        a not-withheld body) yet without the marker, so the stored value is not what was sent. A path-only marker, a
        withheld body, or a response that does not echo the field cannot show this and fails closed (no further
        create)."""
        part = (getattr(self.ctx, "marker", None) or ("",))[0]
        status = result.get("status")
        if not part or type(status) is not int or not 200 <= status < 300 or result.get("body_withheld"):
            return False
        body_values = [v for k in ("params", "json", "form") for v in _strings(args.get(k))]
        if not any(part in v for v in body_values if isinstance(v, str)):
            return False
        excerpt = result.get("body_excerpt") or ""
        if not excerpt or part in excerpt:
            return False
        # The response must echo the field the write set, so this is a read-back of the record and not a reply that
        # simply omits it; the marker is then absent because the stored value was filtered.
        fields = [n for k in ("params", "json", "form") for n in _field_names(args.get(k))]
        return any(name and name in excerpt for name in fields)

    def _creates_as_owner(self, args) -> bool:
        """VER-010: for an access-control finding only the account the accepted plan names as owner creates the test's
        own record; sent by anyone else, or before the plan, it would use up the one create and prove nothing."""
        if getattr(self.ctx.plan, "cls", None) != "access-control":
            return True
        plan = self.plan or {}
        return plan.get("kind") == "access-control" and bool(plan.get("owner")) and args.get("role") == plan["owner"]

    def _derive_for_write(self, name, args, method, path) -> bool:
        """VER-008: whether the write the agent sends, not derived yet, is now derived by the Verifier from its source
        declaration (derivation.derive_for_write). Its own refusals come first (no marker, a sign-in field), so a
        write that would not be sent does not use up the finding's one own record."""
        if (name != "http_request" or method != "POST" or not self._creates_as_owner(args)
                or not own_record_request(self.ctx, method, self._resolved(path))):
            return False
        self._write_allowed(path, args, [])
        self._own_write_fields(args)
        try:
            return derive_for_write(self.ctx, method=method, path=path) is not None
        except ValueError as exc:
            raise ToolError(f"{exc} (VER-008)") from exc

    def _target(self, name, args, experiment=False):
        path = args.get("path", "/")
        method = args.get("method", "GET").upper()
        try:
            parsed = urlsplit(path)
        except ValueError as exc:
            raise ToolError("the path is not a parseable URL path") from exc
        url = path if parsed.scheme else self.ctx.target_base.rstrip("/") + "/" + path.lstrip("/")
        decision = self.ctx.guard.authorize(url, "target")
        if not decision.allowed:
            raise ToolError(f"request refused — out of scope: {decision.reason}")
        if not same_origin(url, self.ctx.target_base):
            raise ToolError("the finding's requests must use its target origin")
        # VER-047: a harmless read the finding's own request needs but the assessment never names (a CSRF
        # token, a CAPTCHA id, a nonce). It is in scope and on the target origin (checked above), a GET only,
        # and bounded per finding. It is recorded for the report but authorises no finding route, so the
        # route, plan, write and proof checks below never see it.
        if name == "http_request" and args.get("prerequisite"):
            self._prerequisite(args, method, path)
            return
        # VER-057: the comparison without credentials also requests the random path next to the finding's that
        # plan_test generated; in scope and on the target origin (checked above), a GET without credentials, and it
        # authorises no route. The other two requests of the comparison pass the checks below like any read.
        plan = self.plan or {}
        if name == "http_request" and args.get("comparison") and plan.get("control_path") == path:
            if method != plan.get("method", "GET") or args.get("role") or not comparison_plan(plan):
                raise ToolError("the random path of a comparison is read once without credentials (VER-057)")
            return
        # VER-011: the GET an accepted experiment reads after each control, which only the Verifier sends
        # (tools.experiment_requests); in scope and on the target origin (checked above), it authorises no route.
        if name == "http_request" and args.get("observing") is not None:
            if method != "GET" or not plan.get("observe_path") or plan["observe_path"] != path:
                raise ToolError("an observing request is the GET the accepted experiment names in observe_path "
                                "(VER-011)")
            return
        route_path = path
        change = args.get("change") if name == "plan_test" else (self.plan or {}).get("change")
        if name == "plan_test" and change and not self._names_change(self._routes(), change):
            writes = [r for r in self._routes() if r.get("method") not in SAFE_METHODS]
            raise ToolError("change must be a write request this finding names"
                            + (f"; writes it names: {_route_list(writes)}" if writes else ""))
        matching = [r for r in self._routes(change) if (r["method"] in (method, "ALL")
                    or r["method"] == "PAGE" and method == "GET")
                    and self._matches(r["path"], route_path)]
        if matching and all(r.get("preparation") for r in matching):
            if name != "http_request" or args.get("role") != (self.plan or {}).get("owner"):
                raise ToolError("preparation is only for the accepted test resource owner")
            self._preparing = f"{method} {matching[0]['path']}"   # a deviation once it is answered (observe)
        if not matching:
            routes = self._routes(change)
            if (method not in SAFE_METHODS and (getattr(self.ctx, "safe", True) or getattr(self.ctx, "read_only", True))
                    and getattr(self.ctx, "ask_writes", None) is None):
                # The run sends no write whatever its route (VER-030), so that is the reason the agent can act on.
                raise ToolError(f"{method} is disabled in safe/read-only mode (VER-014/030), and no operator can "
                                f"allow it in this run; "
                                f"{refused_write(self.ctx, method, route_path.split('?', 1)[0] or '/')}. "
                                f"Requests this finding may send: {_route_list(routes)}")
            if (self._derive_for_plan(name, args, method, route_path)
                    or not experiment and self._derive_for_write(name, args, method, route_path)):
                matching = [r for r in self._routes(change) if r["method"] == method and r.get("resolved_for")
                            and self._matches(r["path"], route_path)]
        if not matching:
            routes = self._routes(change)
            if (name in ("http_request", "browser_check") and method == "GET"
                    and getattr(self.ctx.plan, "cwe", "") not in EXPOSURE_CWES):
                # VER-008, VER-047: a read the finding does not name needs no declaration and no evidence. It is
                # in scope and on the target origin (checked above), bounded per finding, and no route of the
                # finding, so no plan and no proof uses it. An exposure finding reads nothing of its own
                # (agent/tools.py).
                self._prerequisite(args, method, path)
                return
            hint = request_hint(self.ctx, getattr(self.ctx, "agent_history", [])) if not routes else None
            if (not hint and method == "POST" and (name == "http_request" or name == "plan_test"
                                                   and args.get("observe_path"))
                    and own_record_request(self.ctx, method, self._resolved(route_path))):
                hint = (OWNER_CREATES if getattr(self.ctx.plan, "cls", None) == "access-control" else
                        "the POST that creates this finding's own test record, or stores a value in the test "
                        "identity's own account, can be evidenced: read_source the file that declares it, then "
                        "derive_request citing that step (VER-008)")
            raise ToolError("request has no matching route in this finding or its operator-declared resources; "
                            f"allowed: {_route_list(routes)}" + (f"; {hint}" if hint else ""))
        # VER-008: the request that creates the test's own record, declared outside the finding's file, is sent
        # once with http_request; it is no route of the finding, so no plan and no rendered page uses it.
        own_write = all(r.get("own_record") for r in matching)
        # VER-008, VER-011: under an injection plan with an observing GET, the derived write may carry the controls
        # into a field of the test identity's own account; then it is the experiment's request, not preparation.
        carrier = own_write and self._own_carrier(name, args, method, route_path, experiment)
        if carrier and experiment:
            self.ctx.own_record_used = True
        if own_write and not carrier:
            if name != "http_request":
                raise ToolError("the request that creates the test's own record is sent with http_request; it is "
                                "no test plan and no page to render (VER-008); an injection plan may carry its "
                                "controls in it only with observe_path, the GET that shows what it stored (VER-011)")
            if not self._creates_as_owner(args):
                raise ToolError(OWNER_CREATES)
            if self._own_sent and not getattr(self.ctx, "own_record_retry", False):
                raise ToolError("the finding's own test record is created once (VER-008)")
            self._own_write_fields(args)
            self._own_origin = next((r["reason"] for r in matching if r.get("resolved_for")), None)
            self._own_record = f"{method} {urlsplit(route_path).path}, declared in {matching[0].get('source_file')}"
        if name != "plan_test" and all(r.get("derived") for r in matching) and not self._created(change, path):
            # The GET on a change's path counts for the write proof only on the record the owner created
            # (VER-010); on any other record it is a read the finding does not name (VER-047).
            if getattr(self.ctx.plan, "cwe", "") in EXPOSURE_CWES:
                raise ToolError("a GET the finding does not name may read only the record the owner created "
                                "(VER-010)")
            self._prerequisite(args, method, path)
            return
        # Under a change plan another normal account, or a request without credentials, writes the second marker to
        # what the owner created (VER-010). The record decides what may be changed, not the sender; a privileged
        # account still only reads.
        plan = self.plan or {}
        change_write = bool(name == "http_request" and change and method == change["method"]
                            and (not args.get("role") or args["role"] in normal_roles(self.ctx.identities)
                                 and args["role"] != plan.get("owner")) and self._matches(change["path"], route_path))
        if name == "http_request" and graphql.writes(method, path, args.get("params")) and not any(
                r["finding_id"] == self.ctx.plan.id and r["path"] == path and r.get("method", "GET") == method
                for r in self.ctx.scope.get("test_resources", [])):
            named = change_write and isinstance(change, dict) and change.get("id_field")
            if named and body_id(args, named) not in (getattr(self.ctx, "owned", None) or set()):
                # VER-010, VER-014: a change that names its record in the body may name only the owner's.
                raise ToolError("the change may name only the record the owner created: put the identifier its "
                                f"creating answer returned, and the owner's read showed with the marker, in the "
                                f"{named!r} body field (VER-010, VER-014)")
            sender = change_sender(getattr(self.ctx, "agent_history", None) or [], plan) if change_write else None
            if sender is not None and sender != (args.get("role") or ""):
                raise ToolError(f"{sender or 'a request without a role'} already sent this plan's change; declare the "
                                "plan again for another sender, so that each has a second_marker of its own (VER-010)")
            if change_write and self._created(change, path) and not self._created(change, path, "owned"):
                raise ToolError(f"read this record back as {plan.get('owner')} first: the change is sent only after "
                                "the owner's read under this plan showed the record with the marker; then send the "
                                "change again (VER-010)")
            self._write_allowed(path, args, matching, created=change_write and self._created(change, path, "owned"))
        # Under an own-resource plan the owner, and only the owner, may also write to the finding's routes (VER-010).
        owner_write = (name == "http_request" and self.plan and self.plan.get("owner") and method not in SAFE_METHODS
                       and args.get("role") == self.plan["owner"])
        # VER-067: under an existing-record plan, the GET of the record's collection, whose lists show the owner.
        # VER-087: and the list the plan names.
        listing = (name == "http_request" and method == "GET" and bool(self.plan) and bool(self.plan.get("existing"))
                   and (urlsplit(route_path).path.rstrip("/") == existing_collection(self.plan.get("path", ""))
                        or path == self.plan.get("list_path")))
        if (name == "http_request" and plan.get("owner") and not owner_write and not change_write
                and graphql.post_read(plan) and method == "POST" and not graphql.reads_by_post(plan, args)):
            # VER-086, VER-010: the plan's POST only reads; no one but the owner sends a mutation to its endpoint.
            raise ToolError("under this plan another identity sends only the GraphQL query it reads with; the "
                            f"mutation that creates the record is {plan['owner']}'s (VER-010, VER-086)")
        owner_query = (args.get("json") or {}).get("query") if owner_write and not change_write else None
        if owner_query is not None and not graphql.reads_only(owner_query):
            # VER-086: the owner's creating mutation shares the read's endpoint but carries its own arguments, not
            # the read operation's declared input. _write_allowed above checked its marker and that it names no
            # existing record, so the read-variant gate below does not apply to it.
            return
        if (name != "plan_test" and self.plan
                and (self.plan.get("kind") in ("boolean", "timing", "access-control") or self.plan.get("resource"))
                and not owner_write and not change_write and not listing and not own_write and (
            not self._matches(self.plan["path"], route_path) or method != self.plan.get("method", "GET")
        )):
            # Name the plan's request and the way out, so the agent does not try the refused request again.
            raise ToolError(f"request does not match the accepted test plan "
                            f"({self.plan.get('method', 'GET')} {_clip(self.plan['path'], 120)}); send that request, "
                            f"or declare a new plan_test for another request of this finding")
        if name == "http_request" and self.plan:
            plan = self.plan
            if plan.get("kind") in ("boolean", "timing"):
                supplied = {k: dict(args.get(k) or {}) for k in ("params", "json", "form", "path_inputs",
                                                                 "headers", "body_inputs")}
                pairs = parse_qsl(parsed.query, keep_blank_values=True)
                query_names = [k for k, _ in pairs] + list(supplied["params"])
                if len(query_names) != len(set(query_names)):
                    raise ToolError("experiment requests cannot contain duplicate query inputs")
                supplied["params"].update(pairs)
                location = {"path": "path_inputs", "header": "headers", "body": "body_inputs"}.get(
                    plan["input_location"], plan["input_location"])
                rest = dict(supplied[location])
                controls = list(control_values(plan).values())
                # The sink, an operator object rebuilt from bracket notation in a query parameter (VER-011).
                sink = take_sink(rest, plan["input_name"], brackets(plan))
                if sink is None or token(sink) not in {token(v) for v in controls}:
                    values = ", ".join(repr(str(v)[:60]) for v in controls)
                    raise ToolError(
                        "request must carry the accepted experiment's sink value; "
                        f"send {plan['input_name']!r} in {plan['input_location']} with one of {values}"
                    )
                # Everything except the sink is the request's "shape"; pin it on the first probe and
                # require every subsequent probe to match. This lets the agent fulfil an endpoint's
                # other required fields (a rating next to the vulnerable comment) without opening the
                # door to varying them between baseline, positive and negative — which would make the
                # proof compare answers that differ for the wrong reason (VER-011).
                shape = {k: tuple(sorted((kk, str(vv)) for kk, vv in v.items())) for k, v in supplied.items()
                         if k != location}
                shape[location] = tuple(sorted((kk, str(vv)) for kk, vv in rest.items()))
                if self._experiment_shape is None:
                    self._experiment_shape = shape
                elif shape != self._experiment_shape:
                    expected = {k: dict(v) for k, v in self._experiment_shape.items() if v}
                    raise ToolError(
                        "experiment requests must keep the non-sink fields identical across all probes "
                        f"so the comparison rests on the sink alone; first probe used {expected}"
                    )
            if plan.get("kind") == "access-control" and plan.get("resource"):
                resource = next((r for r in self.ctx.scope.get("test_resources", [])
                                 if r["finding_id"] == self.ctx.plan.id and r["id"] == plan.get("resource")), None)
                if (parsed.query != urlsplit(plan["path"]).query or resource is None
                        or any((args.get(k) or {}) != (resource.get(k) or {})
                                           for k in ("params", "json", "form"))):
                    raise ToolError("request must use the accepted access-control resource inputs")
                if (args.get("role") or "anonymous") not in resource["allowed_roles"] + resource["denied_roles"]:
                    raise ToolError("request role is not declared for the accepted resource")
        # Variant inputs are the sinks the finding claims.
        # - plan_test only declares intent (its query lives in a fragment the tool does not send), so it may
        #   not name inputs outside the declared sinks, but need not carry them: supplied ⊆ declared.
        # - an actual request (http_request, browser_check) must exercise every declared sink; fulfilling an
        #   endpoint's unrelated required fields (a rating next to the vulnerable comment, a CSRF token next
        #   to the vulnerable url) is normal and allowed: declared ⊆ supplied, extras permitted.
        declared: list[str] = []
        for r in matching:
            if "inputs" not in r:
                return
            names = {"query": set(), "json": set(), "form": set(), "path": set(), "header": set(), "body": set()}
            for i in r["inputs"]:
                if i["location"] in names:
                    names[i["location"]].add(_header_key(i["name"]) if i["location"] == "header" else i["name"])
                    declared.append(f"{i['location']}:{i['name']}")
            query = {k for k, _ in parse_qsl(urlsplit(path).query)} | set(args.get("params") or {})
            if name == "browser_check":
                query |= {k for k, _ in parse_qsl(urlsplit(urlsplit(path).fragment).query)}
            # A path input is supplied by path_inputs or, like a query input in the URL, by a concrete segment at
            # its placeholder in the route. A plan names the record or file it tests by such a segment; that fills
            # the route the finding names and adds no input to it, so it counts against a plan's declared inputs
            # only when the plan names it in path_inputs. Otherwise a plan whose form needs a concrete path, such
            # as the comparison without credentials (VER-057), could not be declared on a route with a placeholder.
            filled = set(path_values(self._resolved(r["path"]), self._resolved(path)))
            supplied = {"query": query, "json": set(args.get("json") or {}), "form": set(args.get("form") or {}),
                        "path": set(args.get("path_inputs") or {}) | (filled if name != "plan_test" else set()),
                        "header": {_header_key(h) for h in (args.get("headers") or {})},
                        "body": set(args.get("body_inputs") or {})}
            keys = ("query", "json", "form", "path", "header", "body")
            if name == "plan_test":
                if all(graphql.within(supplied[k], names[k]) for k in keys):
                    return
            elif all(graphql.supplies(names[k], supplied[k]) for k in keys):
                return
        seen = []
        for d in declared:
            if d not in seen:
                seen.append(d)
        allowed = ", ".join(seen[:8]) if seen else "no inputs declared"
        verb = "may only use" if name == "plan_test" else "must carry"
        raise ToolError(f"request {verb} the finding's declared variant inputs: {allowed}")

    def _created(self, change, path, which="created") -> bool:
        """Whether every record `path` names is one the owner's write created in this finding (VER-010):
        `created`, returned by its creating answer, or `owned`, which the owner's read then showed with its
        marker."""
        segments = record_segments(change["path"], path) if isinstance(change, dict) else []
        ids = getattr(self.ctx, which, None) or set()
        return bool(segments) and all(unquote(s) in ids for s in segments)

    def _write_allowed(self, path, args, matching, *, created=False):
        """VER-014: a write carries the finding's marker, so what it changes can be found and attributed, and
        names no existing record by its identifier in the URL path, since that record may belong to someone
        else. An operator-declared test resource is exempt, and `created`: the change of a record the owner's
        write created in this finding (VER-010). An identifier in a body is checked only for a change plan's
        id_field (before); elsewhere identifiers in a body are not recognised."""
        part = (getattr(self.ctx, "marker", None) or ("",))[0]
        if not part:
            raise ToolError("this finding has no marker, so it sends no write (VER-014)")
        sent = [path, *(v for k in ("params", "json", "form", "headers") for v in _strings(args.get(k)))]
        # VER-089/VER-088: an upload carries the marker in the file content the Verifier generates
        # (AgentTools._upload_part), and a raw-body write at its {{marker}} placeholder (AgentTools._bind_body), not
        # in an argument the agent sets, so a files or body_inputs request is marker-bearing by construction.
        if not args.get("files") and not args.get("body_inputs") and not any(
                part in v for v in sent if isinstance(v, str)):
            raise ToolError(f"a write must carry {part} in its path or a value, so the change can be found "
                            "(VER-014)")
        segment = next(filter(None, (record_segment(r["path"], path) for r in matching)), None)
        if segment is not None and not created:
            raise ToolError(f"a write must not name an existing record in its path ({segment[:80]!r}): it may "
                            "create, never change what may belong to someone else; only under a change plan may "
                            "another normal account, or a request without a role, change the record the plan's owner "
                            "created (VER-010, VER-014)")

    def _key(self, name, args):
        args = dict(args)
        if name == "plan_test":
            args = {k: v for k, v in args.items() if k not in ("strategy", "hypothesis")}
        if name in ("http_request", "browser_check"):
            args["method"] = args.get("method", "GET").upper()
            args["role"] = args.get("role") or None
            for field in ("params", "json", "form", "headers"):
                if not args.get(field):
                    args.pop(field, None)
            # Equivalent query ordering and spelling of URL encoding cannot buy extra attempts.
            path = args.get("path", "/")
            parsed = urlsplit(path if urlsplit(path).scheme else
                              self.ctx.target_base.rstrip("/") + "/" + path.lstrip("/"))
            query = parse_qsl(parsed.query, keep_blank_values=True)
            query.extend((k, str(v)) for k, v in (args.pop("params", {}) or {}).items())
            args["path"] = parsed._replace(query="").geturl()
            args["query"] = sorted(query)
        return token([name, args])

    def _rendered(self, args):
        """VER-009: a browser_check that renders a recorded response sends nothing, so it is checked as the
        request that produced that response at its route, which these checks allowed when it was sent; a write's
        answer can then be rendered although the finding names no GET there. Any other browser_check is checked
        as the GET it navigates. The tool still requires a kept, complete page of that step (_render_document)."""
        n, history = args.get("response_step"), getattr(self.ctx, "agent_history", None) or []
        step = history[n - 1] if type(n) is int and 1 <= n <= len(history) else {}
        sent, result = step.get("args") or {}, step.get("result") or {}
        if (step.get("tool") != "http_request" or result.get("error") or not sent.get("path")
                or urlsplit(self._resolved(sent["path"])).path != urlsplit(self._resolved(args.get("path", "/"))).path):
            return args
        return sent

    def before(self, name, args, *, experiment=False):
        self._counted = self._preparing = self._own_record = self._written = None
        self.check()
        if name == "http_request" and not experiment and not any(
                r["finding_id"] == self.ctx.plan.id for r in self.ctx.scope.get("test_resources", [])):
            # VER-086: the recorded step and every check see each argument of a GraphQL operation as one input. A
            # request the operator declares stays as declared.
            args.update(graphql.canonical(name, args, (getattr(self.ctx, "marker", None) or ("",))[0]
                                          if str(args.get("method", "GET")).upper() == "POST" else ""))
        if name in ("http_request", "browser_check", "plan_test"):
            if not experiment and (reason := refusal(self.ctx, name, args)):
                raise ToolError(reason)
            self._target(name, self._rendered(args) if name == "browser_check" else args, experiment)
        key = self._key(name, args)
        if experiment:
            # The accepted plan's generated controls keep their own repetition namespace, scoped to that plan's
            # token, so the agent's earlier diagnostic probes of the same values do not consume the proof's
            # budget, and a revised plan gets a fresh namespace rather than inheriting the aborted one's spent
            # budget. Sending the same accepted plan's controls again reaches the allowance. The cap below bounds
            # the finding's distinct experiments; it counts the agent's own declarations, keyed by the declaration
            # token, not the up-to-three template candidates the Verifier runs for one of them (VER-011), which
            # share that declaration's slot, so a declaration's column-count corrections do not each spend an
            # experiment and revisions still cannot send controls without end (VER-010, VER-036).
            plan_key = token(self.plan)
            group = self._declaration_token or plan_key
            if group not in self._experiment_runs:
                if len(self._experiment_runs) >= 3:
                    raise LimitExceeded("stagnation",
                                        "the finding's experiment allowance is exhausted (at most three)")
                self._experiment_runs.add(group)
            key = token(["experiment-control", plan_key, key])
        is_write = name == "http_request" and graphql.writes(args.get("method", "GET"), args.get("path"),
                                                             args.get("params"))
        # A write is capped at a single send so it cannot repeat a state change (VER-014). The one exception is
        # the probe of an accepted boolean/timing experiment: the proof needs each declared control at least
        # twice (tools.experiment_requests emits two, experiments.injection_check requires >= 2 per group), and
        # _target has already pinned this write to the plan's route, method and a declared sink value, so the
        # repeat reaches no new state. Without it a write injection (e.g. a login SQLi) can never be proven
        # (VER-011, VER-030).
        experiment_write = is_write and (self.plan or {}).get("kind") in ("boolean", "timing")
        allowance = 1 if is_write and not experiment_write else 2
        if self._own_record and self.repetitions[key] >= allowance:
            # VER-008: the one further create is a corrected one; the same request again would change nothing.
            raise ToolError("this create was already tried in this form; send it only corrected, changed as the answer "
                            "calls for (VER-008)")
        if self.repetitions[key] >= allowance:
            raise LimitExceeded("stagnation", "action repetition allowance exhausted; no further execution")
        self.repetitions[key] += 1
        self._counted = key
        self._prepares = bool(self._own_record or self._preparing)
        owner = (self.plan or {}).get("owner")
        if self._prepares or (name == "http_request" and args.get("method", "GET").upper() == "POST"
                              and not experiment and (not owner or args.get("role") == owner)
                              and not graphql.reads_by_post(self.plan or {}, args)):
            self._written = set(getattr(self.ctx, "written", None) or ())
        if self._own_record:
            # VER-008, VER-014: sent, whatever comes back; a derivation alone, such as one with a wrong prefix, uses
            # nothing up, so the agent can still derive the right path.
            self._own_used_before = getattr(self.ctx, "own_record_used", False)
            self._own_retry_before = getattr(self.ctx, "own_record_retry", False)
            self.ctx.request_attempted = False      # set by AgentTools._send
            self._own_sent = self.ctx.own_record_used = True
            # VER-008: this send consumes the one further create a filtered first write allowed; no third.
            self.ctx.own_record_retry = False

    def refuse(self, name=None, error=None):
        """A tool call the step contract refused (steps.py): nothing ran, and it counts as a failed action."""
        self._counted = None
        self.failures += 1
        self.failure_reasons[_failure_key(name, "schema", error or "not a valid step")] += 1
        self.last_failure = _clip(f"{name or 'step'} refused: {error or 'not a valid step'}")

    def observe(self, name, args, result, *, candidate=False):
        if self._preparing and type(result.get("status")) is int and self._preparing not in self.deviations:
            self.deviations.append(self._preparing)
        if self._own_record and type(result.get("status")) is int:
            self.own_records.append(self._own_record)   # answered: sent, whatever the status (VER-014)
            if self._own_origin:
                result["derived"] = self._own_origin    # VER-008: the result shows where the write came from
            # VER-008: an answer that shows the target removed or changed the payload, or is an error, lets the agent
            # send the create once more: with a harmless alternative representation, or corrected. Granted only after
            # the first own-record write, not after the further one.
            if not self._own_retry_before and result["status"] >= 400:
                self.ctx.own_record_retry = True
                result["create_failed"] = ("the target answered this create with an error; if the answer or a read "
                                           "shows what it lacks, you may send it once more, corrected (VER-008)")
            elif not self._own_retry_before and self._own_record_filtered(args, result):
                self.ctx.own_record_retry = True
                result["stored_filtered"] = ("the created record does not hold the payload, so the target removed or "
                                             "changed it on storage; you may send this create once more with a "
                                             "harmless alternative representation of the same payload (VER-008)")
        if self._own_record and result.get("error") and not getattr(self.ctx, "request_attempted", False):
            # VER-008: the tool refused the request before anything went out, such as a write as a privileged account
            # (VER-041); it created nothing, so the corrected request may still be sent.
            self._own_sent, self.ctx.own_record_used = False, self._own_used_before
            self.ctx.own_record_retry = self._own_retry_before
        shared = getattr(self.ctx, "preparations", None)
        if shared is not None and self._written is not None and type(result.get("status")) is int:
            ids = created_ids(self.ctx, self._written)
            # VER-085: any other POST of the finding, such as a login, counts only where it returned a new record.
            if self._prepares or ids:
                shared.record(entry(self.ctx, args, result, ids=ids, reads=self.prerequisites,
                                    filtered=self._own_record_filtered(args, result)))
        self._preparing = self._own_record = self._written = None
        # An answered target request is an observation even when HTTP reports an error. It may show a
        # missing runtime prerequisite; it never proves or disproves the finding by itself.
        failed = bool(result.get("error"))
        if failed:
            self.failures += 1
            kind = result.get("error_kind", "refused")
            key = _failure_key(name, kind, result["error"])
            self.failure_reasons[key] += 1
            self.last_failure = _clip(f"{name} ({kind}): {result['error']}")
            result["recovery"] = {"category": kind, "attempts_left": max(0, min(
                3 - self.failure_reasons[key], 6 - self.failures)),
                "next": "correct the arguments or use recorded evidence; missing capabilities require an "
                        "inconclusive result, not retries; this feedback grants no permission"}
            if name == "plan_test" and self._counted is not None:
                # A rejected plan executed nothing, and its key leaves out the strategy it was rejected for:
                # the corrected plan keeps the allowance. The same rejection three times still stops the finding.
                self.repetitions[self._counted] -= 1
        elif name == "plan_test":
            if result.get("accepted"):
                self.failures = 0
                self.failure_reasons.clear()
                self.last_failure = None
                self.plan = result.get("experiment") or args
                self._experiment_shape = None   # a fresh plan pins its own shape on the next probe
                if not candidate:
                    # A new agent declaration opens an experiment slot; a template candidate the Verifier
                    # runs for the current declaration (loop.run_read_experiment) stays in its slot (VER-011).
                    self._declaration_token = token(self.plan)
        else:
            self.failures = 0
            self.failure_reasons.clear()
            self.last_failure = None
            # Only the nearest preceding literal route at the evidenced source location.
            # Source text narrows the operator's scope; model prose never supplies a route.
            if name == "read_source" and args.get("path") == (self.ctx.plan.instance or "").rsplit(":", 1)[0]:
                pattern = (r'(?m)^\s*(?:(?:app|router)\.)?(get|post|put|patch|head|options)'
                           r'''\(\s*['"](/[^'"\s]{0,500})['"]''')
                location = (self.ctx.plan.instance or "").rsplit(":", 1)[-1]
                text = result.get("text", "")
                candidates = [m for m in re.finditer(pattern, text, re.IGNORECASE)
                              if location.isdigit() and 0 <= int(location)
                              - (result.get("start_line", 1) + text[:m.start()].count("\n")) <= 40]
                for match in candidates[-1:]:
                    route = {"method": match[1].upper(), "path": match[2]}
                    if route not in self.source_routes and len(self.source_routes) < 4:
                        self.source_routes.append(route)
