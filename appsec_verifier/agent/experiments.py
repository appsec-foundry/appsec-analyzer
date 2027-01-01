"""Declared experiments and observations over recorded answers (VER-008, VER-010, VER-011, VER-013, VER-041,
VER-049, VER-053, VER-054, VER-055, VER-057, VER-061, VER-066, VER-067, VER-078, VER-086, VER-087, VER-088)."""

from __future__ import annotations

import html
import json
import re
import secrets
from urllib.parse import parse_qsl, unquote, urlsplit

from .. import graphql
from ..planning import STRATEGY_SCHEMA
from ..verification_context import _PLACEHOLDER, planned_route, record_segments, route_matches

SCALAR = {"type": ["string", "number", "boolean"], "maxLength": 4000}

# VER-053: tokens that mark a database, NoSQL or XPath engine error, as opposed to a generic server failure or a
# validation message. Only membership of this class, never the error text, decides the engine-error proof.
_ENGINE_ERROR = re.compile(
    r"SQLITE_ERROR|unrecognized token|near \"[^\"]*\": syntax error|incomplete input|"
    r"you have an error in your SQL syntax|SQL syntax|syntax error at or near|"
    r"unterminated quoted string|quoted string not properly terminated|ORA-\d{5}|SQLSTATE\[|"
    # Error tokens only, never a bare DBMS name (MySQL, MariaDB, PostgreSQL): those are ordinary words in page
    # prose and in the page frame (DVWA renders "PHP/MySQL"), so a constant one would mark the balanced control an
    # engine error too and fail the proof closed. Real syntax errors stay covered by their phrases above.
    r"PG::|psycopg|sqlalchemy|SQLException|"
    # Microsoft SQL Server, H2 and Db2 name a syntax error in words of their own.
    r"Unclosed quotation mark|Incorrect syntax near|Syntax error in SQL statement|DB2 SQL error|SQLCODE=-?\d+|"
    r"XPathException|Invalid XPath|xmlXPathEval|XPST\d{4}|XPTY\d{4}|Saxon|"
    r"MongoError|BSONError|E11000|\$regex|Regular expression is invalid|"
    r"unknown (?:top level )?operator \$|"
    # VER-053: template-engine and code-evaluation parse errors, for the engine-error form of template and
    # code-evaluation injection. Broad tokens (SyntaxError, Unexpected token) are safe here: engine_error_signature
    # runs only for an error-probe control, and a balanced counterpart that also raises one fails the proof closed.
    # Library-specific tokens only: a bare engine name (Twig, Velocity, Handlebars, Mako) is an ordinary word in
    # page text such as a product name.
    r"TemplateSyntaxError|jinja2|Twig\\Error|Twig_Error|freemarker\.core|FreeMarker template error|"
    r"org\.apache\.velocity|ParseErrorException|org\.thymeleaf|TemplateProcessingException|"
    r"SpelParseException|SpelEvaluationException|SmartyCompilerException|Smarty error|"
    r"Liquid::SyntaxError|Liquid syntax error|Parse error on line|mako\.exceptions|"
    r"unexpected end of template|unexpected '%\}'|unexpected '\}\}'|"
    r"SyntaxError|invalid syntax|unexpected EOF|Unexpected token|Unexpected end of input",
    re.IGNORECASE,
)

# VER-053: a stack frame raised inside a database, NoSQL or ORM query layer, for a server error (a stack-trace
# page) that carries no parser message, as some handlers render it. A frame naming a driver's or ORM's query path
# ties the error to the interpreter; the break/balance asymmetry (_error_probe_check) shows the quote changed the
# syntax, so this signal confirms only gated by it. Query-path segments, never a bare driver name, so a product
# name or a data field mentioning a driver is not an engine error.
_DRIVER_STACK = re.compile(
    r"sequelize[\\/]lib[\\/]dialects[\\/]\w+[\\/]query"
    r"|node_modules[\\/](?:mysql2?|pg|sqlite3|better-sqlite3|mariadb|tedious|oracledb|mongodb|mongoose)[\\/]"
    r"|typeorm[\\/]driver[\\/]|knex[\\/]lib[\\/](?:execution|dialects)"
    r"|django[\\/]db[\\/]backends[\\/]|psycopg2?[\\/]|org\.hibernate\.|java\.sql\.SQLException|com\.mysql\.cj",
    re.IGNORECASE,
)
# The body must read as a stack trace, so a driver path quoted in ordinary prose is not taken for one.
_STACK_FRAME = re.compile(r"\bat\s|:\d+:\d+\)|\.js:\d+|line \d+|File \"")


def _unescaped(text: str) -> str:
    """An answer's text with the quotes and backslashes that a JSON string or an HTML page escapes restored, so an
    engine's message reads as the engine wrote it: `near \\"UNION\\"` in JSON and `near &quot;UNION&quot;` in a page
    are the same error as `near "UNION"`."""
    return html.unescape(text).replace('\\"', '"').replace("\\'", "'").replace("\\\\", "\\")


def engine_error_signature(text: str) -> bool:
    """VER-053: whether a response body carries a database, NoSQL or XPath engine error, also inside a JSON string
    or an HTML page. Only this, not the error text, decides the engine-error proof; the text stays owner-only
    evidence (agent/tools.py, VER-016)."""
    if not text:
        return False
    unescaped = _unescaped(text)
    if _ENGINE_ERROR.search(unescaped) is not None:
        return True
    # VER-053: a message-less server error whose stack is raised in the query layer (agent/experiments.py).
    return _STACK_FRAME.search(unescaped) is not None and _DRIVER_STACK.search(unescaped) is not None


# VER-011: what else tells that a declared template does not form a valid statement. A UNION of the wrong width is
# a semantic error that the engine-error class above leaves out, as most engines word it without a syntax token.
# These phrases only name a failed control in the agent's feedback and choose the next template candidate; they
# never decide a proof, so the engine-error proof (VER-053) stays as it is.
_COLUMN_COUNT = re.compile(
    r"different number of columns|must have the same number of columns|do not have the same number of result "
    r"columns|must have an equal number of expressions|column count does not match",
    re.IGNORECASE,
)


def template_error_signature(text: str) -> bool:
    """Whether an answer shows that the template did not form a valid statement: an engine error (VER-053) or a
    column-count error. For the feedback and the choice of the next template candidate only (VER-011)."""
    return engine_error_signature(text) or (bool(text) and _COLUMN_COUNT.search(_unescaped(text)) is not None)


# VER-066: an evaluator's own words for a name it does not know, in JavaScript, Python, Ruby and PHP. Together with
# the fresh name the control sent, such text ties the failure to the evaluation of that name.
_NAME_ERROR = re.compile(
    r"is not defined|ReferenceError|NameError|undefined local variable or method|uninitialized constant|"
    r"undefined constant",
    re.IGNORECASE,
)


def name_error_signature(text: str, names) -> bool:
    """VER-066: whether an answer shows the evaluator's error for one of the fresh unknown `names` the name test
    sent, also inside a JSON string or an HTML page. Only this class reaches the model; the text stays owner-only."""
    if not text:
        return False
    unescaped = _unescaped(text)
    return _NAME_ERROR.search(unescaped) is not None and any(name in unescaped for name in names)


def _candidates(template: dict) -> dict:
    return {"anyOf": [template, {"type": "array", "minItems": 1, "maxItems": 3, "uniqueItems": True,
                                 "items": template}]}


PLAN_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["kind", "hypothesis", "path"],
    "properties": {
        "kind": {"enum": ["boolean", "timing", "access-control", "control", "execution", "session"]},
        "hypothesis": {"type": "string", "minLength": 10, "maxLength": 1000},
        "variant": {"type": "string", "maxLength": 80},
        # Optional free-text rationale (e.g. for a revised template); ignored by every check, it lets a
        # resubmitted plan carry its reason without tripping additionalProperties.
        "note": {"type": "string", "maxLength": 2000},
        "path": {"type": "string", "minLength": 1, "maxLength": 2000},
        "method": {"enum": ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH"]},
        "input_location": {"enum": ["params", "query", "json", "form", "path", "header", "body"]},
        "input_name": {"type": "string", "minLength": 1, "maxLength": 128},
        # VER-088: a raw request body (XML, SOAP, XML-RPC). The control is spliced at one {{input}} placeholder in
        # the template, and on a write the finding marker at one {{marker}} placeholder; the rest stays unchanged.
        "body": {
            "type": "object", "additionalProperties": False, "required": ["template", "content_type"],
            "properties": {"template": {"type": "string", "minLength": 1, "maxLength": 8000},
                           "content_type": {"type": "string", "minLength": 1, "maxLength": 100}},
        },
        # The identity the Verifier sends the generated read-only controls as; omit or null for unauthenticated.
        "role": {"type": ["string", "null"], "maxLength": 80},
        "baseline": SCALAR,
        "positive": SCALAR,
        "negative": SCALAR,
        "pointer": {"type": "string", "minLength": 1, "maxLength": 256, "pattern": "^/"},
        # VER-055: for a page or text answer, a literal text whose presence the experiment observes.
        "text": {"type": "string", "minLength": 3, "maxLength": 200},
        "resource": {"type": "string", "maxLength": 80},
        "owner": {"type": "string", "minLength": 1, "maxLength": 80},
        # The finding's request that changes a record, for a write proof on the owner's resource (VER-010).
        "change": {
            "type": "object",
            "additionalProperties": False,
            "required": ["method", "path"],
            "properties": {"method": {"enum": ["POST", "PUT", "PATCH"]},
                           "path": {"type": "string", "minLength": 1, "maxLength": 2000},
                           # The body field that holds the record's identifier where the change's path names no
                           # record, such as PATCH /reviews with {"id": …} (VER-010).
                           "id_field": {"type": "string", "minLength": 1, "maxLength": 128}},
        },
        "reference": {"type": "string", "minLength": 1, "maxLength": 80},
        # VER-057: the account whose answer a request without credentials must receive; the Verifier sends both and
        # a random path next to the finding's, and compares the answers in code.
        "signed_in": {"type": "string", "minLength": 1, "maxLength": 80},
        # VER-067: the normal account whose existing record the other account reads.
        "existing": {"type": "string", "minLength": 1, "maxLength": 80},
        # VER-078: with existing, each normal account's own record as one concrete path of the planned route; the
        # Verifier then sends the reads of the comparison itself.
        # VER-086: with a GraphQL argument as the input, each account's own record is a value of that argument.
        "records": {"type": "object", "minProperties": 2, "maxProperties": 4,
                    "additionalProperties": {"type": ["string", "integer"], "minLength": 1, "maxLength": 2000}},
        # VER-087: a GET where the application lists an account's own records, for a record a read without a login gets.
        "list_path": {"type": "string", "minLength": 1, "maxLength": 2000},
        "strategy": STRATEGY_SCHEMA,
        # One template, or up to three candidates the Verifier tries in turn when the template does not form a valid
        # statement: a server error, or an engine error in the answer (VER-011).
        "expression_template": _candidates({"type": "string", "minLength": 5, "maxLength": 3000}),
        "operator_challenge": {"enum": ["nosql"]},
        "predicate_template": {"type": "string", "minLength": 15, "maxLength": 3000},
        # VER-011: a NoSQL input spliced into a server-side JavaScript predicate such as $where (CWE-943).
        "js_predicate_template": _candidates({"type": "string", "minLength": 10, "maxLength": 3000}),
        "predicate_attribute": {"type": "string", "pattern": "^[A-Za-z][A-Za-z0-9-]{0,63}$"},
        "sql_template": _candidates({"type": "string", "minLength": 15, "maxLength": 3000}),
        # VER-048: a blind-injection out-of-band proof carries the callback URL instead of observing a field.
        "oob_template": {"type": "string", "minLength": 5, "maxLength": 3000},
        # VER-049: the observation is the presence of an authenticated artifact at `pointer`, not a field's value.
        "auth_artifact": {"type": "boolean"},
        # VER-053: a Verifier-built UNION that returns a marker constant of the Verifier's own. The prefix only
        # closes the current literal and parentheses (punctuation and whitespace); the Verifier owns the SELECT
        # list, so no real column or row can be named. Its candidates are up to three column counts, the one part of
        # the declaration the agent cannot read off the source (VER-011).
        "sql_marker": {
            "type": "object",
            "additionalProperties": False,
            "required": ["prefix", "columns", "column"],
            "properties": {
                "prefix": {"type": "string", "maxLength": 16, "pattern": "^[\\s'\")(]*$"},
                "columns": _candidates({"type": "integer", "minimum": 1, "maximum": 20}),
                "column": {"type": "integer", "minimum": 0, "maximum": 19},
                "comment": {"enum": ["-- ", "-- -", "#"]},
                "concat": {"enum": ["||", "concat"]},
            },
        },
        # VER-011: the GET that shows what a write's input left, such as a stored value a page evaluates; the
        # Verifier sends it after each control as the same identity, and the proof reads its answers.
        "observe_path": {"type": "string", "minLength": 1, "maxLength": 2000, "pattern": "^/"},
        # VER-053: the engine-error form; the Verifier sends a syntax-breaking and a balanced control and observes
        # whether a backend engine error results. True when present.
        "error_probe": {"const": True},
        # VER-066: the name test of code evaluation, one {{name}} placeholder where a name of the evaluated language
        # fits; the Verifier fills in fresh unknown names and names the language always knows.
        "name_template": {"type": "string", "minLength": 8, "maxLength": 3000},
        # VER-011: values for the request's other inputs, such as the password next to a login's user name, that
        # every generated control carries unchanged. An empty object gives none, like an absent one.
        "fixed": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                location: {"type": "object", "minProperties": 1, "maxProperties": 8,
                           "propertyNames": {"minLength": 1, "maxLength": 128},
                           "additionalProperties": {"type": ["string", "number", "boolean"], "maxLength": 1000}}
                for location in ("params", "json", "form")
            },
        },
    },
    "allOf": [
        {
            "if": {"properties": {"kind": {"const": "boolean"}},
                   "not": {"anyOf": [{"required": ["oob_template"]}, {"required": ["sql_marker"]},
                                     {"required": ["error_probe"]}, {"required": ["name_template"]}]}},
            # The observation, a pointer or a text (VER-055), is checked in AgentTools.plan_test.
            "then": {"required": ["input_location", "input_name", "baseline"]},
        },
        {
            "if": {"required": ["oob_template"]},
            "then": {"required": ["input_location", "input_name"]},
        },
        # VER-053: the returned-marker and engine-error forms name the input but need no field pointer; the marker
        # form needs no baseline (the generated UNION replaces the input value).
        {"if": {"required": ["sql_marker"]}, "then": {"required": ["input_location", "input_name"]}},
        {"if": {"required": ["error_probe"]}, "then": {"required": ["input_location", "input_name"]}},
        {"if": {"required": ["name_template"]}, "then": {"required": ["input_location", "input_name"]}},
        {
            "if": {"properties": {"kind": {"const": "timing"}}},
            "then": {"required": ["input_location", "input_name", "baseline", "positive"]},
        },
        {
            "if": {"properties": {"kind": {"const": "access-control"}}},
            "then": {"oneOf": [{"required": ["resource"]}, {"required": ["owner"]}, {"required": ["reference"]},
                               {"required": ["signed_in"]}, {"required": ["existing"]}]},
        },
        {"if": {"required": ["change"]}, "then": {"required": ["owner"]}},
        {"if": {"required": ["records"]}, "then": {"required": ["existing"]}},
        {"if": {"required": ["list_path"]}, "then": {"required": ["records"]}},
    ],
}

OBSERVATION_SCHEMA = {
    "type": "object", "additionalProperties": False, "required": ["plan_step"],
    "properties": {
        "plan_step": {"type": "integer", "minimum": 1},
        "pointer": PLAN_SCHEMA["properties"]["pointer"],
        "text": PLAN_SCHEMA["properties"]["text"],
        # VER-011: read the answers of the write that carried each control instead of the observing GET's.
        "answers": {"enum": ["write"]},
    },
    "oneOf": [{"required": ["pointer"]}, {"required": ["text"]}],
}


def revisable_observation(plan) -> bool:
    """VER-055: only response-field/text experiments, never withheld or mechanism-owned observations."""
    return plan.get("kind") == "boolean" and not any(
        plan.get(k) for k in ("auth_artifact", "error_probe", "name_template", "sql_marker", "oob_template"))


def observation_problem(plan) -> str | None:
    """What a boolean plan's observation lacks (VER-011, VER-055): one observation, a JSON field or a text of a page
    answer. Arithmetic may read its results from the answer itself, a login bypass observes its artifact's field, and
    the engine-error, name, returned-marker and out-of-band forms observe in code."""
    if plan.get("kind") != "boolean" or any(plan.get(k) for k in ("oob_template", "sql_marker", "error_probe",
                                                                     "name_template")):
        return None
    if plan.get("pointer") and plan.get("text"):
        return "observe either a JSON field (pointer) or a text of the answer (text), not both"
    if plan.get("auth_artifact") and not plan.get("pointer"):
        return "an auth-artifact proof needs pointer at the token or session field"
    if not (plan.get("pointer") or plan.get("text") or plan.get("expression_template")):
        return ("declare the observation: pointer for a JSON field, or text for a literal text a recorded page or "
                "text answer shows")
    return None


def generates_controls(plan) -> bool:
    """Whether the Verifier generates this accepted plan's controls itself (VER-011, VER-053)."""
    return plan.get("kind") == "boolean" and bool(
        plan.get("sql_template") or plan.get("expression_template") or plan.get("operator_challenge")
        or plan.get("js_predicate_template") or plan.get("sql_marker") or plan.get("error_probe")
        or plan.get("name_template"))


def agent_controls(plan) -> bool:
    """Whether an injection plan's controls are values the agent chose itself, which can support a negative
    result but never a confirmation (VER-011)."""
    return plan.get("kind") in ("boolean", "timing") and not any(
        plan.get(k) for k in ("sql_template", "expression_template", "operator_challenge", "predicate_template",
                              "js_predicate_template", "oob_template", "sql_marker", "error_probe",
                              "name_template"))


def confirming_form(cwe, location) -> str | None:
    """The declaration whose generated controls can confirm an injection of this CWE through this input, as
    AgentTools.plan_test accepts it, or None."""
    if cwe == "CWE-89":
        return "sql_template"
    if cwe == "CWE-943":
        return {"json": "operator_challenge", "params": "operator_challenge or js_predicate_template",
                "query": "operator_challenge or js_predicate_template"}.get(location, "js_predicate_template")
    if cwe in ("CWE-78", "CWE-94", "CWE-95", "CWE-1336", "CWE-643"):
        return "expression_template"
    return "predicate_template" if cwe == "CWE-90" else None


def fixed_forms(cwe, location) -> list[str]:
    """The declarations whose generated controls carry `fixed`, the request's other inputs, for an injection of this
    CWE through this input: the engine-error probe first, as the prompt orders them, then the template form that
    can confirm (VER-011, VER-053). Command injection probes carry nothing else, so none."""
    if cwe == "CWE-78":
        return []
    forms = ["error_probe"] if error_probe_applies(cwe, location) else []
    return forms + [form for form in (confirming_form(cwe, location) or "").split(" or ")
                    if form and generates_controls({"kind": "boolean", form: True})]


def error_probe_applies(cwe, location) -> bool:
    """Whether the engine-error probe (VER-053) reaches an injection of this CWE through this input. NoSQL is
    reached through a JSON input, where the break is an operator group, and through a string or path input spliced
    into a server-side JavaScript predicate such as $where, where it is a string quote."""
    return cwe in ENGINE_ERROR_CWES


PROBE_FIRST = ("the control-character probe has not run on this input yet: declare error_probe true on the same "
               "input first; it needs no observation, and any answer status counts. Another form is accepted on this "
               "input once the probe has run (VER-054)")


def probe_first(cwe, plan, accepted) -> str | None:
    """VER-054: for a class the engine-error form covers, the control-character probe is the first experiment on an
    input. For a boolean plan of another form on an input no accepted probe has covered, the refusal that names the
    probe; None otherwise, so every form is open once the probe has run there."""
    if plan.get("kind") != "boolean" or plan.get("error_probe"):
        return None
    if not error_probe_applies(cwe, plan.get("input_location")):
        return None

    def target(p):
        return p.get("path"), str(p.get("method") or "GET").upper(), p.get("input_location"), p.get("input_name")

    if any(p.get("error_probe") and target(p) == target(plan) for p in (accepted or {}).values()):
        return None
    return PROBE_FIRST



_PROBE_KEYS = ("variant", "path", "method", "input_location", "input_name", "role", "baseline", "fixed", "observe_path")


def probe_plan(plan) -> dict:
    """VER-054: the control-character probe the Verifier runs on a declared plan's input before that plan, where
    probe_first finds no accepted probe on the input yet: the same request, input, identity, baseline, fixed values
    and observing GET, with error_probe."""
    return {"kind": "boolean", "error_probe": True,
            "hypothesis": "The Verifier's control-character probe on this input, run before the declared experiment "
                          "(VER-054)",
            **{k: plan[k] for k in _PROBE_KEYS if k in plan}}

# Missing authentication and exposure: proven with an operator-declared resource, or the comparison without
# credentials, compared in code, of which the model sees only the answer without credentials (VER-057,
# verifiable-cwes.yaml); the agent's own requests reach only a declared resource (agent/tools.py).
EXPOSURE_CWES = ("CWE-200", "CWE-306", "CWE-497", "CWE-530", "CWE-538", "CWE-548", "CWE-552")
# An IDOR concerns another account's record, never a privileged function, so the privileged comparison cannot
# prove it (VER-010): without a declared resource only a record an account creates can.
RECORD_CWES = ("CWE-639",)


def normal_roles(identities) -> list[str]:
    return [i["role"] for i in identities or [] if i.get("role") and not i.get("privileged")]


def privileged_roles(identities) -> list[str]:
    return [i["role"] for i in identities or [] if i.get("role") and i.get("privileged")]


def named_roles(identities) -> list[str]:
    """The normal accounts that sign in with a user name (`username_env`), which a record can name (VER-067)."""
    return [i["role"] for i in identities or [] if i.get("role") and not i.get("privileged")
            and (i.get("auth") or {}).get("username_env")]


def access_methods(finding_id, cwe, scope, identities, *, writes: bool) -> list[str]:
    """How this run can prove an access-control finding (VER-010): `resource`, the operator's test resource,
    which takes precedence; else `owner`, a resource a normal account creates (two normal accounts and writes),
    `existing`, a record a normal account already has, shown by its user name or its collection's list (two normal
    accounts, VER-067), and, except for an IDOR, `reference`, a comparison with a privileged account for a
    privileged function (VER-041), and `signed_in`, a request without credentials that gets an account's answer
    (VER-057); missing authentication and exposure only the last. The test plan, plan_test, the prompt and
    technical QA all read this, so a finding no method fits is not tested (VER-008)."""
    if any(r["finding_id"] == finding_id for r in (scope or {}).get("test_resources", [])):
        return ["resource"]
    signed_in = bool(normal_roles(identities) or privileged_roles(identities)) and cwe not in RECORD_CWES
    if cwe in EXPOSURE_CWES:
        return ["signed_in"] if signed_in else []
    normal = normal_roles(identities)
    reference = bool(normal and privileged_roles(identities)) and cwe not in RECORD_CWES
    return [m for m, ok in (("owner", writes and len(normal) >= 2), ("existing", len(normal) >= 2),
                            ("reference", reference), ("signed_in", signed_in)) if ok]


def comparison_path(path: str, segment: str) -> str:
    """The random path next to `path` a comparison without credentials also requests (VER-057): `segment` in place
    of its last segment, keeping a trailing slash, so a target that answers every path alike is seen."""
    trailing = path.endswith("/") and path != "/"
    parent = path.rstrip("/").rsplit("/", 1)[0]
    return f"{parent}/{segment}" + ("/" if trailing else "")


def comparison_plan(plan) -> bool:
    """A plan whose reads the Verifier sends itself as a comparison whose answers stay out of the model: the
    comparison without credentials and the declared exposure (VER-057), and the comparison of a function's read as
    each identity of the run (VER-078)."""
    return bool(plan.get("signed_in") or plan.get("exposure") or plan.get("compare"))


def sent_in_code(plan) -> bool:
    """A plan whose reads the Verifier sends itself, so the proof rests on them and no citation (VER-078): a
    comparison (comparison_plan) or the reads of each account's existing record."""
    return comparison_plan(plan) or bool(plan.get("kind") == "access-control" and plan.get("records"))


def compare_forms(methods) -> list[str]:
    """The comparisons of a function's read this run can decide between in code (VER-078), from access_methods.
    Only where both are open: with one, the plan runs as it is."""
    forms = [m for m in ("signed_in", "reference") if m in methods]
    return forms if len(forms) == 2 else []


def compare_roles(identities) -> list[str]:
    """The identities a comparison in code reads as (VER-078): one privileged account, which only reads (VER-041),
    and up to two normal accounts."""
    return [*privileged_roles(identities)[:1], *normal_roles(identities)[:2]]


def comparison_request(plan) -> dict:
    """What every request of a comparison in code shares (VER-057): the method, GET except for a GraphQL query the
    target answers only as POST (VER-086), and the fixed inputs."""
    fixed = {k: dict(v) for k, v in (plan.get("fixed") or {}).items() if v}
    return {"method": plan.get("method", "GET"), "comparison": True, **fixed}


def compare_requests(plan, identities) -> list[dict]:
    """The reads of a function's comparison (VER-078): the GET as each identity, the same GET without credentials,
    and the random path next to it without credentials (VER-057)."""
    base = comparison_request(plan)
    return [*({**base, "path": plan["path"], "role": role} for role in compare_roles(identities)),
            {**base, "path": plan["path"]}, {**base, "path": plan["control_path"]}]


def record_lists(plan) -> list[str]:
    """The lists that can show whose a record is: the collection of its path (VER-067) and the plan's own list
    (VER-087)."""
    return [p for p in dict.fromkeys((existing_collection(plan.get("path", "")), plan.get("list_path"))) if p]


def _record_read(plan, role) -> dict:
    """The read of `role`'s record, without an identity: its path, or the operation with its argument (VER-086)."""
    record = plan["records"][role]
    if graphql.is_variable(plan.get("input_name")):
        location = plan["input_location"]
        return {"method": plan.get("method", "GET"), "path": plan["path"],
                location: {**plan["fixed"][location], plan["input_name"]: record}}
    return {"method": "GET", "path": record}


def record_requests(plan) -> list[dict]:
    """The reads of an existing-record comparison (VER-067, VER-078, VER-087): each list of record_lists as each
    account and without credentials, then every record as its account, without credentials and as each other
    account. The planned owner's record comes first. Where a GraphQL argument names the record (VER-086), every
    read of a record sends the same operation and differs only in that argument."""
    records = plan["records"]
    roles = sorted(records, key=lambda role: role != plan.get("existing"))
    return [{**read, **({"role": role} if role else {})} for read, senders in (
        *(({"method": "GET", "path": path}, (*roles, None)) for path in record_lists(plan)),
        *((_record_read(plan, owner), (owner, None, *(r for r in roles if r != owner))) for owner in roles))
        for role in senders]


def resolve_comparison(ctx, history, steps, *, blocked=False):
    """Which comparison the reads the Verifier sent meet (VER-078): (the plan's fields that name it, None), or
    (None, why none holds). A function's read: a request without credentials that gets an account's answer
    (VER-057), else a normal account that gets the privileged account's answer (VER-010); with `blocked`, a normal
    account refused what the privileged account gets. A record read: the record of the first account whose
    comparison holds (VER-067), or that a request without credentials gets although it is that account's own
    (VER-087). Pure; each form is the check a plan of that form gets."""
    _, plan = latest_plan(history)
    identities = getattr(ctx, "identities", None)
    if plan.get("records"):
        problem = None
        for owner in sorted(plan["records"], key=lambda role: role != plan.get("existing")):
            reason = existing_check(ctx, history, steps, blocked=blocked, negative=blocked,
                                    plan={**plan, "existing": owner})
            if reason is None:
                return {"existing": owner}, None
            if not blocked:
                source, opened = open_record_check(ctx, history, steps, {**plan, "existing": owner})
                if source:
                    return {"existing": owner, "open_record": source}, None
                reason = opened or reason
            problem = problem or reason
        return None, problem
    problems = []
    if not blocked and "signed_in" in plan.get("compare", ()):
        reason = "no account of the run read the function"
        for role in sorted(compare_roles(identities), key=lambda r: r in privileged_roles(identities)):
            reason = signed_in_check(ctx, history, steps, plan={**plan, "signed_in": role})
            if reason is None:
                return {"signed_in": role}, None
        problems.append(f"without credentials: {reason}")
    if "reference" in plan.get("compare", ()):
        for role in privileged_roles(identities)[:1]:
            reason = privileged_check(ctx, history, steps, blocked=blocked, negative=blocked,
                                      plan={**plan, "reference": role})
            if reason is None:
                return {"reference": role}, None
            problems.append(f"with the privileged account: {reason}")
    return None, "; ".join(problems) or "this run has no comparison for the read"


def sql_controls(plan):
    """Fresh complementary equality/inequality challenges; the model cannot choose their answers."""
    template = plan.get("sql_template", "")
    if template.count("{{predicate}}") != 1:
        raise ValueError("SQL proof needs a template containing exactly one {{predicate}} placeholder")
    a = 100000 + secrets.randbelow(800000)
    b = a + 1 + secrets.randbelow(9999)
    predicates = {
        "positive": f"({a}={a})",
        "negative": f"({a}={b})",
        "positive_other": f"({b}<>{a})",
        "negative_other": f"({b}<>{b})",
    }
    return {**plan, **{k: template.replace("{{predicate}}", v) for k, v in predicates.items()}}


def marker_controls(plan):
    """VER-053: a Verifier-built UNION that returns a constant marker the Verifier chose, so a returned marker
    proves a read primitive without reading any real column or row. The prefix (punctuation and whitespace only,
    enforced by the schema) closes the current literal and parentheses; the Verifier owns the SELECT list, which
    is NULLs and one concatenated marker, so no FROM or real column can be added. Each marker is two halves the
    database concatenates, so an echo of the sent payload cannot reproduce the joined value."""
    m = plan["sql_marker"]
    prefix, columns, column = m["prefix"], m["columns"], m["column"]
    if column >= columns:
        raise ValueError("the marker column is outside the declared column count")
    comment, concat = m.get("comment", "-- "), m.get("concat", "||")

    def payload(h1, h2):
        cell = f"'{h1}'||'{h2}'" if concat == "||" else f"CONCAT('{h1}','{h2}')"
        cols = [cell if i == column else "NULL" for i in range(columns)]
        return f"{prefix} UNION SELECT " + ",".join(cols) + f" {comment}"

    a, b = (secrets.token_hex(6), secrets.token_hex(6)), (secrets.token_hex(6), secrets.token_hex(6))
    return {
        **plan,
        "positive": payload(*a),
        "negative": payload(*b),
        "markers": {"positive": "".join(a), "negative": "".join(b)},
    }


# VER-053: the per-class set of syntax-breaking metacharacters the engine-error form sends, each paired with a
# balanced counterpart. The Verifier owns this set; the agent only asks for the form (error_probe). A string
# context appends the break to the finding's baseline and the counterpart doubles or closes it, so only the break
# leaves the literal or expression open; NoSQL breaks the operator structure instead. LDAP and command execution
# have no engine-error form.
_STRING_BREAKS = {
    "CWE-89": [("'", "''"), ('"', '""'), ("`", "``")],   # SQL: string quote and the MySQL identifier quote
    "CWE-643": [("'", "''"), ('"', '""')],               # XPath: string quotes
}
_TEMPLATE_BREAKS = [("${", "$"), ("{{", "{"), ("<%", "<"), ("#{", "#")]   # template delimiters, no evaluation
_TEMPLATE_CWES = ("CWE-94", "CWE-95", "CWE-1336")
# VER-053: the CWEs the engine-error form covers; VER-054 gates every other confirming form behind its probe.
ENGINE_ERROR_CWES = ("CWE-89", "CWE-643", "CWE-943", *_TEMPLATE_CWES)

_GROUP_NAMES = ("baseline", "positive", "negative", "positive_other", "negative_other")

# VER-066: per evaluated language, a value and a built-in its evaluator knows without any setup. In parentheses, as
# every control of the name test is, so an input that is only looked up as a name (x in globalThis) misses them as it
# misses a fresh name, and only evaluation tells them apart. NaN and Infinity are no such names: notevil knows neither.
_KNOWN_NAMES = {"javascript": ("undefined", "Number"), "python": ("None", "int"), "ruby": ("nil", "Integer"),
                "php": ("null", "PHP_INT_SIZE")}
_LANGUAGES = {".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
              ".ts": "javascript", ".mts": "javascript", ".cts": "javascript", ".tsx": "javascript",
              ".py": "python", ".rb": "ruby", ".php": "php"}


def finding_language(instance) -> str | None:
    """VER-066: the language a code-evaluation finding's source file is written in, from its `path:line` instance,
    or None. The name test assumes the code evaluates its own language; where it does not, the known names fail too
    and the test shows nothing."""
    path = re.sub(r":\d+(?:-\d+)?$", "", str(instance or "")).replace("\\", "/").rsplit("/", 1)[-1]
    return _LANGUAGES.get(path[path.rfind("."):].lower()) if "." in path else None


def name_controls(plan, language):
    """VER-066: the name test's controls, each the agent's template with one name in parentheses: a fresh name no
    code can know, which an evaluator answers with an error, and a name the language always knows, which it does
    not; one pair per known name. Data that is not evaluated treats all of them alike."""
    template = plan.get("name_template", "")
    if template.count("{{name}}") != 1:
        raise ValueError("the name test needs exactly one {{name}} placeholder")
    known = _KNOWN_NAMES.get(language)
    if known is None:
        raise ValueError("the name test covers JavaScript and TypeScript, Python, Ruby and PHP")
    entries = []
    for name in known:
        fresh = "vrf" + secrets.token_hex(5)
        entries.append({"name": name, "fresh": fresh, "unknown": template.replace("{{name}}", f"({fresh})"),
                        "known": template.replace("{{name}}", f"({name})")})
    return {**plan, "name_set": entries}


def control_values(plan) -> dict:
    """The control name -> sink value map the proof buckets cited requests by (VER-011). The response-field,
    marker, arithmetic and auth forms use the five fixed groups; the engine-error form (VER-053) uses one
    break and one balance per metacharacter of its generated set, so it is not bounded to five; the name test
    (VER-066) one unknown and one known name per known name of the language."""
    if plan.get("name_set"):
        values = {}
        for n, entry in enumerate(plan["name_set"], 1):
            values[f"unknown:{n}"] = entry["unknown"]
            values[f"known:{entry['name']}"] = entry["known"]
        return values
    error_set = plan.get("error_set")
    if error_set:
        values = {}
        for entry in error_set:
            values[f"break:{entry['name']}"] = entry["break"]
            values[f"balance:{entry['name']}"] = entry["balance"]
        return values
    return {k: plan[k] for k in _GROUP_NAMES if k in plan}


def error_controls(plan, cwe, marker=""):
    """VER-053: the engine-error form's break/balance set for the class. A syntax-breaking metacharacter (an
    unclosed string quote, template delimiter, or NoSQL operator group) should raise a backend engine error that
    its balanced counterpart does not. The error class, classified in code (engine_error_signature), is the
    signal; the error text never reaches the model (VER-016). On a write the controls carry the finding marker,
    so the request stays attributable (VER-014); a NoSQL JSON input breaks an operator group, a string or path
    input a quote."""
    if cwe in _STRING_BREAKS or cwe in _TEMPLATE_CWES:
        base = str(plan.get("baseline", ""))
        pairs = _STRING_BREAKS.get(cwe, _TEMPLATE_BREAKS)
        return {**plan, "error_set": [{"name": b, "break": base + b, "balance": base + g} for b, g in pairs]}
    if cwe == "CWE-943":
        if plan.get("input_location") == "json":
            tag = marker or "x"
            return {**plan, "error_set": [{"name": "$regex", "break": {"$regex": "(" + tag},
                                           "balance": {"$regex": tag}}]}
        # A value spliced into a server-side JavaScript predicate ($where) as a string or path segment: an unescaped
        # quote closes the predicate's string literal and breaks its syntax, the escaped quote stays inside it. Both
        # quote styles are sent, since the predicate may delimit its string with either.
        base = str(plan.get("baseline", ""))
        return {**plan, "error_set": [{"name": b, "break": base + b, "balance": base + e}
                                      for b, e in (("'", "\\'"), ('"', '\\"'))]}
    raise ValueError("the engine-error form covers SQL, XPath, NoSQL, template and code-evaluation injection")


def operator_controls(plan):
    """VER-011: fresh membership operators against the literal baseline lookup, $in alone and with $nin. Document
    stores without $eq, such as NeDB or an older minimongo, implement both, and unlike a range they select no record
    the literal does not, also in an array field, so a control sent on a write changes no other record. In a query
    parameter they travel in bracket notation (bracket_params), whose values arrive as text, so they are text there
    too."""
    baseline = plan["baseline"]
    if _text_input(plan):
        baseline = str(baseline)
    absent = "vrf" + secrets.token_hex(16)
    return {
        **plan,
        "positive": {"$in": [baseline]},
        "negative": {"$in": [absent]},
        "positive_other": {"$in": [baseline], "$nin": [absent]},
        "negative_other": {"$in": [absent], "$nin": [baseline]},
    }


_BRACKET = re.compile(r"\[(\$[a-z]{2,10})\](\[\])?")


def brackets(plan) -> bool:
    """Whether the plan's controls travel as bracket notation in a query parameter (VER-011)."""
    return bool(plan.get("operator_challenge")) and _text_input(plan)


def _text_input(plan) -> bool:
    """Whether the input is a query parameter, whose value arrives as text; a GraphQL argument there travels as JSON
    and keeps its type (VER-086)."""
    return plan.get("input_location") in ("params", "query") and not graphql.is_variable(plan.get("input_name"))


def bracket_params(name: str, value) -> dict:
    """An operator control as query parameters the way Express 4 (qs) and PHP build an object from them (VER-011):
    {"$eq": "1"} as q[$eq]=1, {"$in": ["1"]} as q[$in][]=1. Any other value stays name=value."""
    if not isinstance(value, dict):
        return {name: value}
    out = {}
    for operator, v in value.items():
        if isinstance(v, list):
            if len(v) != 1:
                raise ValueError("a bracket-notation membership control carries exactly one value")
            out[f"{name}[{operator}][]"] = v[0]
        else:
            out[f"{name}[{operator}]"] = v
    return out


def take_sink(values: dict, name: str, bracketed: bool):
    """Removes the declared input from a request's inputs and returns it, or None when it is absent. With
    `bracketed` an operator object is rebuilt from name[$op] and name[$op][] keys, as the target would build it;
    a key it cannot read stays in `values`, so the request's shape differs from its controls'."""
    if name in values or not bracketed:
        return values.pop(name, None)
    found = {}
    for key in [k for k in values if k.startswith(name + "[")]:
        match = _BRACKET.fullmatch(key[len(name):])
        if match:
            found[match.group(1)] = [values.pop(key)] if match.group(2) else values.pop(key)
    return found or None


# What decides a JavaScript predicate experiment when true and false answer alike: joined with &&, the predicates can
# only keep or suppress the record the baseline finds, so a baseline that finds none leaves both alike (VER-011).
_JS_ANCHOR = ("With && the predicates only keep or suppress the record the baseline finds, so the baseline must find "
              "one the identity can read, such as an id from a recorded answer")


def js_controls(plan):
    """VER-011: fresh complementary JavaScript predicates for a NoSQL input spliced into a server-side JavaScript
    predicate such as $where (CWE-943). The template is the baseline that finds a record, joined with && to its one
    {{predicate}} placeholder, so the true predicates repeat the baseline and the false ones suppress it. It holds
    no ||, so no control can widen the answer beyond the baseline's record (no exfiltration, VER-011)."""
    template, baseline = plan["js_predicate_template"], str(plan.get("baseline", ""))
    if template.count("{{predicate}}") != 1:
        raise ValueError("a JavaScript predicate proof needs a template with exactly one {{predicate}} placeholder")
    if "||" in template:
        raise ValueError("the template contains no ||, so that no control widens the answer beyond the baseline's "
                         "record; join {{predicate}} with && only. " + _JS_ANCHOR)
    if not baseline or not template.startswith(baseline):
        start = template.split("{{predicate}}")[0].strip()[:40]
        raise ValueError(f"the template must start with the baseline {baseline!r} that finds a record, also in a "
                         f"quoted context; yours starts with {start!r}. For example {baseline}' && {{{{predicate}}}} "
                         f"&& 'x'=='x. For a negative verdict's second context, you may instead declare your own "
                         f"positive and negative values without a template")
    before, after = (part.strip() for part in template.split("{{predicate}}"))
    if not (before.endswith("&&") or after.startswith("&&")):
        raise ValueError("join {{predicate}} to the baseline with &&, for example 1 && {{predicate}}")
    a = 100000 + secrets.randbelow(800000)
    b = a + 1 + secrets.randbelow(9999)
    predicates = {
        "positive": f"({a}==={a})",
        "negative": f"({a}==={b})",
        "positive_other": f"({b}!=={a})",
        "negative_other": f"({b}!=={b})",
    }
    return {**plan, **{k: template.replace("{{predicate}}", v) for k, v in predicates.items()}}


def ldap_controls(plan):
    attribute = plan.get("predicate_attribute", "")
    template = plan["predicate_template"]
    if not attribute or template.count("{{predicate}}") != 1:
        raise ValueError("LDAP proof needs an evidenced attribute and exactly one {{predicate}}")
    a, b = secrets.token_hex(12), secrets.token_hex(12)
    predicates = {
        "positive": f"(|({attribute}={a})(!({attribute}={a})))",
        "negative": f"(&({attribute}={a})(!({attribute}={a})))",
        "positive_other": f"(|({attribute}={b})(!({attribute}={b})))",
        "negative_other": f"(&({attribute}={b})(!({attribute}={b})))",
    }
    return {
        **plan,
        "sql_template": template,
        **{k: template.replace("{{predicate}}", v) for k, v in predicates.items()},
    }


def expression_controls(plan):
    template = plan.get("expression_template", "")
    if template.count("{{expression}}") != 1:
        raise ValueError("expression proof needs exactly one {{expression}} placeholder")
    a, b = 1000 + secrets.randbelow(8000), 1000 + secrets.randbelow(8000)
    expressions = {
        "positive": (f"{a}*{b}", a * b),
        "negative": (f"{a}+{b}", a + b),
        "positive_other": (f"{a}*{b + 1}", a * (b + 1)),
        "negative_other": (f"{a}+{b + 1}", a + b + 1),
    }
    return {
        **plan,
        **{k: template.replace("{{expression}}", v[0]) for k, v in expressions.items()},
        "expected_values": {k: v[1] for k, v in expressions.items()},
    }


def callback_controls(plan, listener, marker):
    """VER-048: an out-of-band proof for injection that surfaces no response difference. The positive control
    carries the listener URL inside the declared injection template, so a reachable sink makes the target fetch
    it; the negative carries the same URL as bare data, which an ordinary URL-fetching feature would retrieve
    too, so a callback there refutes the proof. Both carry the finding marker; http_request swaps it for a fresh
    per-attempt nonce (agent/tools.py), and the listener correlates the hit. No application data is read."""
    template = plan.get("oob_template", "")
    if template.count("{{callback}}") != 1:
        raise ValueError("an out-of-band proof needs a template containing exactly one {{callback}} placeholder")
    url = listener.url_for("".join(marker or ()))
    if "{{callback}}" in url:
        raise ValueError("the callback URL is unavailable")
    return {
        **plan,
        "positive": template.replace("{{callback}}", url),
        "negative": url,
    }


def pointer_value(body: str, pointer: str):
    """RFC 6901 selection only: no expressions, wildcard queries or executable selectors."""
    value = json.loads(body)
    for part in pointer.split("/")[1:]:
        part = part.replace("~1", "/").replace("~0", "~")
        if isinstance(value, list):
            if not part.isdecimal() or (len(part) > 1 and part[0] == "0"):
                raise ValueError("invalid array index")
            value = value[int(part)]
        elif isinstance(value, dict):
            value = value[part]
        else:
            raise ValueError("pointer does not select a value")
    return value


def token(value) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False)


def resolved_history(history: list[dict], resolved: dict) -> list[dict]:
    """The history with the comparison's feedback already appended, for a check that runs before it is."""
    start, _ = latest_plan(history)
    return [*history, {"tool": "experiment", "args": {}, "result": {"plan_step": start, "resolved": resolved}}]


def latest_plan(history: list[dict]):
    for n in range(len(history), 0, -1):
        h = history[n - 1]
        if h.get("tool") == "plan_test" and h.get("result", {}).get("accepted") is True:
            plan = h.get("result", {}).get("experiment") or h["args"]
            if plan.get("compare") or plan.get("records"):
                # VER-078: the comparison the Verifier sent names the form its answers met; from then on the plan
                # is one of that form. Only the Verifier's own feedback step carries it.
                for later in history[n:]:
                    result = later.get("result") or {}
                    if (later.get("tool") == "experiment" and result.get("plan_step") == n
                            and isinstance(result.get("resolved"), dict)):
                        plan = {**plan, **{k: v for k, v in result["resolved"].items()
                                           if k in ("signed_in", "reference", "existing", "open_record")}}
            # Append-only corrections change the observation, never the request plan or its position. A view
            # selecting an earlier experiment still sees only corrections bound to that experiment (VER-055).
            for revision in history[n:]:
                result = revision.get("result") or {}
                if (revision.get("tool") == "revise_observation" and result.get("accepted") is True
                        and result.get("plan_step") == n and revisable_observation(plan)):
                    plan = {k: v for k, v in plan.items() if k not in ("pointer", "text", "answers")}
                    plan.update({k: v for k, v in result["observation"].items()
                                 if k in ("pointer", "text", "answers")})
            return n, plan
    return 0, {}


def experiment_steps(history: list[dict], plan_step: int) -> list[int]:
    """Every automatic control of one completed experiment, including failed controls (VER-011, VER-055)."""
    active, steps = 0, []
    completed = False
    for n, h in enumerate(history, 1):
        if h.get("tool") == "plan_test" and (h.get("result") or {}).get("accepted") is True:
            active = n
        if active == plan_step:
            if h.get("tool") == "http_request" and h.get("experiment") is True:
                steps.append(n)
            elif h.get("tool") == "experiment" and (h.get("result") or {}).get("steps") == steps:
                completed = True
    return steps if completed else []


def complete_experiment_citations(history: list[dict], cited):
    """Expand an automatic experiment's citations to its whole control set; manual proof rules stay intact."""
    if not isinstance(cited, list) or any(type(n) is not int or not 1 <= n <= len(history) for n in cited):
        return cited
    if len(set(cited)) != len(cited):
        return cited
    if not cited:
        for n in range(len(history), 0, -1):
            steps = experiment_steps(history, n) if history[n - 1].get("tool") == "plan_test" else []
            if steps:
                return steps
        return cited
    selected = set()
    for n in cited:
        h = history[n - 1]
        if h.get("tool") != "http_request" or h.get("experiment") is not True:
            return cited
        start, _ = latest_plan(history[:n - 1])
        steps = experiment_steps(history, start)
        if not steps:
            return cited
        selected.update(steps)
    return sorted(selected)


def plan_view(history: list[dict], cited) -> list[dict]:
    """The history as the cited steps saw it (VER-011, VER-043): when a plan was accepted before the last cited
    step, a plan accepted after it does not govern them, so an experiment stays checkable against its own plan
    when a later plan follows it, for example one a technical QA question led to. Steps sent before any plan
    still count under the plan that follows them (VER-043). Step numbers are unchanged, and every check still
    applies to the governing plan. Without valid citations the history is returned as it is."""
    steps = [n for n in cited if type(n) is int and 1 <= n <= len(history)] if isinstance(cited, list) else []
    if not steps or not latest_plan(history[:max(steps)])[0]:
        return history
    last = max(steps)
    return [{**h, "result": {"superseded": f"accepted after step {last}"}}
            if n > last and h.get("tool") == "plan_test" and (h.get("result") or {}).get("accepted") is True
            else h for n, h in enumerate(history, 1)]


class ObservationError(ValueError):
    """A safe, actionable distinction between a bad observation and unavailable evidence (VER-055)."""


def observation(ctx, step, pointer):
    response = getattr(ctx, "responses", {}).get(step)
    if not response or not response.get("complete"):
        raise ObservationError(f"recorded response of step {step} is unavailable or incomplete; "
                               "an observation correction cannot recover missing evidence")
    try:
        return pointer_value(response["body"], pointer)
    except json.JSONDecodeError as exc:
        raise ObservationError(f"the answer of step {step} is not valid JSON; for an HTML or text answer, "
                               "use revise_observation with text instead of pointer") from exc
    except (ValueError, TypeError, RecursionError) as exc:
        raise ObservationError(f"the JSON pointer cannot select a value in step {step}; "
                               "inspect read_response and correct it with revise_observation") from exc


def body_of(ctx, step) -> str:
    """The whole recorded response body of a step, for the returned-marker membership check (VER-053)."""
    response = getattr(ctx, "responses", {}).get(step)
    if not response or not response.get("complete"):
        raise ObservationError(f"recorded response of step {step} is unavailable or incomplete; "
                               "an observation correction cannot recover missing evidence")
    return response["body"]


def observe(ctx, step, plan):
    """What the plan observes in a step's recorded answer: the JSON value at its pointer (VER-011), or whether its
    text occurs in the answer (VER-055). ValueError when the answer cannot show it."""
    if plan.get("pointer"):
        return observation(ctx, step, plan["pointer"])
    if plan.get("text"):
        return plan["text"] in body_of(ctx, step)
    raise ValueError("the plan declares no observation")


def sent_texts(plan) -> list[str]:
    """Every value an experiment sends for its inputs, as text: the controls, the baseline and the fixed values."""
    values = [*control_values(plan).values()]
    values += [v for inputs in (plan.get("fixed") or {}).values() for v in (inputs or {}).values()]
    return [v if isinstance(v, str) else json.dumps(v) for v in values]


def own_markers(ctx) -> tuple[str, ...]:
    """The finding marker as a write may carry it (VER-014): whole, and its first part alone."""
    parts = tuple(getattr(ctx, "marker", None) or ())
    return tuple(m for m in ("".join(parts), parts[0] if parts else "") if m)


def number_in(body: str, value, markers=()):
    """VER-055: where a computed result stands in an answer as a whole number, not inside a longer one, as a match,
    or None. A digit directly before it that ends one of the Verifier's own markers is no part of the number: a
    write carries the marker (VER-014), a template may render it right before the result, and the marker is a
    constant the Verifier generated, never a number the target computed."""
    for found in re.finditer(rf"{re.escape(str(value))}(?!\d)", body):
        start = found.start()
        if not (start and body[start - 1].isdigit()) or any(body.endswith(m, 0, start) for m in markers):
            return found
    return None


def shows_number(body: str, value, markers=()) -> bool:
    """VER-055: whether a computed result stands in an answer as a whole number (number_in)."""
    return number_in(body, value, markers) is not None


def observed_by(plan) -> str | None:
    """The observing GET's path of a plan whose input takes effect only on a later request (VER-011), or None."""
    return (plan or {}).get("observe_path") or None


def carrier_failed(result: dict) -> bool:
    """Whether the request that carries a control of an observed plan stops the experiment (VER-011): no answer, or
    an answer that refused the value (4xx) or failed (5xx). A redirect is the usual answer to a form's write, so the
    observing GET still reads what it left."""
    status = result.get("status")
    return bool(result.get("error")) or not isinstance(status, int) or status >= 400


def reads_write(plan) -> bool:
    """VER-011, VER-055: whether the agent moved an observed experiment's observation to the answers of the request
    that carried each control (revise_observation with answers), so the observing GETs are not read."""
    return bool(observed_by(plan)) and (plan or {}).get("answers") == "write"


def carrier_stops(plan, result: dict) -> bool:
    """Whether the answer to the request that carries a control of an observed plan ends the controls (VER-011):
    when it did not take the value (carrier_failed). The control-character probe (VER-053, VER-054) is not stopped
    by it: its break is meant to fail, and where the write runs the interpreter itself the failure is the engine
    error the probe looks for, so only a request without an answer ends it, as for a probe without observing GET."""
    return control_failed(plan, result) if (plan or {}).get("error_probe") else carrier_failed(result)


def carrier_counts(plan, result: dict) -> bool:
    """VER-011, VER-053: whether an observed probe reads a control's observation from the carrying request's own
    answer rather than from the GET after it: when that answer shows the engine error, or the request failed, so
    nothing was stored and the GET, which then is not sent, would show an earlier control's value."""
    return bool((plan or {}).get("error_probe")) and (result.get("engine_error") is True or carrier_failed(result))


def experiment_groups(history, cited, accepted=None):
    """The cited requests by control group of the plan that governs them (VER-011). A step's recorded result holds
    the plan redacted for the planner (VER-016), while each request is recorded as sent; a control value that
    contains a credential, such as a user name as baseline, would match its own request only in one of them. So
    requests are compared with the plan as accepted, from `accepted` (step -> plan, kept by the loop outside the
    history), and messages and the returned plan stay redacted."""
    start, shown = latest_plan(history)
    if not start:
        return {}, {}, "declare a plan_test before collecting proof"
    plan = (accepted or {}).get(start) or shown
    control_map = control_values(plan)
    groups = {k: [] for k in control_map}
    signatures = set()
    reader = observed_by(plan)
    carried = None   # under an observed plan: (step, group, counted) of the control whose observing GET comes next
    for n in sorted(cited) if reader else cited:
        if n <= start:
            return shown, {}, (f"proof must be collected after the declared plan (VER-011): step {n} precedes the "
                               f"plan in step {start} and must be repeated")
        h = history[n - 1]
        args, result = h.get("args", {}), h.get("result", {})
        if reader and args.get("observing"):
            # VER-011: the observing GET's answer is the control's observation; it must directly follow the request
            # that carried that control, as the Verifier sends it.
            if (h.get("tool") != "http_request" or args.get("path") != reader
                    or (args.get("method") or "GET").upper() != "GET" or carried is None or carried[0] != n - 1):
                return shown, {}, (f"step {n} is no observing GET of {reader} right after its control; cite the "
                                   "experiment's steps as the Verifier sent them")
            if not isinstance(result.get("status"), int):
                return shown, {}, f"proof needs answered target requests; step {n} is none"
            if not carried[2]:
                groups[carried[1]].append((n, result))
            carried = None
            continue
        if h.get("tool") != "http_request" or not isinstance(result.get("status"), int):
            return shown, {}, f"proof needs answered target requests; step {n} is none"
        if not planned_route(plan["path"], args.get("path") or "") or (
            (args.get("method") or "GET").upper() != plan.get("method", "GET")
        ):
            return shown, {}, (f"proof requests do not match the declared target: step {n} does not send "
                               f"{shown.get('method', 'GET')} {shown['path']}")
        # A query in the path counts as params, as the controller sends it; the rest of the path stays fixed.
        path, _, query = (args.get("path") or "").partition("?")
        sent = {k: dict(args.get(k) or {})
                for k in ("params", "json", "form", "headers", "path_inputs", "body_inputs")}
        sent["params"].update(parse_qsl(query, keep_blank_values=True))
        if plan.get("input_location") in ("path", "body"):
            if plan.get("input_location") == "path" and path != plan["path"]:
                return shown, {}, "path input requests must retain the exact declared template (VER-044)"
            holder = "path_inputs" if plan.get("input_location") == "path" else "body_inputs"
            value = sent[holder].pop(plan.get("input_name"), None)
            signatures.add(token([args.get("role"), path, sent]))
        else:
            values = sent[{"query": "params", "header": "headers"}.get(plan.get("input_location"),
                                                                       plan.get("input_location", "params"))]
            value = take_sink(values, plan.get("input_name"), brackets(plan))
            signatures.add(token([args.get("role"), path, sent]))
        bucket = next((k for k, v in control_map.items() if token(value) == token(v)), None)
        if bucket is None:
            return shown, {}, f"a cited request did not use a declared control value: step {n}"
        if reader:
            # Observed by the GET that follows; its own answer proves nothing, except for the probe, whose engine
            # error counts in either answer (carrier_counts).
            counted = carrier_counts(plan, result) or reads_write(shown)
            if counted:
                groups[bucket].append((n, result))
            carried = (n, bucket, counted)
            continue
        groups[bucket].append((n, result))
    if len(signatures) != 1:
        return shown, {}, "only the declared input may change; identity and other inputs must stay fixed"
    return shown, groups, None


def _error_probe_check(groups, plan) -> str | None:
    """VER-053: the engine-error sweep confirms when at least one metacharacter breaks the backend and its
    balanced counterpart does not, each repeated. Other metacharacters of the set that did not break are part of
    the sweep and do not refute it."""
    any_break = False
    for entry in plan.get("error_set", []):
        breaks = groups.get(f"break:{entry['name']}", [])
        balances = groups.get(f"balance:{entry['name']}", [])
        if any(r.get("engine_error") for _, r in breaks):
            any_break = True
        if (len(breaks) >= 2 and all(r.get("engine_error") is True for _, r in breaks)
                and len(balances) >= 2 and not any(r.get("engine_error") for _, r in balances)):
            return None
    if any_break:
        return ("a syntax-breaking metacharacter raised an engine error but its balanced counterpart did too, so "
                "the break is not what caused it")
    return ("no syntax-breaking metacharacter raised a backend engine error; a generic failure or a validation "
            "message is not proof")


def name_failed(result: dict) -> bool:
    """VER-066: whether a name-test control's answer is the evaluation error the test looks for: a server error, or
    a refusal whose answer names the error for the fresh name, as a handler that catches it may answer. A refusal
    without that text may be an ordinary input check."""
    status = result.get("status")
    if not isinstance(status, int):
        return False
    return status >= 500 or (400 <= status < 500 and result.get("name_error") is True)


def _name_check(groups, plan) -> str | None:
    """VER-066: the name test shows evaluation when every fresh unknown name fails (name_failed) and every name the
    language knows is answered without an error, each at least twice. All pairs must hold: an input looked up rather
    than evaluated would let one known name through and fail the other."""
    for n, entry in enumerate(plan.get("name_set", []), 1):
        unknown, known = groups.get(f"unknown:{n}", []), groups.get(f"known:{entry['name']}", [])
        if len(unknown) < 2 or len(known) < 2:
            return "send every name control twice; cite all controls of the name test"
        if not all(name_failed(r) for _, r in unknown):
            return ("an unknown name did not raise an evaluation error; the input may not be evaluated as code, or its "
                    "errors are answered like ordinary ones")
        if any(name_failed(r) or not (isinstance(r.get("status"), int) and r["status"] < 400) for _, r in known):
            return (f"the known name {entry['name']} failed as well, so the failure of the unknown name does not "
                    "show that the input is evaluated")
    return None


def name_test_confidence(results) -> str:
    """VER-066: medium when every unknown-name answer names the evaluator's error for its fresh name, low when only
    the status tells it (VER-013)."""
    return "medium" if results and all(r.get("name_error") is True for r in results) else "low"


def injection_check(ctx, history, cited):
    plan, groups, error = experiment_groups(history, cited, getattr(ctx, "accepted_plans", None))
    if error:
        return error
    if plan.get("kind") not in ("boolean", "timing"):
        return "declare a boolean or timing experiment for injection"
    if plan.get("error_probe"):
        # VER-053: the engine-error form expects a break to fail, so it precedes the uniform-status and repeat
        # rules. At least one metacharacter of the generated set must raise a backend engine error (classified in
        # code) on every one of its break requests that its balanced counterpart raises on none, each repeated.
        return _error_probe_check(groups, plan)
    if plan.get("name_set"):
        return _name_check(groups, plan)
    short = [f"{name} {len(group)} of 2" for name, group in groups.items() if len(group) < 2]
    if short:
        return ("repeat every declared control at least twice using distinct requests; so far " + ", ".join(short))
    statuses = {r["status"] for group in groups.values() for _, r in group}
    if len(statuses) != 1 or not all(200 <= s < 300 for s in statuses):
        # A login-bypass injection flips 401 to 200; that is proven with the auth-artifact form, not here.
        if plan.get("sql_template") and {s for s in statuses if s in (401, 403)} and any(
                200 <= s < 300 for s in statuses):
            return ("the controls flip the response status (e.g. 401 to 200); that is a login-bypass proof: "
                    "declare the plan with auth_artifact true and pointer at the token field, not a response field")
        return "error/status changes alone do not prove injection; obtain comparable successful responses"
    if plan.get("sql_marker"):
        # VER-053: each control's own generated marker (the concatenation the database computes, which an echo of
        # the sent payload cannot reproduce) returns in its response and not in the complementary one.
        markers = plan.get("markers", {})
        mp, mn = markers.get("positive", ""), markers.get("negative", "")
        if not mp or not mn:
            return "the generated markers are missing from the plan"
        try:
            pos_bodies = [body_of(ctx, n) for n, _ in groups.get("positive", [])]
            neg_bodies = [body_of(ctx, n) for n, _ in groups.get("negative", [])]
        except ValueError:
            return "the returned-marker observation is missing or incomplete"
        if not pos_bodies or not neg_bodies:
            return "cite the marker-returning control and its complementary control"
        if not all(mp in b for b in pos_bodies):
            return "the generated marker did not return through the query channel for its control"
        if any(mp in b for b in neg_bodies) or any(mn in b for b in pos_bodies):
            return "a marker returned for the complementary control too, so it is not driven by the injection"
        if not all(mn in b for b in neg_bodies):
            return "the complementary marker did not return for its control"
        return None
    if plan["kind"] == "timing":
        fast, slow = groups["baseline"], groups["positive"]
        order = ["baseline" if n in {s for s, _ in fast} else "positive" for n in sorted(cited)]
        if any(a == b for a, b in zip(order, order[1:], strict=False)):
            return "alternate timing controls and delayed requests"
        times = [r.get("elapsed_ms") for group in (fast, slow) for _, r in group]
        if any(type(t) is not int or t < 0 for t in times):
            return "every timing observation needs a measured duration"
        gap = min(r["elapsed_ms"] for _, r in slow) - max(r["elapsed_ms"] for _, r in fast)
        largest_gap = max(r["elapsed_ms"] for _, r in slow) - min(r["elapsed_ms"] for _, r in fast)
        if gap < 2000 or largest_gap > 5000:
            return "the repeated timing separation must be between 2 and 5 seconds"
        # Timing proof cannot rely on different result types or an ordinary expensive result set.
        if len({(r.get("body_sha256"), r["status"]) for g in groups.values() for _, r in g}) != 1:
            return "timing controls must return the same response"
        return "timing separation alone cannot distinguish injection from ordinary computation; use SQL challenges"
    if plan.get("expression_template"):
        try:
            expected = plan["expected_values"]
            if any(str(value) in plan[name] for name, value in expected.items()):
                return "computed answers must not appear in the supplied expression"
            if not plan.get("pointer"):
                # VER-055: in a page or text answer, each control's own result stands as a whole number, and no
                # other control's result, nor any in the baseline's answer.
                markers = own_markers(ctx)
                for name, group in groups.items():
                    for n, _ in group:
                        body = body_of(ctx, n)
                        if name in expected and not shows_number(body, expected[name], markers):
                            return "fresh arithmetic results were not returned in the controls' answers"
                        if any(shows_number(body, v, markers) for k, v in expected.items() if k != name):
                            return ("a computed result also appears in the baseline's or another control's answer, "
                                    "so the answer does not show the evaluation")
                return None
            for name, group in groups.items():
                if name == "baseline":
                    continue
                if any(str(observation(ctx, n, plan["pointer"])) != str(expected[name]) for n, _ in group):
                    return "fresh arithmetic expressions were not evaluated to the expected distinct answers"
            if len({str(observation(ctx, n, plan["pointer"])) for n, _ in groups["baseline"]}) != 1:
                return "the baseline observation is unstable"
        except ObservationError as exc:
            return str(exc)
        except (ValueError, KeyError, IndexError, TypeError):
            return "the expression observation is unavailable"
        return None
    if not complementary(plan) or not {"positive_other", "negative_other"} <= groups.keys():
        return "ordinary input-dependent results are not proof; use fresh complementary SQL predicate challenges"
    if plan.get("text") and any(plan["text"] in sent for sent in sent_texts(plan)):
        return "the selected text is part of a sent value, so its presence may be an echo"      # VER-055
    try:
        values = {name: [_observe_or_absent(ctx, n, plan) for n, _ in group] for name, group in groups.items()}
    except ObservationError as exc:
        return str(exc)
    except (ValueError, KeyError, IndexError, TypeError, RecursionError):
        return "the declared observation is missing or incomplete"
    if plan.get("pointer") and all(v is None for group in values.values() for v in group):
        return ("the selected JSON field is absent or null in every recorded answer; inspect read_response "
                "and select the result field with revise_observation") + _no_record(ctx, plan, groups)
    problem = boolean_classes(plan, values)
    return problem + _no_record(ctx, plan, groups) if problem else None


NO_RECORD = ("apart from the sent value every answer is the same, the baseline's too, so the baseline matched no "
             "stored record that a condition could show or hide (VER-008)")


def _no_record(ctx, plan, groups) -> str:
    """VER-008, VER-011: what to add to a boolean experiment's missing proof when its baseline matched no stored
    record: every recorded answer, the baseline's included, is the same once the value each request sent is taken
    out of it. A baseline that finds a record answers with more than a control that finds none, whatever the
    input does, so equal answers mean there was nothing for a condition to show or hide. Decided in code on the
    recorded answers; it changes no proof, only what the agent and the report are told."""
    sent = control_values(plan)
    rest = set()
    try:
        for name, group in groups.items():
            for n, _ in group:
                body = body_of(ctx, n)
                for form in (token(str(sent[name]))[1:-1], str(sent[name])):
                    body = body.replace(form, "") if form else body
                rest.add(body)
    except (ObservationError, KeyError):
        return ""
    if len(rest) != 1 or "baseline" not in groups:
        return ""
    return ("; " + NO_RECORD + ": use as baseline the identifier of a record a test identity may read, or create "
            "the test's own record first")


def _observe_or_absent(ctx, step, plan):
    """`observe`, with a field a complete JSON answer lacks read as no value (None) rather than a failure (VER-011):
    the presence of a result is an observation, as a text that does not occur is (VER-055). Every control already
    answered with the same successful status, and the true class must still show a value (boolean_classes)."""
    try:
        return observe(ctx, step, plan)
    except (KeyError, IndexError):
        if plan.get("pointer"):
            return None
        raise


def complementary(plan) -> bool:
    """Whether the Verifier generates the experiment's true and false controls in two complementary forms each,
    which a boolean injection proof needs (VER-011)."""
    return bool(plan.get("sql_template") or plan.get("operator_challenge") or plan.get("js_predicate_template"))


def boolean_classes(plan, values: dict[str, list]) -> str | None:
    """Why a boolean experiment's observations, per control group, do not split into the classes its proof needs,
    or None when they do (VER-011): each group answers alike every time and never with a sent value, the two true
    forms alike, the two false forms alike, true unlike false, and with a JavaScript predicate the true class
    repeating the baseline. The proof check and the evidence image (VER-035) read this one comparison."""
    observed = {}
    for name, group in values.items():
        if len({token(v) for v in group}) != 1:
            return "the selected observation is unstable across repetitions"
        if any(str(plan[k]) in token(v) for k in values if k != "baseline" for v in group):
            return "the selected observation reflects the test input"
        observed[name] = group[0]
    # A text is present for one class and absent for the other, either way round (VER-055).
    js = bool(plan.get("js_predicate_template"))
    if not plan.get("text") and observed["positive"] in (None, "", [], {}):
        return ("the true predicates produced an empty observation; choose a signal present when the condition holds"
                + ("; " + _JS_ANCHOR[0].lower() + _JS_ANCHOR[1:] if js else ""))
    if token(observed["positive"]) != token(observed["positive_other"]):
        return "the complementary true predicates did not produce the same observation"
    if token(observed["negative"]) != token(observed["negative_other"]):
        return "the complementary false predicates did not produce the same observation"
    if token(observed["positive"]) == token(observed["negative"]):
        return ("the true and false predicates did not separate the observation into two classes"
                + ("; " + _JS_ANCHOR[0].lower() + _JS_ANCHOR[1:] if js else ""))
    if js and token(observed["positive"]) != token(observed.get("baseline")):
        # VER-011: joined with && to the baseline's record, a true predicate repeats it and nothing beyond it.
        return "the true JavaScript predicates did not repeat the baseline's answer"
    return None


def injection_proof(ctx, history, cited):
    """The injection check that fits the latest accepted plan: the auth-artifact form (VER-049) for a declared
    login bypass, otherwise the response-field or timing form (VER-011). The out-of-band form (VER-048) is checked
    in proof.py, since it needs the listener's record."""
    _, plan = latest_plan(history)
    if plan.get("auth_artifact"):
        return auth_artifact_check(ctx, history, cited)
    return injection_check(ctx, history, cited)


NEGATIVE_CONTEXTS = ("A negative verdict needs true and false controls that answer alike in at least two declared "
                     "contexts on the same input, such as a numeric and a quoted one: declare another plan for the "
                     "second and cite both experiments.")


def control_failed(plan, result: dict) -> bool:
    """Whether a generated control's answer stops the experiment (VER-011): a transport error or a server error
    always; for the response-field form any non-2xx answer, since its proof needs comparable successful
    responses. An auth-artifact control (VER-049) expects 401 or 403 from its false controls, so only an error
    or a 5xx stops it. An engine-error sweep (VER-053) sends several metacharacters at once and any status is a
    valid observation for one of them, so only a transport error stops it; the proof decides on the engine-error
    class. A comparison without credentials (VER-057) expects a refusal or a 404 for some of its requests."""
    status = result.get("status", 0)
    plan = plan or {}
    # The name test (VER-066) expects its unknown names to fail, likewise.
    if plan.get("error_probe") or plan.get("name_template") or sent_in_code(plan):
        return bool(result.get("error"))
    if result.get("error") or not isinstance(status, int) or status >= 500:
        return True
    if plan.get("auth_artifact"):
        return False
    return not 200 <= status < 300


_TEMPLATE_KEYS = ("sql_template", "sql_marker", "js_predicate_template", "expression_template", "predicate_template")


def stopped_control(ctx, plan, history, steps) -> dict | None:
    """VER-011: the control an experiment stopped at, by the rule that stops it (control_failed), as its step, the
    kind of answer and the result; for a template form whose controls all answered, the first control whose
    answer shows that the template did not form a valid statement, unless a baseline's answer shows the same, so
    such text on every page is no signal. None when neither applies. It names the cause in the feedback and
    chooses the next template candidate, and decides no proof."""
    if not steps:
        return None
    last = max(steps)
    result = history[last - 1].get("result") or {}
    carrier = observed_by(plan) and (history[last - 1].get("args") or {}).get("observing") is None
    if carrier_stops(plan, result) if carrier else control_failed(plan, result):
        status = result.get("status")
        kind = ("no-answer" if result.get("error") or not isinstance(status, int)
                else "server-error" if status >= 500 else "redirect" if 300 <= status < 400
                else "refused" if status in (401, 403) else "not-found" if status in (404, 410) else "client-error")
        return {"step": last, "kind": kind, "result": result}
    if plan.get("error_probe") or not any(plan.get(k) for k in _TEMPLATE_KEYS):
        return None

    def shows_error(n):
        try:
            return template_error_signature(body_of(ctx, n))
        except ObservationError:
            return False

    baseline = [n for n in steps if str(history[n - 1].get("control") or "").startswith("baseline")]
    if any(shows_error(n) for n in baseline):
        return None
    hit = next((n for n in sorted(steps) if n not in baseline and shows_error(n)), None)
    return {"step": hit, "kind": "engine-error", "result": history[hit - 1].get("result") or {}} if hit else None


# What the feedback says about the control an experiment stopped at: the fact, which the report also shows as the
# reason (verify/report.py), and apart from it what the agent can do (VER-011, VER-024). A false condition that
# answers with an error status may be the injection working, as on a lookup by id that finds no record; it is said
# as an answer the proof cannot compare, not as a wrong path or role.
_STOPPED = {
    "server-error": ("the controls stopped at step {n}, where {c} got HTTP {s}: the template does not form a valid "
                     "statement there", "correct the template with the answer's excerpt in failed_control"),
    "engine-error": ("the answer of step {n}, to {c}, shows an engine error: the template does not form a valid "
                     "statement there", "read_response on that step shows the error; correct the template"),
    "redirect": ("the controls stopped at step {n}, where {c} was redirected (HTTP {s}) and did not reach the "
                 "handler", "send the plan as the role whose session the request needs"),
    "refused": ("the controls stopped at step {n}, where {c} was refused (HTTP {s})",
                "send the plan as a role that may use the request"),
    # A refused baseline is the request's answer to its unmodified input: a session the plan lacks, or a refusal by
    # design, as a sign-in gives for unknown credentials, which no role changes (VER-011, VER-054).
    "baseline-refused": ("the controls stopped at step {n}, where {c} was refused (HTTP {s})",
                         "if the request needs a session, send the plan as a role that may use it; if it refuses its "
                         "unmodified input by design, as a sign-in does for unknown credentials, the response-field "
                         "form has no successful answer to compare"),
    "not-found": ("the controls stopped at step {n}, where {c} got HTTP {s}: the path or the baseline does not reach "
                  "the handler", "check the path and the baseline against the source or recorded answers"),
    "client-error": ("the controls stopped at step {n}, where {c} got HTTP {s}, which the controls cannot compare",
                     "check the request against the source or recorded answers"),
    "false-status": ("the controls stopped at step {n}, where {c} got HTTP {s}: the proof compares successful "
                     "answers of both conditions, and this false condition answered with an error status",
                     "declare an observation whose false condition still answers successfully, such as a template "
                     "that keeps the baseline's request valid"),
    "no-answer": ("the controls stopped at step {n}, where {c} got no answer", "check the request"),
    # A returned-marker plan's candidates differ only in the column count; an engine error of another kind is not
    # one another count can change, so its remaining counts are not tried and the finding keeps its experiments.
    "not-width": ("the controls stopped at step {n}, where {c} got an engine error that is not a column-count "
                  "error, so another column count cannot help and the remaining ones were not tried",
                  "correct the rest of the declaration with the answer's excerpt in failed_control"),
}


def _width_unrelated(ctx, plan, n) -> bool:
    """Whether a returned-marker control's answer shows an engine error other than a column-count error (VER-011,
    VER-053): then its other column counts cannot fix it. An answer without engine text, such as a generic error
    page, leaves the cause open, so the counts are still tried."""
    if not plan.get("sql_marker"):
        return False
    try:
        body = body_of(ctx, n)
    except ObservationError:
        return False
    return engine_error_signature(body) and _COLUMN_COUNT.search(_unescaped(body)) is None


def _stopped_feedback(ctx, plan, stop, history) -> tuple[str, str, dict]:
    n, result = stop["step"], stop["result"]
    label = history[n - 1].get("control")
    kind = stop["kind"]
    if str(label or "").startswith("false") and kind in ("redirect", "refused", "not-found", "client-error"):
        kind = "false-status"
    if str(label or "").startswith("baseline") and kind == "refused":
        kind = "baseline-refused"
    template = stop["kind"] in ("server-error", "engine-error")
    if template and _width_unrelated(ctx, plan, n):
        kind = "not-width"
    fact, action = _STOPPED[kind]
    failed = {"step": n, "status": result.get("status"),
              "excerpt": (result.get("error") or result.get("body_excerpt") or "")[:300],
              # whether the template failed, and whether the plan's next candidate can address it (agent/loop.py)
              "template": template, "candidates": kind != "not-width"}
    if stop["kind"] == "redirect" and result.get("location"):
        failed["location"] = result["location"]
    return (fact.format(n=n, c=f"control '{label}'" if label else "a control", s=result.get("status")),
            action + ", then revise the plan, or submit the verdict the evidence supports", failed)


def injection_ready(ctx, history, steps):
    """Whether the controls the Verifier just ran already meet the injection proof (VER-011), reported to the
    agent so its next step is the verdict. Pure: it sets no verdict and writes no evidence; proof.py still
    re-checks the cited steps before a confirmed verdict stands. When the controls stopped at an answer, or a
    template's answer shows that it did not form a valid statement, the feedback names that step and why, so the
    agent can act on it without reading the step itself (stopped_control)."""
    plan_step, plan = latest_plan(history)
    if agent_controls(plan):
        # Controls the agent chose itself ran as an experiment: they can carry a negative verdict, never a
        # confirmation; name the declaration that could confirm, or that none can (VER-011).
        form = confirming_form(getattr(ctx.plan, "cwe", None), plan.get("input_location"))
        feedback = {"proof": "negative-only", "steps": sorted(steps),
                    "reason": "controls you chose can support a negative verdict, never a confirmation",
                    "next": (f"to confirm, declare a plan with {form}; " if form else
                             "no declaration can confirm this finding's CWE through this input; ")
                    + "otherwise submit the verdict these steps support, citing them. " + NEGATIVE_CONTEXTS}
    else:
        problem = injection_proof(ctx, history, steps)
        if problem is None and plan.get("name_template"):
            # VER-066: the name test shows the weakness without an exploit; it never confirms.
            return {"proof": "holds", "level": "shown-without-exploit", "steps": sorted(steps),
                    "next": "submit_verdict shown-without-exploit and cite these steps in proof_steps; a confirmation "
                            "still needs a form that returns a computed result or reaches the listener"}
        if problem is None:
            return {"proof": "holds", "steps": sorted(steps),
                    "next": "submit_verdict confirmed and cite these steps in proof_steps"}
        feedback = {"proof": "missing", "reason": problem, "steps": sorted(steps),
                    "next": "revise the plan with a corrected template, or submit the verdict the evidence supports"
                    + ("" if plan.get("error_probe") or plan.get("name_template") or plan.get("kind") != "boolean"
                       else ". " + NEGATIVE_CONTEXTS)}
    # VER-043: when the recorded experiments already meet a negative verdict, say which steps to cite, as for a
    # confirmation; the experiment that just ran need not be one of them.
    from .proof import negative_ready

    if ready := negative_ready(ctx, history, (plan_step, steps)):
        feedback["negative_ready"] = ready
    stop = stopped_control(ctx, plan, history, steps)
    if stop is not None:
        # The stopped control, not the count of recorded controls, is what the agent and the report need to know;
        # no other observation can recover the controls that were not sent.
        feedback["reason"], feedback["next"], feedback["failed_control"] = _stopped_feedback(ctx, plan, stop, history)
    elif revisable_observation(plan):
        feedback["plan_step"] = plan_step
        feedback["next"] = (f"If only the observation is wrong, call revise_observation with plan_step {plan_step} "
                            "and exactly one of text or pointer"
                            + (", with answers write to read the write's own answers instead of the GET's"
                               if observed_by(plan) and not reads_write(plan) else "")
                            + "; it rechecks all recorded controls without requests. "
                            "Missing or incomplete evidence still needs new tests. Otherwise: " + feedback["next"])
    return feedback


def callback_injection_check(ctx, history, cited):
    """VER-048: a blind injection is confirmed when the injecting control reaches the loopback listener and the
    inert-URL control does not. The listener, not the model, observed each hit; the controls buy nothing beyond
    the callback correlation, and no application data is read."""
    plan, groups, error = experiment_groups(history, cited, getattr(ctx, "accepted_plans", None))
    if error:
        return error
    if not plan.get("oob_template"):
        return "declare an out-of-band template for a callback injection proof"
    positive, negative = groups.get("positive", []), groups.get("negative", [])
    if len(positive) < 2:
        return "repeat the injecting control at least twice so each attempt carries its own callback nonce"
    if not negative:
        return "cite the inert-URL control, whose missing callback rules out an ordinary URL fetch"
    if not all(r.get("callback_hit") is True for _, r in positive):
        return "every injecting request must produce a correlated callback hit"
    if any(r.get("callback_hit") for _, r in negative):
        return "the inert-URL control reached the listener, so a callback does not prove injection here"
    return None


def auth_artifact_check(ctx, history, cited):
    """VER-049: positive artifacts must access the declared protected resource; every baseline and negative
    control must fail that read. Presence alone is not authenticated access. Values remain withheld."""
    plan, groups, error = experiment_groups(history, cited, getattr(ctx, "accepted_plans", None))
    if error:
        return error
    if not plan.get("auth_artifact"):
        return "declare an auth-artifact experiment for a login-bypass proof"
    present_groups = [k for k in ("positive", "positive_other") if k in groups]
    absent_groups = [k for k in ("baseline", "negative", "negative_other") if k in groups]
    if not present_groups or "negative" not in absent_groups:
        return "cite the generated true and false predicate controls so the auth flip can be compared"
    if any(not group or not all(r.get("auth_artifact") is True for _, r in group)
           for group in (groups[k] for k in present_groups)):
        return "every true-predicate control must yield the authenticated artifact"
    if any(r.get("auth_artifact") for k in absent_groups for _, r in groups[k]):
        return "a false-predicate control or the baseline also authenticated, so the injection is not shown"
    from .auth_followup import declaration

    check = declaration(ctx, plan["path"])
    if not check:
        return "login-bypass proof needs the declared protected follow-up resource"
    for kind, group in groups.items():
        for _, result in group:
            observed = result.get("auth_access") or {}
            if observed.get("path") != check["path"] or type(observed.get("status")) is not int:
                return "every control needs its recorded protected-resource follow-up"
            if not 200 <= observed["status"] < 500:
                return "a failed follow-up cannot establish the protected-resource contrast"
            if observed.get("pointer") != check["pointer"] or observed.get("value") != check["value"]:
                return "follow-up observations must match the operator's declared resource"
            if kind in present_groups:
                if (observed.get("matched") is not True or observed.get("artifact_supplied") is not True
                        or not 200 <= observed["status"] < 300):
                    return "positive artifacts must access the declared protected resource"
            elif observed.get("matched") is not False:
                return "baseline or negative control also reached the protected resource"
    return None


def answer_status(res, refused: int = 400) -> int:
    """The status an access comparison judges an answer by (VER-086): a GraphQL answer that holds only errors is no
    access although its status is 200. It counts as a client error, `refused` where the comparison itself shows that
    the same request is a valid one for another account."""
    return refused if res.get("graphql_errors_only") else res["status"]


def access_observations(ctx, history, cited):
    _, plan = latest_plan(history)
    resources = (getattr(ctx, "scope", {}) or {}).get("test_resources", [])
    resource = next((r for r in resources if r["id"] == plan.get("resource") and r["finding_id"] == ctx.plan.id), None)
    if plan.get("kind") != "access-control" or resource is None:
        return [], None, "declare an access-control plan using an operator-supplied test resource"
    matched = []
    for n in cited:
        h = history[n - 1]
        args, res = h.get("args", {}), h.get("result", {})
        if (
            h.get("tool") != "http_request"
            or type(res.get("status")) is not int
            or args.get("path") != resource["path"]
            or (args.get("method") or "GET").upper() != resource.get("method", "GET")
            or any((args.get(k) or {}) != resource.get(k, {})
                   for k in ("params", "json", "form", "headers", "path_inputs"))
        ):
            return [], resource, "every citation must request the declared resource with the same inputs"
        response = getattr(ctx, "responses", {}).get(n, {})
        if not response.get("complete"):
            return [], resource, "the resource observation is missing or incomplete"
        try:
            if resource["pointer"]:
                present = token(observation(ctx, n, resource["pointer"])) == token(resource["value"])
            else:
                present = (
                    isinstance(resource["value"], str)
                    and resource["value"] in response.get("body", "")
                    and resource["value"] not in token(args)
                )
        except (ValueError, KeyError, IndexError, TypeError, RecursionError):
            # An absent field in a valid JSON object differs from unreadable/truncated data.
            try:
                json.loads(response["body"])
            except (ValueError, KeyError, TypeError, RecursionError):
                return [], resource, "the resource response cannot be inspected"
            present = False
        matched.append(
            (
                args.get("role") or "anonymous",
                response.get("identity"),
                answer_status(res),
                bool(present and res.get("length")),
            )
        )
    return matched, resource, None


def _sent(args) -> str:
    return token({k: args.get(k) for k in ("path", "params", "json", "form")})


def _access_steps(ctx, history, cited, plan):
    """The cited steps of a self-made access proof, split into writes and reads. Every read is an answered GET, or a
    GraphQL query sent as POST under a plan that reads so (VER-086), to one path that matches the plan's, with
    the same inputs: (step, role, response, result). The steps may precede the latest plan (VER-043); a negative
    verdict is held to its plan in proof._negative."""
    writes, reads, shapes = [], [], set()
    for n in cited:
        h = history[n - 1]
        args, res = h.get("args", {}), h.get("result", {})
        method = (args.get("method") or "GET").upper()
        if h.get("tool") != "http_request" or type(res.get("status")) is not int:
            return [], [], f"proof needs answered target requests; step {n} is none"
        if method in ("POST", "PUT", "PATCH") and not graphql.reads_by_post(plan, args):
            writes.append((n, args.get("role") or None, res))
            continue
        if args.get("comparison") is True and args.get("path") == plan.get("control_path"):
            continue        # VER-078: the random path of a comparison the Verifier sent is no read of the function
        if method != plan.get("method", "GET") or not route_matches(plan["path"], args.get("path", "")):
            return [], [], (f"every read must request the planned path with the planned method: step {n} does not "
                            f"send {plan.get('method', 'GET')} {plan['path']}")
        shapes.add(token([args.get("path"), *((args.get(k) or {}) for k in ("params", "json", "form"))]))
        response = getattr(ctx, "responses", {}).get(n)
        if not response:
            return [], [], "the resource observation is missing"
        reads.append((n, args.get("role") or None, response, res))
    if len(shapes) > 1:
        return [], [], "every read must request the same resource with the same inputs"
    return writes, reads, None


def owned_check(ctx, history, cited, *, negative=False, blocked=False):
    """A resource the owner created with the finding's marker (VER-010, VER-014): the owner reads the marker back,
    a read without a role does not show it, and another normal account's read decides."""
    _, plan = latest_plan(history)
    owner, marker = plan["owner"], "".join(getattr(ctx, "marker", None) or ())
    if not marker:
        return "this run has no marker for the finding"
    if any(h.get("tool") == "http_request" and type(h.get("result", {}).get("status")) is int
           and marker in _sent(h.get("args", {})) and (h.get("args", {}).get("role") or None) != owner
           for h in history):
        return "an identity other than the owner sent the marker"
    writes, reads, error = _access_steps(ctx, history, cited, plan)
    if error:
        return error
    if not writes or any(role != owner or not 200 <= answer_status(res) < 300 for _, role, res in writes):
        return "cite the owner's answered write that carries the marker"
    if not any(marker in _sent(history[n - 1]["args"]) for n, _, _ in writes):
        return "no cited write of the owner carries the marker"
    if any(n < min(w for w, _, _ in writes) for n, *_ in reads):
        return "the reads must follow the owner's write"
    if any(marker in _sent(history[n - 1]["args"]) for n, *_ in reads):
        return "a read that sends the marker itself does not count"
    seen = []
    for _, role, response, res in reads:
        present = marker in response.get("body", "")
        if not present and not response.get("complete"):
            return "a response is incomplete, so the marker's absence is not established"
        # Every read sends the same inputs and the owner's shows the record, so errors alone refuse it (VER-086).
        status = answer_status(res, 403)
        seen.append((role, response.get("identity"), status, present and 200 <= status < 300))
    owners = {i for role, i, _, present in seen if role == owner and present}
    if not owners:
        return "the owner's read does not show the marker"
    anonymous = [present for role, *_, present in seen if role is None]
    if not anonymous:
        return "cite a read without a role"
    if any(anonymous):
        return ("the marker is visible without a login, so the resource is public unless the application itself keeps "
                "it to its owner: plan existing with records and list_path to show that (VER-087)")
    normal = normal_roles(getattr(ctx, "identities", None))
    others = [(i, status, present) for role, i, status, present in seen
              if role in normal and role != owner and i is not None and i not in owners]
    if negative:
        if any(present for _, _, present in others):
            return "the marker is present for the other account"
        if any(status in (403, 404) if blocked else 200 <= status < 300 for _, status, _ in others):
            return None
    elif any(present for _, _, present in others):
        return None
    return "the resource lacks a valid contrast between its owner and an independent other normal account"


def _names(text: str, name: str) -> bool:
    """Whether `text` names the account `name`: its user name, in any case, not as part of a longer word."""
    return re.search(rf"(?<!\w){re.escape(name)}(?!\w)", text or "", re.IGNORECASE) is not None


def existing_collection(template: str) -> str | None:
    """The read of a record's collection that lists whose records they are (VER-067): the planned path before its
    one placeholder, such as /api/cards for /api/cards/:id; None for a path with no placeholder or several."""
    parts = urlsplit(template or "").path.split("/")
    marks = [i for i, p in enumerate(parts) if _PLACEHOLDER.fullmatch(p)]
    return "/".join(parts[:marks[0]]) if len(marks) == 1 and marks[0] >= 2 else None


def _record_id(template: str, path: str) -> str | None:
    """The identifier `path` gives the one placeholder of `template`, or None."""
    parts = urlsplit(template or "").path.split("/")
    marks = [i for i, p in enumerate(parts) if _PLACEHOLDER.fullmatch(p)]
    if len(marks) != 1 or not route_matches(template, path):
        return None
    return urlsplit(path).path.split("/")[marks[0]]


def _own_ids(item: dict) -> set[str]:
    """The identifier an object states for itself, as `id` or, as document databases name it, `_id`."""
    return {str(v) for v in (item.get("id"), item.get("_id"))
            if isinstance(v, int | str) and not isinstance(v, bool) and str(v)}


def _json_values(body: str) -> tuple[set[str], set[str]]:
    """The identifiers a JSON list states for its items, each object's own, and every scalar value it
    holds; both empty for an answer that is not JSON."""
    try:
        value = json.loads(body or "")
    except ValueError:
        return set(), set()
    ids, leaves, stack = set(), set(), [value]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            ids |= _own_ids(item)
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
        elif item is not None:
            leaves.add(str(item))
    return ids, leaves


# A client error that refuses the record, unlike a missing login, a timeout or a rate limit (VER-067).
_NOT_REFUSALS = {401, 407, 408, 429}


def record_key(args) -> str:
    """What tells one record read from another: the path, and the inputs where the request has any, such as the
    GraphQL argument that names the record (VER-086)."""
    inputs = {k: args[k] for k in ("params", "json", "form") if args.get(k)}
    return args.get("path", "") + ("\n" + token(inputs) if inputs else "")


def existing_check(ctx, history, cited, *, negative=False, blocked=False, plan=None):
    """A record the owner already has (VER-067). It is the owner's when the owner's complete answer names the owner's
    user name and no other normal account's, or when the owner's read of the record's collection lists its
    identifier and another normal account's read of that collection does not hold it; that account's own record,
    shown the same way, is the contrast. A read without a role must not get the owner's answer, and the other
    account's read confirms with the owner's identical answer (the recorded digest, taken before redaction) when its
    own record differs. Negatively, 403 or 404 for the other account's read of the owner's record, or another client
    error while its own record is answered, gives blocked-by-control, a complete answer without the record
    not-reproducible. Only GETs of the planned route and of its collection count; a record that names neither account
    or both, and a list both accounts see alike, prove nothing."""
    plan = plan or latest_plan(history)[1]
    owner = plan["existing"]
    ctx.existing_form = None                  # the form a passing check names: by user name or by list
    normal = normal_roles(getattr(ctx, "identities", None))
    sessions = getattr(ctx, "sessions", None)
    names = {role: (sessions.user_name(role) if sessions is not None else None) or "" for role in normal}
    accounts = {}
    if len(names.get(owner, "")) >= 3:
        accounts = {role: name for role, name in names.items()
                    if role == owner or (len(name) >= 3 and name.lower() != names[owner].lower())}
    collection = existing_collection(plan["path"])
    reads, lists = [], {}
    for n in cited if isinstance(cited, list) else []:
        h = history[n - 1] if type(n) is int and 1 <= n <= len(history) else {}
        args, res = h.get("args") or {}, h.get("result") or {}
        if h.get("tool") != "http_request" or type(res.get("status")) is not int:
            return f"proof needs answered target requests; step {n} is none"
        path, role = args.get("path", ""), args.get("role") or None
        if path == plan.get("list_path"):
            continue                          # the list of VER-087; this proof reads the collection's only
        listing = bool(collection) and urlsplit(path).path.rstrip("/") == collection
        method = plan.get("method", "GET")
        if (args.get("method") or "GET").upper() != method or not (route_matches(plan["path"], path) or listing):
            return (f"every cited request must be a {method} of the planned path {plan['path']}"
                    + (f" or of its collection {collection}" if collection else "") + f"; step {n} is not")
        response = getattr(ctx, "responses", {}).get(n)
        if not response:
            return "the resource observation is missing"
        if not listing:
            reads.append((role, record_key(args), answer_status(res), response))
        elif role in normal and 200 <= answer_status(res) < 300 and response.get("complete"):
            lists.setdefault(role, {}).setdefault(path, _json_values(response.get("body", "")))

    def listed(role, against):
        """The identifiers `role`'s reads of the collection list that `against`'s same reads do not hold."""
        mine = lists.get(role, {})
        return {i for path, (ids, _) in mine.items() if path in lists.get(against, {})
                for i in ids if i not in lists[against][path][1]}

    def answered(status):
        return 200 <= status < 300

    def names_only(response, role):
        """The complete answer names `role`'s account and no other normal account of the run."""
        body = response.get("body", "")
        return role in accounts and bool(response.get("complete")) and _names(body, accounts[role]) and not any(
            _names(body, name) for other, name in accounts.items() if other != role)

    others = [role for role in normal if role != owner]

    def owns(role, path, response, against):
        """How `role`'s answered read at `path` is shown to be its own record and not `against`'s."""
        if names_only(response, role):
            return "named"
        if _record_id(plan["path"], path.split("\n", 1)[0]) in listed(role, against):
            return "listed"
        return None

    owned = {}
    for role, path, status, response in reads:
        if role == owner and answered(status) and response.get("digest"):
            ways = {how for other in others if (how := owns(owner, path, response, other))}
            if ways:
                owned.setdefault(path, (response, "named" if "named" in ways else "listed"))
    if not owned:
        ways = (["one whose complete answer names its user name and no other account's"] if len(accounts) >= 2
                else [])
        if collection:
            ways.append(f"one whose identifier {owner}'s GET of {collection} lists while the other account's GET of "
                        "it does not hold it; cite both")
        if not ways:
            return (f"{owner} signs in without a user name a record could name, and {plan['path']} has no "
                    "collection whose list shows whose record it is")
        return f"cite {owner}'s answered read of its own record, " + ", or ".join(ways)
    def own_record(role, path, mine, how):
        """`role`'s answered read of its own record, shown as the owner's record was, with another answer."""
        return any(r_ == role and p != path and answered(s) and r.get("digest") != mine["digest"]
                   and owns(role, p, r, owner) == how for r_, p, s, r in reads)

    problem = "cite a read of the owner's record without a role"
    for path, (mine, how) in owned.items():
        anonymous = [(status, r) for role, p, status, r in reads if role is None and p == path]
        if not anonymous:
            continue
        if any(answered(s) and (r.get("digest") == mine["digest"]
                                or how == "named" and _names(r.get("body", ""), accounts[owner]))
               for s, r in anonymous):
            return "the owner's record is visible without a login, so it is public"
        theirs = [(role, s, r) for role, p, s, r in reads
                  if role in others and p == path and r.get("identity") != mine.get("identity")]
        present = [role for role, s, r in theirs if answered(s) and (
            r.get("digest") == mine["digest"] or how == "named" and _names(r.get("body", ""), accounts[owner]))]
        if negative:
            if present:
                return "the owner's record is present for the other account"
            if (blocked and any(s in (403, 404) or 400 <= s < 500 and s not in _NOT_REFUSALS
                                and own_record(role, path, mine, how) for role, s, r in theirs)
                    or not blocked and any(answered(s) and r.get("complete") for _, s, r in theirs)):
                ctx.existing_form = "named-record" if how == "named" else "listed-record"
                return None
            problem = ("cite the other account's read of the owner's record answered 403 or 404, or another client "
                       "error other than 401, 407, 408 or 429 together with that account's answered read of its own "
                       "record" if blocked else
                       "cite the other account's complete answered read of the owner's record without that record")
            continue
        for role in dict.fromkeys(role for role, s, r in theirs if answered(s) and r.get("digest") == mine["digest"]):
            if own_record(role, path, mine, how):
                ctx.existing_form = "named-record" if how == "named" else "listed-record"
                return None
        problem = ("another normal account must get the owner's identical answer for its record, and that "
                   "account's read of its own record must "
                   + ("name its user name and not the owner's" if how == "named" else
                      f"be one that its GET of {collection} lists and {owner}'s does not hold, with another answer"))
    return problem


def _objects(value, listed=False):
    """Every object of a JSON value, with whether it stands in a list."""
    stack = [(value, listed)]
    while stack:
        item, inside = stack.pop()
        if isinstance(item, dict):
            yield item, inside
            stack.extend((v, inside) for v in item.values())
        elif isinstance(item, list):
            stack.extend((v, True) for v in item)


def _shows_record(body: str, record: str, identifier: str) -> bool:
    """Whether a JSON answer lists the record of the answer `record`: an item with its identifier that does not
    contradict it in every common field, or, for an item without an identifier, the same values in all common
    fields, at least two or one longer text. In doubt it does, so that a public record is not taken for a private
    one (VER-087)."""
    try:
        answer, mine = json.loads(body or ""), json.loads(record or "")
    except (ValueError, RecursionError):
        return False

    def fields(item):
        return {k: v for k, v in item.items() if k not in ("id", "_id") and v is not None
                and not isinstance(v, dict | list)}

    objects = [o for o, _ in _objects(mine)]
    own = [fields(o) for o in objects if identifier in _own_ids(o)] or [
        fields(o) for o in objects if not any(isinstance(v, dict | list) for v in o.values())]
    for item, inside in _objects(answer):
        ids, values = _own_ids(item), fields(item)
        if not inside or ids and identifier not in ids:
            continue
        for known in own:
            common = known.keys() & values.keys()
            same = [known[k] for k in common if known[k] == values[k]]
            if ids and (same or not common):
                return True
            if not ids and len(same) == len(common) and (
                    len(same) >= 2 or any(isinstance(v, str) and len(v) >= 8 for v in same)):
                return True
    return False


def open_record_check(ctx, history, cited, plan) -> tuple[str | None, str | None]:
    """A record of an account that a request without credentials gets (VER-087), from the reads the Verifier sent
    for a plan with `records`: (what reserves the record for its owner, None), (None, why that is not shown), or
    (None, None) where the request without credentials did not get the record. It must get the owner's identical
    answer, and another record must answer differently. The reservation is the operator's access rule for the
    request, or a list that holds the record for its owner, not for another normal account, and is refused without
    credentials. Any list read in the run (ctx.lists_read) that shows the record to someone else makes it public."""
    from .access_policy import access_rule

    owner, responses = plan["existing"], getattr(ctx, "responses", {}) or {}
    steps = [n for n in cited if type(n) is int and 1 <= n <= len(history)] if isinstance(cited, list) else []

    def answers(numbers):
        """(role, request key, status, recorded response) of each answered request among `numbers`."""
        for n in numbers:
            h = history[n - 1]
            args, res = h.get("args") or {}, h.get("result") or {}
            if h.get("tool") == "http_request" and type(res.get("status")) is int and responses.get(n):
                yield args.get("role") or None, record_key(args), answer_status(res, 403), responses[n]

    def ok(status):
        return 200 <= status < 300

    keys = {role: record_key(_record_read(plan, role)) for role in plan["records"]}
    sent = list(answers(steps))
    mine = next((r for role, key, status, r in sent if role == owner and key == keys[owner] and ok(status)
                 and r.get("digest") and r.get("complete")), None)
    if mine is None or not any(role is None and key == keys[owner] and ok(status)
                               and r.get("digest") == mine["digest"] and r.get("identity") != mine.get("identity")
                               for role, key, status, r in sent):
        return None, None
    if not any(role is None and key in keys.values() and key != keys[owner]
               and (not ok(status) or r.get("digest") and r["digest"] != mine["digest"])
               for role, key, status, r in sent):
        return None, ("the owner's record is visible without a login, but another account's record gives the same "
                      "answer, so the answer does not depend on the record")
    ctx.existing_form = "open-record"
    if access_rule(getattr(ctx, "scope", None), plan.get("method", "GET"), plan["path"]) is not None:
        return "operator rule", None          # whether the access breaks it is established_restriction's decision
    public = "the owner's record is visible without a login, so it is public unless the application keeps it private"
    identifiers = {role: str(record) if graphql.is_variable(plan.get("input_name"))
                   else unquote(_record_id(plan["path"], record) or "") for role, record in plan["records"].items()}
    identifier = identifiers[owner]
    # A list that shows any of the compared records to someone else is a public one, whoever read it.
    lists = [(role, text) for (role, key), text in list((getattr(ctx, "lists_read", None) or {}).items())
             if key not in keys.values()]
    for holder, key in keys.items():
        for record in (r for role, k, status, r in sent if role == holder and k == key and ok(status)):
            if any(role != holder and _shows_record(text, record.get("body", ""), identifiers[holder])
                   for role, text in lists):
                return None, public + ": a list shows such a record to another account or without a login too"
    normal = normal_roles(getattr(ctx, "identities", None))
    for path in record_lists(plan):
        reads = [(role, status, r) for role, key, status, r in sent if key == path]
        full = [(role, r, *_json_values(r.get("body", ""))) for role, status, r in reads
                if role in normal and ok(status) and r.get("complete")]
        if (any(role == owner and identifier in ids for role, _, ids, _ in full)
                and any(role != owner and r.get("identity") != mine.get("identity") and _is_json(r.get("body"))
                        and identifier not in leaves for role, r, _, leaves in full)
                and any(role is None for role, *_ in reads)
                # The same request answers the owner, so a redirect is the way to the login.
                and all(status in (401, 403) or 300 <= status < 400 for role, status, _ in reads if role is None)):
            return path, None
    return None, (public + ": give list_path, a GET that lists an account's own records, shows this one to "
                  f"{owner} and not to the other account, and is refused without a login")


def _is_json(body) -> bool:
    try:
        json.loads(body or "")
    except (ValueError, RecursionError):
        return False
    return True


def body_id(args, field) -> str | None:
    """The identifier a request names in the top-level body field `field`, as text, or None (VER-010)."""
    for key in ("json", "form"):
        body = args.get(key)
        value = body.get(field) if isinstance(body, dict) else None
        if isinstance(value, int | str) and not isinstance(value, bool) and str(value):
            return str(value)
    return None


def shown_ids(text: str, ids, marker: str, field: str) -> set[str]:
    """The identifiers of `ids` that a JSON answer shows as the `field` or id of a record that also holds `marker`
    (VER-010): the owner's read of a collection ties the created identifier to the marked record, as a path that
    names the record does for a single one. Nothing for an answer that is no JSON."""
    try:
        answer = json.loads(text)
    except (ValueError, RecursionError):
        return set()
    found, stack, seen = set(), [answer], 0
    while stack and seen < 5000:
        node, seen = stack.pop(), seen + 1
        if isinstance(node, dict):
            for key, value in node.items():
                if (isinstance(key, str) and key.lower() in ("id", field.lower()) and isinstance(value, int | str)
                        and not isinstance(value, bool) and str(value) in ids
                        and any(isinstance(v, str) and marker in v for v in node.values())):
                    found.add(str(value))
            stack.extend(v for v in node.values() if isinstance(v, dict | list))
        elif isinstance(node, list):
            stack.extend(v for v in node if isinstance(v, dict | list))
    return found


def change_sender(history, plan) -> str | None:
    """Who sent the change of a write proof (VER-010): the role of the first answered write that carries the plan's
    second marker, "" for one without credentials, None where none was answered. The marker is the plan's own, so
    a change under another plan is never taken for it."""
    change, second = plan.get("change"), plan.get("second_marker")
    if not isinstance(change, dict) or not second:
        return None
    for h in history:
        args = h.get("args") or {}
        if (h.get("tool") == "http_request" and type((h.get("result") or {}).get("status")) is int
                and (args.get("method") or "GET").upper() == change["method"] and second in _sent(args)):
            return args.get("role") or ""
    return None


def changed_check(ctx, history, cited, *, negative=False, blocked=False):
    """A write on a resource the owner created (VER-010, VER-014): the owner writes the marker and reads it back,
    another normal account, or a request without credentials, writes the second marker to that record by the
    identifier its creation returned and the owner's read confirmed (ctx.owned), in the path or, with
    change.id_field, in that body field, and the owner's next read decides: the second marker confirms, the first
    alone after a 403 or 404, or a 401 without credentials, gives blocked-by-control. Only one identity may have
    sent the second marker, so the read shows whose change went through."""
    _, plan = latest_plan(history)
    owner, change = plan["owner"], plan["change"]
    first, second = "".join(getattr(ctx, "marker", None) or ()), plan.get("second_marker") or ""
    if not first or not second:
        return "this run has no markers for the finding"
    for h in history:
        args = h.get("args") or {}
        if h.get("tool") != "http_request" or type(h.get("result", {}).get("status")) is not int:
            continue
        if first in _sent(args) and (args.get("role") or None) != owner:
            return "an identity other than the owner sent the marker"
        if second in _sent(args) and (args.get("role") or None) == owner:
            return "the owner sent the second marker itself"
        if second in _sent(args) and (args.get("role") or "") != change_sender(history, plan):
            return "two identities sent the second marker, so the owner's read does not show whose change it was"
    writes, reads, error = _access_steps(ctx, history, cited, plan)
    if error:
        return error
    responses, created = getattr(ctx, "responses", {}), getattr(ctx, "owned", None) or set()
    creates = [n for n, role, res in writes
               if role == owner and 200 <= answer_status(res) < 300 and first in _sent(history[n - 1]["args"])]
    if not creates:
        return "cite the owner's answered write that carries the marker"
    owner_ids = {responses.get(n, {}).get("identity") for n in creates}
    normal, changes = normal_roles(getattr(ctx, "identities", None)), []
    for n, role, res in writes:
        args = history[n - 1]["args"]
        if n in creates:
            continue
        if not ((role is None or role in normal and role != owner) and second in _sent(args)
                and (args.get("method") or "GET").upper() == change["method"]
                and route_matches(change["path"], args.get("path", ""))):
            return ("a cited write is neither the owner's creation nor the change by another normal account or "
                    "without credentials")
        if change.get("id_field"):
            # VER-010: the change names the record in a body field; it must be the one the owner created.
            if body_id(args, change["id_field"]) not in created:
                return "the change must name the record the owner's write created in its id field"
        else:
            segments = record_segments(change["path"], args.get("path", ""))
            if not segments or any(unquote(s) not in created for s in segments):
                return "the change must name the record the owner's write created"
        if responses.get(n, {}).get("identity") in owner_ids:
            return "the change came from the owner's own session"
        changes.append((n, res))
    if not changes:
        return "cite the other account's write of the second marker to the created record, or the one without a role"
    step, answer = min(changes, key=lambda c: c[0])
    if any(n > step for n in creates):
        return "the owner's write must come before the change"
    if any(first in _sent(history[n - 1]["args"]) or second in _sent(history[n - 1]["args"]) for n, *_ in reads):
        return "a read that sends a marker itself does not count"
    owner_reads = sorted((n, response, res) for n, role, response, res in reads if role == owner)
    if not any(min(creates) < n < step and first in response.get("body", "") and 200 <= answer_status(res) < 300
               for n, response, res in owner_reads):
        return "the owner's read does not show the marker before the change"
    after = [(response, res) for n, response, res in owner_reads if n > step]
    if not after:
        return "cite the owner's read after the change"
    response, res = after[0]                                    # the owner's next read decides
    ok = 200 <= answer_status(res) < 300
    shows_second, shows_first = ok and second in response.get("body", ""), ok and first in response.get("body", "")
    if not shows_second and not response.get("complete"):
        return "the owner's read after the change is incomplete, so the second marker's absence is not established"
    if not negative:
        return None if shows_second else "the owner's next read after the change does not show the second marker"
    if shows_second:
        return "the owner's read shows the second marker, so the change went through"
    if not blocked:
        return ("a change without effect shows no protection; only a 403 or 404, or a 401 without credentials, gives "
                "blocked-by-control")
    if answer["status"] in ((403, 404) if change_sender(history, plan) else (401, 403, 404)) and shows_first:
        return None
    return ("the change was not refused with 403 or 404 (without credentials also 401), or the owner's read no longer "
            "shows the marker")


REFERENCE_ANONYMOUS = ("a request without a role got a 2xx answer, so the privileged-function comparison cannot "
                       "confirm this finding; missing authentication is proven by the comparison without "
                       "credentials (signed_in) or a configured test_resource")


def reference_unavailable(ctx, history: list[dict]) -> dict | None:
    """Told to the agent as soon as an accepted privileged-function plan can no longer confirm (VER-010, VER-036):
    its request without a role was answered 2xx with content. The finding may still name another path, so the
    agent decides; nothing stops here, and the proof check refuses that plan with the same reason."""
    if getattr(ctx.plan, "cls", None) != "access-control" or not history:
        return None
    _, plan = latest_plan(history)
    if plan.get("kind") != "access-control" or not plan.get("reference") or plan.get("owner"):
        return None
    h = history[-1]
    args, res = h.get("args") or {}, h.get("result") or {}
    if (h.get("tool") == "http_request" and not args.get("role") and not args.get("prerequisite")
            and isinstance(res.get("status"), int) and 200 <= answer_status(res) < 300 and res.get("length")
            and planned_route(plan.get("path") or "", args.get("path") or "")):
        return {"reason": REFERENCE_ANONYMOUS,
                "next": "plan_test with signed_in set to an account of this run and the same path, or plan another "
                        "path of this finding where a request without a role is refused"}
    return None


def privileged_check(ctx, history, cited, *, negative=False, blocked=False, plan=None):
    """A privileged function (VER-010, VER-041): the privileged account gets 2xx, a request without a role 401 or
    403, and a normal account the identical answer (confirmed) or 403/404 (blocked-by-control). Identical means the
    same unredacted bytes (the recorded response's digest): an answer that names its own user is never identical,
    a list that names every user can be."""
    if negative and not blocked:
        return "a different answer for the normal account does not show that the function is protected"
    plan = plan or latest_plan(history)[1]
    writes, reads, error = _access_steps(ctx, history, cited, plan)
    if error or writes:
        return error or "a privileged comparison only reads"
    reference = [(response.get("identity"), response["digest"]) for _, role, response, res in reads
                 if role == plan["reference"] and 200 <= answer_status(res) < 300 and res.get("length")
                 and response.get("digest")]
    if not reference:
        return "the privileged account's request was not answered with content"
    # The same request is a valid one, since the privileged account got content, so errors alone refuse (VER-086).
    statuses = [answer_status(res, 403) for _, role, _, res in reads if role is None]
    if not blocked and (not statuses or any(s not in (401, 403) for s in statuses)):
        if any(200 <= s < 300 for s in statuses):
            return REFERENCE_ANONYMOUS
        return "a request without a role must be refused with 401 or 403"
    ids, roles = {i for i, _ in reference}, normal_roles(getattr(ctx, "identities", None))
    normal = [(response.get("identity"), answer_status(res, 403), response.get("digest"))
              for _, role, response, res in reads
              if role in roles and response.get("identity") not in ids]
    same = [i for i, status, digest in normal
            if 200 <= status < 300 and digest and digest in {d for _, d in reference}]
    if blocked:
        if same:
            return "a normal account received the privileged answer"
        if any(status in (403, 404) for _, status, _ in normal):
            return None
    elif same:
        return None
    return "no independent normal account received the identical answer"


def signed_in_check(ctx, history, cited, *, negative=False, blocked=False, plan=None):
    """A request without credentials that gets an account's answer (VER-057), from the comparison the Verifier sent
    itself: the account's GET answered 2xx with content, the same GET without credentials answered 2xx with the
    identical bytes (the recorded digest) from another session, and the random path next to it, also without
    credentials, not answered 2xx with those bytes, so a target that answers every path alike confirms nothing.
    The comparison only confirms: a refusal without credentials shows no control the finding is about."""
    if negative:
        return ("the comparison without credentials only confirms; a different or refused answer does not show "
                "that the function is protected")
    plan = plan or latest_plan(history)[1]
    account, path, control = plan.get("signed_in"), plan.get("path"), plan.get("control_path")
    if not control:
        return "the plan has no random path of the Verifier to compare with"
    reads = []
    for n in cited if isinstance(cited, list) else []:
        h = history[n - 1] if type(n) is int and 1 <= n <= len(history) else {}
        args, res = h.get("args") or {}, h.get("result") or {}
        if (h.get("tool") != "http_request" or args.get("comparison") is not True
                or (args.get("method") or "GET").upper() != plan.get("method", "GET")
                or type(res.get("status")) is not int):
            return f"cite only the comparison the Verifier sent for the plan; step {n} is not part of it"
        response = getattr(ctx, "responses", {}).get(n) or {}
        reads.append((args.get("role") or None, args.get("path"), answer_status(res), res.get("length"),
                      response.get("identity"), response.get("digest")))
    signed = [(i, d) for role, p, status, length, i, d in reads
              if role == account and p == path and 200 <= status < 300 and length and d]
    if not signed:
        return f"the request as {account} was not answered with content"
    ids, digests = {i for i, _ in signed}, {d for _, d in signed}
    anonymous = [(status, i, d) for role, p, status, _, i, d in reads if role is None and p == path]
    if not anonymous:
        return "cite the request without credentials"
    if not any(200 <= status < 300 and d in digests and i not in ids for status, i, d in anonymous):
        problem = (f"the request without credentials did not receive the identical answer {account} received; an "
                   "answer that changes between requests or names the signed-in user is never identical")
        if any(200 <= status < 300 and d and i not in ids for status, i, d in anonymous):
            # VER-057: content anyone can read that changes between requests, such as metrics, is proven by the
            # operator's entry, never by a text the agent picks; the reason names that entry for the next run.
            problem += ("; if it changes between requests, a test_resources entry with anonymous_only: true and a "
                        "text the answer always shows can prove it")
        return problem
    controls = [(status, d) for role, p, status, _, _, d in reads if role is None and p == control]
    if not controls:
        return "cite the request to the random path next to the finding's"
    if any(200 <= status < 300 and d in digests for status, d in controls):
        return ("the random path next to the finding's received the same answer, so the target answers every path "
                "alike")
    return None


def comparison_ready(ctx, history, steps):
    """Whether the comparison the Verifier just sent meets VER-057, reported to the agent so its next step is the
    verdict. Pure: proof.py re-checks the cited steps."""
    _, current = latest_plan(history)
    resolved = None
    if current.get("exposure"):
        from .access_observation import exposure_check

        problem = exposure_check(ctx, history, steps, current)
    elif current.get("compare") or current.get("records"):
        # VER-078: the form the answers meet decides; resolved_plan then makes it the plan every later check reads.
        resolved, problem = resolve_comparison(ctx, history, steps)
        if resolved is None:
            refused, _ = resolve_comparison(ctx, history, steps, blocked=True)
            if refused is not None:
                return {"proof": "missing", "reason": problem, "steps": sorted(steps), "resolved": refused,
                        "next": "the other account was refused what the comparison's reference gets: "
                                "submit_verdict blocked-by-control and cite these steps in proof_steps"}
        else:
            history = resolved_history(history, resolved)
    else:
        problem = signed_in_check(ctx, history, steps)
    if problem is None:
        from .access_policy import established_restriction

        rule, policy = established_restriction(ctx, history, steps)
        if policy is None:
            return {"proof": "missing", "access_observed": True, "steps": sorted(steps),
                    **({"resolved": resolved} if resolved else {}),
                    "reason": ("access observed, but the operator's access rule allows it" if rule is not None
                               else "access observed, but no independent access restriction is established"),
                    "next": "submit_verdict inconclusive; report observed access separately from the "
                            "unproven restriction. A model claim cannot supply that restriction"}
        path = latest_plan(history)[1].get("path")
        exposed = next((n for n in sorted(steps) if 1 <= n <= len(history)
                        and not (history[n - 1].get("args") or {}).get("role")
                        and (history[n - 1].get("args") or {}).get("path") == path), None)
        shown = (f"; step {exposed}, the answer without credentials, is shown to you: present what it lets anyone "
                 "read (VER-059)") if exposed and (resolved is None or "signed_in" in resolved) else ""
        return {"proof": "holds", "steps": sorted(steps), **({"resolved": resolved} if resolved else {}),
                "next": "submit_verdict confirmed and cite these steps in proof_steps" + shown}
    return {"proof": "missing", "reason": problem, "steps": sorted(steps),
            "next": "plan another read of this finding, or submit_verdict inconclusive with this reason"
                    + ("" if current.get("compare") or current.get("records")
                       else "; the comparison supports no negative verdict")}


def _access_proof(plan) -> tuple[str, int] | None:
    """The requests a self-made access-control proof under `plan` cites, in words and their number."""
    if plan.get("kind") != "access-control" or sent_in_code(plan):
        return None
    if plan.get("change"):
        return (f"{plan['owner']}'s write that creates the record with the marker, its read that shows the marker, "
                "the change of that record with second_marker by another normal account or without a role, and the "
                "owner's next read", 4)
    if plan.get("owner"):
        return (f"{plan['owner']}'s write that creates the record with the marker, its read of the record, the same "
                "read without a role, and another normal account's read of it", 4)
    if plan.get("existing"):
        owner, collection = plan["existing"], existing_collection(plan.get("path", ""))
        lists = (f"{owner}'s and the other account's GET of {collection}, where the list shows whose record it is; "
                 if collection else "")
        return (f"{lists}{owner}'s read of its record, the same read without a role, another normal account's read "
                "of it, and that account's read of its own record", 6 if collection else 4)
    if plan.get("reference"):
        return (f"{plan['reference']}'s read, the same read without a role, and a normal account's read, all with "
                "the same inputs", 3)
    return None


def access_proof_reads(plan) -> str | None:
    """Every request a self-made access-control proof under `plan` cites, for a confirmation and a negative verdict
    alike (VER-010, VER-043, VER-067), so the plan's answer and one round of proof feedback name all of them; None
    where the Verifier sends the comparison itself or the operator declared the resource."""
    proof = _access_proof(plan)
    return proof[0] if proof else None


def proof_steps(plan) -> int:
    """The steps a finding variant keeps from its first accepted plan on (VER-015): the requests its access proof
    cites, plus three for the verdict, one correction and a spare step. An operator-declared resource needs an allowed
    and a denied identity's read (access_check); a plan whose requests the Verifier sends itself, as an injection
    experiment's controls, needs none of the agent's own."""
    proof = _access_proof(plan)
    cited = proof[1] if proof else 2 if plan.get("kind") == "access-control" and plan.get("resource") else 0
    return cited + 3


def existing_citation(ctx, history, cited, verdict: str | None) -> dict | None:
    """VER-043, VER-067: for a refused existing-record verdict, every cited step the proof cannot count (not an
    answered GET of the planned path or of its collection) at once, since the check names only the first, and
    whether the check passes on the other cited steps alone; then the feedback names exactly those. A step that told
    the agent whose record is whose, such as an account's own profile, often lands among the cited steps. Pure: the
    rule is unchanged, and the verdict's citations are checked in full when it comes again. None where no cited step
    is such a step or the governing plan is no existing-record plan."""
    if not isinstance(cited, list) or not all(type(n) is int and 1 <= n <= len(history) for n in cited):
        return None
    _, plan = latest_plan(plan_view(history, cited))
    if plan.get("kind") != "access-control" or not plan.get("existing") or plan.get("signed_in") \
            or plan.get("exposure"):
        return None
    collection = existing_collection(plan["path"])

    def counts(n):
        h = history[n - 1]
        args, path = h.get("args") or {}, (h.get("args") or {}).get("path", "")
        return (h.get("tool") == "http_request" and (args.get("method") or "GET").upper() == plan.get("method", "GET")
                and (route_matches(plan["path"], path)
                     or bool(collection) and urlsplit(path).path.rstrip("/") == collection))

    stray = [n for n in cited if not counts(n)]
    if not stray:
        return None
    rest = [n for n in cited if n not in stray]
    where = f"the planned path {plan['path']}" + (f" or of its collection {collection}" if collection else "")
    hint = {"drop": stray, "next": f"steps {stray} are not GETs of {where}, so the proof cannot cite them; leave them "
                                   "out of proof_steps: they may tell you whose record is whose, but the proof shows "
                                   f"that only through reads of {where}"}
    if rest:
        saved = getattr(ctx, "existing_form", None)
        try:
            problem = access_check(ctx, plan_view(history, rest), rest,
                                   negative=verdict in ("not-reproducible", "blocked-by-control"),
                                   blocked=verdict == "blocked-by-control")
        except (KeyError, TypeError, ValueError):
            problem = "not checkable"
        finally:
            ctx.existing_form = saved
        if problem is None:
            hint.update(proof_steps=rest, next=f"steps {stray} are not GETs of {where}, so the proof cannot cite "
                                                f"them; without them the record check passes: submit the same "
                                                f"verdict with proof_steps exactly {rest}")
    return hint


def access_check(ctx, history, cited, *, negative=False, blocked=False):
    _, plan = latest_plan(history)
    if plan.get("compare") and not (plan.get("signed_in") or plan.get("reference")):
        # VER-078: the reads the Verifier sent met no comparison, so no verdict rests on them.
        return resolve_comparison(ctx, history, cited, blocked=blocked)[1]
    if plan.get("exposure"):
        from .access_observation import exposure_check

        return exposure_check(ctx, history, cited, plan, negative=negative)
    if plan.get("kind") == "access-control" and plan.get("signed_in"):
        if any(r["finding_id"] == ctx.plan.id for r in (getattr(ctx, "scope", None) or {}).get("test_resources", [])):
            return "the operator-declared test resource takes precedence"
        return signed_in_check(ctx, history, cited, negative=negative, blocked=blocked)
    if plan.get("kind") == "access-control" and (plan.get("owner") or plan.get("reference") or plan.get("existing")):
        if any(r["finding_id"] == ctx.plan.id for r in (getattr(ctx, "scope", None) or {}).get("test_resources", [])):
            return "the operator-declared test resource takes precedence"
        check = (changed_check if plan.get("change") else owned_check if plan.get("owner")
                 else existing_check if plan.get("existing") else privileged_check)
        if not negative and plan.get("open_record"):
            source, problem = open_record_check(ctx, history, cited, plan)          # VER-087
            return None if source else problem or "the request without a role did not get the owner's record"
        problem = check(ctx, history, cited, negative=negative, blocked=blocked)
        if problem and not negative and plan.get("records"):
            problem = open_record_check(ctx, history, cited, plan)[1] or problem
        return problem
    matched, resource, error = access_observations(ctx, history, cited)
    if error:
        return error
    allowed = [
        (r, i)
        for r, i, status, present in matched
        if r in resource["allowed_roles"] and present and 200 <= status < 300
    ]
    if negative:
        if any(present for r, _, _, present in matched if r in resource["denied_roles"]):
            return "the protected resource is present for a denied identity"
        denied = [
            (r, i)
            for r, i, status, present in matched
            if r in resource["denied_roles"]
            and not present
            and (status in (403, 404) if blocked else 200 <= status < 300)
        ]
    else:
        denied = [
            (r, i)
            for r, i, status, present in matched
            if r in resource["denied_roles"] and present and 200 <= status < 300
        ]
    if any(a != b and ia is not None and ib is not None and ia != ib for a, ia in allowed for b, ib in denied):
        return None
    return "the resource lacks a valid contrast between an allowed and an independent denied identity"
