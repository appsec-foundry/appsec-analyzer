"""GraphQL requests: what a document does, an argument as a request input, and an answer that refuses (VER-086).

One argument of an operation is written as the input `variables.<name>` beside the `query` it belongs to, in a JSON
body or in the query string of a GET. That is the form the assessment names and the form every plan, check and
recorded step uses; `wire` builds what the target receives from it. A document counts as GraphQL only when it reads
as one, so a search field that happens to be called `query` stays an ordinary input. No network here.
"""

from __future__ import annotations

import json
import re
from urllib.parse import parse_qsl, urlsplit

PREFIX = "variables."
_KINDS = ("query", "mutation", "subscription", "fragment")
_SAFE = ("GET", "HEAD", "OPTIONS")
# Strings and comments first, so that no word or brace inside them counts.
_TOKEN = re.compile(r'"""(?:\\"""|(?!""").)*"""|"(?:\\.|[^"\\\n\r])*"|#[^\n\r]*'
                    r'|\$?[A-Za-z_]\w*|\.\.\.|[^\s,\ufeff]', re.S)


def operations(document) -> list[str]:
    """The kinds of the definitions in a GraphQL document, `query` for the short form `{ … }`; [] for any other
    text, such as a search term or a JSON object."""
    if not isinstance(document, str) or "{" not in document:
        return []
    tokens = [t for t in _TOKEN.findall(document) if not t.startswith("#")]
    kinds, depth, start = [], 0, True
    for i, token in enumerate(tokens):
        if start and depth == 0:
            following = tokens[i + 1] if i + 1 < len(tokens) else ""
            if token == "{" and re.match(r"[A-Za-z_]|\.\.\.", following):
                kinds.append("query")
            elif token in _KINDS and re.match(r"[A-Za-z_{(@]", following):
                kinds.append(token)
            elif not kinds:
                return []
            start = False
        if token in ("{", "(", "["):
            depth += 1
        elif token in ("}", ")", "]"):
            depth = max(0, depth - 1)
            start = depth == 0 and token == "}"
    return kinds


def reads_only(document) -> bool:
    """Whether a document is GraphQL and holds nothing but queries."""
    kinds = operations(document)
    return "query" in kinds and set(kinds) <= {"query", "fragment"}


def _documents(path, params, body=None) -> list:
    try:
        pairs = parse_qsl(urlsplit(path or "").query, keep_blank_values=True)
    except ValueError:
        pairs = []
    return [v for k, v in pairs if k == "query"] + [
        values["query"] for values in (params, body) if isinstance(values, dict) and "query" in values]


def is_request(path=None, params=None, body=None) -> bool:
    return any(operations(d) for d in _documents(path, params, body))


def writes(method, path=None, params=None) -> bool:
    """Whether a request counts as a write: any method but GET, HEAD and OPTIONS, and one of these whose query
    string carries a GraphQL mutation."""
    return (method or "GET").upper() not in _SAFE or any("mutation" in operations(d)
                                                          for d in _documents(path, params))


def is_variable(name) -> bool:
    return isinstance(name, str) and name.startswith(PREFIX)


def fills(declared, name) -> bool:
    """Whether the input `name` is the declared one, or a field of the declared GraphQL argument."""
    return name == declared or is_variable(declared) and isinstance(name, str) and name.startswith(declared + ".")


def supplies(declared, names) -> bool:
    return all(any(fills(d, n) for n in names) for d in declared)


def within(names, declared) -> bool:
    return all(any(fills(d, n) for d in declared) for n in names)


def _flat(values: dict) -> dict:
    """A GraphQL request's `variables` object as one input per argument."""
    given = values.get("variables")
    if isinstance(given, str):
        try:
            given = json.loads(given)
        except ValueError:
            return values
    if not isinstance(given, dict):
        return values
    flat, stack = {}, [("variables", given)]
    while stack:
        prefix, value = stack.pop()
        if isinstance(value, dict) and value and all(isinstance(k, str) and "." not in k and not k.startswith("$")
                                                     for k in value):
            stack.extend((f"{prefix}.{k}", v) for k, v in reversed(value.items()))
        elif prefix != "variables":
            flat[prefix] = value
    return {**{k: v for k, v in values.items() if k != "variables"}, **flat}


def _marked(document, marker):
    """A document that only reads, with the finding marker in a comment the target ignores (VER-014)."""
    return f"# {marker}\n{document}" if marker and reads_only(document) and marker not in document else document


def canonical(name: str, args: dict, marker: str = "") -> dict:
    """A plan_test or http_request with each GraphQL argument as its own input `variables.<name>`. A plan may name
    the argument alone; a read sent as POST gets the finding `marker` in a comment. Any other call is unchanged."""
    holder = args.get("fixed") if name == "plan_test" else args
    if not isinstance(holder, dict):
        return args
    changed = {}
    for key in ("params", "json"):
        values = holder.get(key)
        if isinstance(values, dict) and (operations(values.get("query"))
                                         or key == "params" and is_request(args.get("path"))):
            values = _flat(values)
            if key == "json" and marker and "query" in values:
                values = {**values, "query": _marked(values["query"], marker)}
            if values != holder[key]:
                changed[key] = values
    out = args
    if changed:
        out = {**args, "fixed": {**holder, **changed}} if name == "plan_test" else {**args, **changed}
    if name == "plan_test":
        document, argument = plan_document(out), out.get("input_name")
        if (document and isinstance(argument, str) and not argument.startswith("variables")
                and re.search(rf"\${re.escape(argument.split('.')[0])}(?!\w)", document)):
            out = {**out, "input_name": PREFIX + argument}
    return out


def plan_document(plan) -> str | None:
    """The GraphQL document a plan keeps fixed beside its input, or None."""
    location = {"query": "params"}.get(plan.get("input_location"), plan.get("input_location"))
    fixed = plan.get("fixed") if isinstance(plan.get("fixed"), dict) else {}
    locations = (location,) if location in ("params", "json") else ("json", "params")
    for key in locations:
        values = fixed.get(key)
        if isinstance(values, dict) and operations(values.get("query")):
            return values["query"]
    return None


def plan_problem(plan) -> str | None:
    """What a plan about a GraphQL operation lacks (VER-086), or None."""
    document, argument = plan_document(plan), plan.get("input_name")
    if is_variable(argument):
        if document is None:
            return ("an argument of a GraphQL operation is an input of the request that sends it: give the operation "
                    f"in fixed.{'json' if plan.get('input_location') == 'json' else 'params'}.query, with "
                    f"${argument[len(PREFIX):].split('.')[0]} where the argument stands")
        variable = argument[len(PREFIX):].split(".")[0]
        if not re.search(rf"\${re.escape(variable)}(?!\w)", document):
            return f"the operation in fixed does not use ${variable}, so the input would have no effect"
    if (plan.get("method") or "GET") in _SAFE and writes("GET", plan.get("path"),
                                                         (plan.get("fixed") or {}).get("params")):
        return "a mutation is a write, also when sent as GET; plan it with the method POST"
    return None


def post_read(plan) -> bool:
    """A plan that reads by sending a GraphQL query as POST: a write for safe mode, but it changes nothing."""
    return plan.get("method") == "POST" and reads_only(((plan.get("fixed") or {}).get("json") or {}).get("query"))


def reads_by_post(plan, args) -> bool:
    """Whether a request under a post_read plan is such a read itself and not a mutation to the same endpoint."""
    return (post_read(plan) and str(args.get("method") or "GET").upper() == "POST"
            and reads_only((args.get("json") or {}).get("query")))


def argument_problem(plan) -> str | None:
    """Why one argument of the plan's operation cannot name the record an access comparison reads, or None."""
    location, fixed = plan.get("input_location"), plan.get("fixed") or {}
    if ("?" in plan["path"] or "#" in plan["path"] or not reads_only((fixed.get(location) or {}).get("query"))
            or (location == "json") != (plan.get("method") == "POST")
            or set(fixed) != {location} or plan["input_name"] in fixed[location]):
        return ("records named by a GraphQL argument need the endpoint's path without query, and an operation that "
                "only reads, in fixed.params.query with input_location params for a GET, or in fixed.json.query with "
                "input_location json for a POST; fixed does not set the argument itself")
    return None


def wire(path, params, body) -> tuple:
    """(params, body) as the target receives them: the arguments of a GraphQL request in one `variables` object,
    which a query string carries as JSON text."""
    def nested(values):
        given = values.get("variables")
        if isinstance(given, str):
            try:
                given = json.loads(given)
            except ValueError:
                given = None
        tree = json.loads(json.dumps(given)) if isinstance(given, dict) else {}
        for name in [k for k in values if is_variable(k)]:
            *parents, last = name[len(PREFIX):].split(".")
            node = tree
            for part in parents:
                child = node.get(part)
                node[part] = child if isinstance(child, dict) else {}
                node = node[part]
            node[last] = values[name]
        return {**{k: v for k, v in values.items() if not is_variable(k) and k != "variables"}, "variables": tree}

    if isinstance(params, dict) and any(map(is_variable, params)) and is_request(path, params):
        out = nested(params)
        params = {**out, "variables": json.dumps(out["variables"], ensure_ascii=False, separators=(",", ":"))}
    if isinstance(body, dict) and any(map(is_variable, body)) and operations(body.get("query")):
        body = nested(body)
    return params, body


def refuses(text) -> bool:
    """Whether a GraphQL answer holds only errors and no data: `errors` is not empty and `data` is absent, null or
    null in every field the operation asked for."""
    try:
        answer = json.loads(text or "")
    except (ValueError, RecursionError):
        return False
    if not isinstance(answer, dict) or not answer.get("errors"):
        return False
    data = answer.get("data")
    return data is None or isinstance(data, dict) and all(v is None for v in data.values())


def concerns(plan) -> bool:
    """Whether a finding's requests name a GraphQL endpoint or argument, so its agent is told how to test one."""
    variants = (getattr(plan, "verification_context", None) or {}).get("variants", [])
    requests = [v.get("request") or {} for v in variants]
    paths = [r.get("path") for r in requests] + [e.path for e in getattr(plan, "endpoints", ())]
    return any(is_variable(i.get("name")) for r in requests for i in r.get("inputs", [])) or any(
        re.search(r"(?:graphql|/gql)(?![a-z])", urlsplit(p or "").path.lower()) for p in paths)
