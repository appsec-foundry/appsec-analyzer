"""analyzers/agent_tools.py — tool arguments that reach a dangerous call unchecked (REQ-060).

A tool offered to a language model or by an MCP server receives arguments the model or a remote
client chose. `source_auth_scanner` runs this module and reports a tool that passes such an
argument to code execution, a shell or process, a SQL statement, the destination of an outbound
request, or a file path.

Tools are found where Python and JavaScript/TypeScript code declares them: decorators such as
`@mcp.tool()`, `@tool` and `@function_tool`, tool objects of LangChain, LlamaIndex, the AI SDK and
similar libraries, `registerTool` and `CallToolRequestSchema` handlers, `_run` methods of
`BaseTool` classes, a dispatch table of tool functions, and code that reads the arguments of a
tool call. The value is followed through assignments and through functions of the same file.

A check that rejects other values ends the path: an allowlist, a fixed pattern, a containment
check for paths, a host allowlist for URLs, a numeric or enumerated parameter type. A blocklist
does not. A URL whose host the code fixes is no finding. Not followed: calls into other files,
object properties set elsewhere, and values stored in between; they remain for the model review.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from pathlib import PurePosixPath

from shared._source_lex import code_only, without_comments

from analyzers.ai_sdks import MCP_USE_RE, names_ai

CODE = "code"
PROCESS = "process"
SQL = "sql"
URL = "url"
PATH = "path"
ALL = frozenset({CODE, PROCESS, SQL, URL, PATH})
NONE: frozenset[str] = frozenset()

JS_SUFFIXES = frozenset({".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"})
SUFFIXES = JS_SUFFIXES | {".py"}
_MAX_DEPTH = 4

_VALIDATOR_NAME = re.compile(r"(?i)allow|valid|safe|permit|authori[sz]|whitelist|contained")
_FIXED_HOST = re.compile(r"(?i)^https?://[^/?#\s{}$%]+[/?#]")
_SQL_RECEIVER = re.compile(r"(?i)^(?:db|database|sql|cur|cursor|conn|connection|pool|engine|session|sequelize)\w*$")
_HTTP_CLIENT = re.compile(r"(?i)(?:client|session|http)$")
_SHELL = re.compile(r"(?i)^(?:.*/)?(?:(?:ba|da|z)?sh|cmd|powershell|pwsh|python[0-9.]*|node|ruby|perl)(?:\.exe)?$")
_CODE_FLAG = re.compile(r"(?i)^(?:-c|-e|/c|-command)$")


@dataclass(frozen=True, order=True)
class Hit:
    line: int
    sink: str


def scan(text: str, file_rel: str) -> list[Hit]:
    """Every dangerous call a tool argument reaches unchecked, once per line and kind."""
    suffix = PurePosixPath(file_rel).suffix.lower()
    if suffix == ".py":
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError, RecursionError):
            return []
        hits = _PythonFile(tree, text, file_rel).hits()
    elif suffix in JS_SUFFIXES and names_ai(text):
        hits = _ScriptFile(without_comments(text)).hits()
    else:
        return []
    return sorted(hits)


# ---------------------------------------------------------------------------
# Python
# ---------------------------------------------------------------------------

_TOOL_DECORATORS = frozenset({"tool", "tool_plain", "call_tool", "function_tool", "kernel_function", "ai_function"})
_TOOL_OBJECTS = frozenset({"Tool", "StructuredTool", "FunctionTool", "BaseTool"})
_CONTEXT_PARAMETER = re.compile(r"(?i)^(?:self|cls|_*ctx|context|run_context|tool_context|runtime)$")
_SAFE_ANNOTATION = re.compile(r"^(?:Optional\[)?(?:int|float|bool|Literal\[.*\])\]?(?:\s*\|\s*None)?$", re.DOTALL)
_NUMERIC_CALLS = frozenset({"int", "float", "bool", "len", "abs", "round", "hash", "isinstance"})
_HTTP_MODULES = frozenset({"requests", "httpx"})
_HTTP_VERBS = frozenset({"get", "post", "put", "patch", "delete", "head", "options", "stream"})
_PATH_CALLS = {
    "os": frozenset({"remove", "unlink", "listdir", "scandir", "rmdir", "removedirs", "rename", "startfile"}),
    "shutil": frozenset({"rmtree", "copy", "copyfile", "copytree", "move"}),
    "io": frozenset({"open"}),
    "aiofiles": frozenset({"open"}),
}
_PATH_METHODS = frozenset(
    {"read_text", "read_bytes", "write_text", "write_bytes", "unlink", "iterdir", "rglob", "rmdir", "open"}
)
_PROCESS_CALLS = frozenset({"run", "call", "Popen", "check_output", "check_call", "getoutput", "getstatusoutput"})
_HOST_ATTRIBUTES = frozenset({"hostname", "netloc", "host"})

_Function = ast.FunctionDef | ast.AsyncFunctionDef
Env = dict[str, frozenset[str]]


def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else ""
    return ""


def _names(node: ast.AST) -> set[str]:
    return {child.id for child in ast.walk(node) if isinstance(child, ast.Name)}


def _value_name(node: ast.AST) -> str | None:
    """The variable a guard judges as a whole: ``x``, ``x.lower()``, ``str(x)``; not a part such as ``x.suffix``."""
    while isinstance(node, ast.Call):
        if isinstance(node.func, ast.Attribute) and node.func.attr in {"lower", "upper", "strip", "casefold"}:
            node = node.func.value
        elif isinstance(node.func, ast.Name) and node.func.id == "str" and len(node.args) == 1:
            node = node.args[0]
        else:
            return None
    return node.id if isinstance(node, ast.Name) else None


def _ends(body: list[ast.stmt]) -> bool:
    return bool(body) and isinstance(body[-1], (ast.Return, ast.Raise, ast.Continue, ast.Break))


class _PythonFile:
    def __init__(self, tree: ast.Module, text: str, file_rel: str) -> None:
        self.tree = tree
        self.ai = names_ai(text)
        self.reads_calls = self.ai or bool(MCP_USE_RE.search(text))
        self.tool_file = "tool" in PurePosixPath(file_rel).stem.lower()
        self.functions: dict[str, _Function] = {}
        self.methods: dict[str, _Function] = {}
        self.owner: dict[_Function, ast.ClassDef] = {}
        self.enums: set[str] = set()
        for node in tree.body:
            if isinstance(node, _Function):
                self.functions[node.name] = node
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                if any(_dotted(base).rpartition(".")[2] in {"Enum", "StrEnum", "IntEnum"} for base in node.bases):
                    self.enums.add(node.name)
                for child in node.body:
                    if isinstance(child, _Function):
                        self.methods.setdefault(child.name, child)
                        self.owner[child] = node
        self.found: set[Hit] = set()
        self.active: list[tuple] = []

    def hits(self) -> set[Hit]:
        tools = self._tools()
        for function in tools:
            self._run(function, dict.fromkeys(self._chosen(function), ALL))
        if self.reads_calls:
            # Code that reads the arguments of a tool call itself, in any function.
            for function in [*self.functions.values(), *self.owner]:
                if function not in tools:
                    self._run(function, {})
        return self.found

    def _tools(self) -> list[_Function]:
        tools: dict[_Function, None] = {}
        for node in ast.walk(self.tree):
            if isinstance(node, _Function):
                owner = self.owner.get(node)
                if (self.ai and any(self._declares_tool(entry) for entry in node.decorator_list)) or (
                    self.ai
                    and owner is not None
                    and node.name in {"_run", "_arun", "forward"}
                    and any(_dotted(base).rpartition(".")[2] in {"BaseTool", "Tool"} for base in owner.bases)
                ):
                    tools[node] = None
            elif self.ai and isinstance(node, ast.Call) and _TOOL_OBJECTS & set(_dotted(node.func).split(".")):
                # Tool(name=…, func=f), StructuredTool.from_function(f), FunctionTool.from_defaults(fn=f)
                values = [*node.args[:3], *(k.value for k in node.keywords if k.arg in {"func", "fn", "coroutine"})]
                for value in values:
                    if isinstance(value, ast.Name) and value.id in self.functions:
                        tools[self.functions[value.id]] = None
        for table, node in self._dispatch_tables():
            if self.tool_file or "tool" in table.lower():
                for value in node.values:
                    tools[self.functions[value.id]] = None
        return list(tools)

    @staticmethod
    def _declares_tool(decorator: ast.AST) -> bool:
        target = decorator.func if isinstance(decorator, ast.Call) else decorator
        return _dotted(target).rpartition(".")[2] in _TOOL_DECORATORS

    def _dispatch_tables(self):
        """Module-level ``{"name": function}`` tables in a file that calls an entry with unpacked arguments."""
        unpacks = any(
            isinstance(node, ast.Call) and any(k.arg is None for k in node.keywords) for node in ast.walk(self.tree)
        )
        for node in self.tree.body if unpacks else []:
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and isinstance(node.value, ast.Dict) and node.value.values:
                target = node.targets[0] if isinstance(node, ast.Assign) else node.target
                if isinstance(target, ast.Name) and all(
                    isinstance(value, ast.Name) and value.id in self.functions for value in node.value.values
                ):
                    yield target.id, node.value

    def _parameters(self, function: _Function) -> list[ast.arg]:
        rows = [*function.args.posonlyargs, *function.args.args]
        return rows[1:] if function in self.owner and rows and rows[0].arg in {"self", "cls"} else rows

    def _chosen(self, function: _Function) -> list[str]:
        """The parameters a caller of the tool fills with free text; a number or a fixed choice is none."""
        chosen = []
        for row in [*self._parameters(function), *function.args.kwonlyargs, function.args.vararg, function.args.kwarg]:
            if row is None or _CONTEXT_PARAMETER.match(row.arg):
                continue
            annotation = ast.unparse(row.annotation).strip("'\"") if row.annotation else ""
            if "Context" in annotation or _SAFE_ANNOTATION.match(annotation) or annotation in self.enums:
                continue
            chosen.append(row.arg)
        return chosen

    # -- one function body ---------------------------------------------------

    def _run(self, function: _Function, env: Env) -> tuple[frozenset[str], Env]:
        """Follow the values through a function; its return taint and what is left of its parameters."""
        key = (function, tuple(sorted((name, tuple(sorted(kinds))) for name, kinds in env.items())))
        if len(self.active) >= _MAX_DEPTH or any(entry[0] is function for entry in self.active):
            return frozenset().union(*env.values()) if env else NONE, env
        self.active.append(key)
        frame = _Frame(self, dict(env))
        frame.block(function.body)
        self.active.pop()
        return frame.returned, frame.env


class _Frame:
    """The values of one function body on the way to its calls."""

    def __init__(self, file: _PythonFile, env: Env) -> None:
        self.file = file
        self.env = env
        # A variable that holds a parsed URL or a host, or a resolved path, with the names it came from.
        self.origins: dict[str, set[str]] = {}
        self.returned: frozenset[str] = NONE

    def block(self, body: list[ast.stmt]) -> None:
        for statement in body:
            self.statement(statement)

    def statement(self, node: ast.stmt) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            if node.value is not None:
                self.assign(node)
        elif isinstance(node, ast.If):
            self.branch(node)
        elif isinstance(node, ast.Assert):
            self.value(node.test)
            self.clear(self.accepts(node.test))
        elif isinstance(node, (ast.For, ast.AsyncFor)):
            self.bind(node.target, self.value(node.iter), node.iter)
            self.block(node.body)
            self.block(node.orelse)
        elif isinstance(node, ast.While):
            self.value(node.test)
            self.block(node.body)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                kinds = self.value(item.context_expr)
                if item.optional_vars is not None:
                    self.bind(item.optional_vars, kinds, item.context_expr)
            self.block(node.body)
        elif isinstance(node, (ast.Try, ast.TryStar)):
            self.block(node.body)
            for handler in node.handlers:
                self.block(handler.body)
            self.block(node.orelse)
            self.block(node.finalbody)
        elif isinstance(node, ast.Match):
            self.value(node.subject)
            for case in node.cases:
                self.block(case.body)
        elif isinstance(node, ast.Return):
            if node.value is not None:
                self.returned |= self.value(node.value)
        elif isinstance(node, ast.Expr):
            self.value(node.value)
            call = node.value.value if isinstance(node.value, ast.Await) else node.value
            if isinstance(call, ast.Call):
                self.checked_by_call(call)

    def branch(self, node: ast.If) -> None:
        self.value(node.test)
        before = dict(self.env)
        accepted, rejected = self.accepts(node.test), self.rejects(node.test)
        self.clear(accepted)
        self.block(node.body)
        taken, self.env = self.env, dict(before)
        self.clear(rejected)
        self.block(node.orelse)
        if _ends(node.body):
            return
        if node.orelse and _ends(node.orelse):
            self.env = taken
            return
        self.env = {name: taken.get(name, NONE) | self.env.get(name, NONE) for name in taken.keys() | self.env.keys()}

    def assign(self, node: ast.Assign | ast.AnnAssign | ast.AugAssign) -> None:
        kinds = self.value(node.value)
        if isinstance(node, ast.AugAssign):
            kinds |= self.value(node.target)
        for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
            self.bind(target, kinds, node.value)

    def bind(self, target: ast.AST, kinds: frozenset[str], source: ast.AST) -> None:
        if isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                self.bind(element, kinds, source)
        elif isinstance(target, ast.Starred):
            self.bind(target.value, kinds, source)
        elif isinstance(target, ast.Name):
            derived = {name for name in _names(source) if self.env.get(name)}
            derived |= {origin for name in _names(source) for origin in self.origins.get(name, ())}
            self.origins[target.id] = derived - {target.id}
            self.env[target.id] = kinds

    # -- guards --------------------------------------------------------------

    def clear(self, guards: set[tuple[str, frozenset[str]]]) -> None:
        for name, kinds in guards:
            for affected in {name, *self.origins.get(name, ())}:
                # A check on a derived value covers its source only for the property it checks.
                removed = kinds if affected == name or kinds <= {URL, PATH} else NONE
                if affected in self.env:
                    self.env[affected] = self.env[affected] - removed

    def rejects(self, test: ast.AST) -> set[tuple[str, frozenset[str]]]:
        """What holds when ``test`` is false, as after ``if test: raise``."""
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            return self.accepts(test.operand)
        if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.Or):
            found = set().union(*(self.rejects(part) for part in test.values))
            # `..` and an absolute path together are the ways out of a directory.
            texts = [ast.unparse(part) for part in test.values]
            if any("'..'" in text for text in texts) and any(
                re.search(r"startswith|isabs|is_absolute", t) for t in texts
            ):
                found |= {(name, frozenset({PATH})) for name in _names(test) if name in self.env}
            return found
        if isinstance(test, ast.Compare) and len(test.ops) == 1:
            if isinstance(test.ops[0], ast.NotIn):
                return self.member(test.left, test.comparators[0])
            if isinstance(test.ops[0], (ast.NotEq, ast.IsNot)):
                return self.equal(test)
        return set()

    def accepts(self, test: ast.AST) -> set[tuple[str, frozenset[str]]]:
        """What holds when ``test`` is true."""
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            return self.rejects(test.operand)
        if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
            return set().union(*(self.accepts(part) for part in test.values))
        if isinstance(test, ast.Compare) and len(test.ops) == 1:
            if isinstance(test.ops[0], ast.In):
                return self.member(test.left, test.comparators[0])
            if isinstance(test.ops[0], (ast.Eq, ast.Is)):
                return self.equal(test)
        if isinstance(test, ast.NamedExpr):
            return self.accepts(test.value)
        if isinstance(test, ast.Call):
            return self.checking_call(test)
        return set()

    def member(self, left: ast.AST, allowed: ast.AST) -> set[tuple[str, frozenset[str]]]:
        """``x in ALLOWED``: a fixed list decides the value, or its host when a part of a URL is compared."""
        if self.value(allowed) or (isinstance(allowed, ast.Constant) and isinstance(allowed.value, str)):
            return set()
        name = _value_name(left)
        if name is not None:
            # A name that holds the host of a URL settles only the URL it came from.
            return {(name, ALL), (name, frozenset({URL}))}
        if any(isinstance(child, ast.Attribute) and child.attr in _HOST_ATTRIBUTES for child in ast.walk(left)):
            return {(found, frozenset({URL})) for found in _names(left)}
        return set()

    def equal(self, test: ast.Compare) -> set[tuple[str, frozenset[str]]]:
        for side, other in ((test.left, test.comparators[0]), (test.comparators[0], test.left)):
            if isinstance(side, ast.Call) and _dotted(side.func).endswith("commonpath"):
                return {(name, frozenset({PATH})) for name in _names(side)}
            if not self.value(other):
                return self.member(side, ast.Tuple(elts=[other], ctx=ast.Load()))
        return set()

    def checking_call(self, call: ast.Call) -> set[tuple[str, frozenset[str]]]:
        name = _dotted(call.func).rpartition(".")[2]
        arguments = [found for row in call.args if (found := _value_name(row))]
        if isinstance(call.func, ast.Attribute):
            receiver = _names(call.func.value)
            if name == "is_relative_to":
                return {(found, frozenset({PATH})) for found in receiver}
            if name == "startswith" and call.args and not self.value(call.args[0]):
                prefix = call.args[0]
                scheme = isinstance(prefix, ast.Constant) and not _FIXED_HOST.match(str(prefix.value))
                return {(found, frozenset({PATH} if scheme else {PATH, URL})) for found in receiver}
            if name in {"isalnum", "isidentifier", "isdigit", "isdecimal", "isnumeric", "isalpha"}:
                return {(found, ALL) for found in receiver}
        if name in {"match", "fullmatch"}:
            return {(found, ALL) for found in arguments}
        if name == "all" and call.args and isinstance(call.args[0], ast.GeneratorExp):
            row = call.args[0]
            if isinstance(row.elt, ast.Compare) and isinstance(row.elt.ops[0], ast.In):
                return {(found, ALL) for found in _names(row.generators[0].iter)}
        # A function of this file is read; the name alone speaks for one of another file.
        if _VALIDATOR_NAME.search(name):
            return {(found, ALL) for found in arguments}
        return set()

    def checked_by_call(self, call: ast.Call) -> None:
        """A statement such as ``validate(path)`` or ``p.relative_to(base)`` that raises for other values."""
        name = _dotted(call.func).rpartition(".")[2]
        if name == "relative_to" and isinstance(call.func, ast.Attribute):
            self.clear({(found, frozenset({PATH})) for found in _names(call.func.value)})
            return
        function = self.local(call)
        if function is None:
            if _VALIDATOR_NAME.search(name):
                self.clear({(found, ALL) for row in call.args if (found := _value_name(row))})
            return
        _, left = self.file._run(function, self.passed(call, function))
        for parameter, row in zip(self.file._parameters(function), call.args, strict=False):
            if (found := _value_name(row)) and found in self.env:
                self.env[found] &= left.get(parameter.arg, NONE)

    # -- values and calls ----------------------------------------------------

    def value(self, node: ast.AST | None) -> frozenset[str]:
        """The kinds of call for which this expression still holds an unchecked value; visits every call in it."""
        if node is None or isinstance(node, ast.Constant):
            return NONE
        if isinstance(node, ast.Name):
            return self.env.get(node.id, NONE)
        if isinstance(node, ast.Call):
            return self.call(node)
        if isinstance(node, ast.JoinedStr):
            kinds = frozenset().union(*(self.value(part) for part in node.values)) if node.values else NONE
            return kinds - {URL} if self.fixed_destination(node) else kinds
        if isinstance(node, ast.BinOp):
            kinds = self.value(node.left) | self.value(node.right)
            return kinds - {URL} if self.fixed_destination(node) else kinds
        if isinstance(node, ast.Subscript):
            self.value(node.slice)
            return ALL if self.tool_arguments(node) else self.value(node.value)
        if isinstance(node, ast.Attribute):
            return ALL if self.tool_arguments(node) else self.value(node.value)
        if isinstance(node, ast.Compare):
            for child in (node.left, *node.comparators):
                self.value(child)
            return NONE
        if isinstance(node, ast.Lambda):
            return NONE
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            for generator in node.generators:
                self.bind(generator.target, self.value(generator.iter), generator.iter)
            parts = [node.key, node.value] if isinstance(node, ast.DictComp) else [node.elt]
            return frozenset().union(*(self.value(part) for part in parts))
        children = [self.value(child) for child in ast.iter_child_nodes(node) if isinstance(child, ast.expr)]
        return frozenset().union(*children) if children else NONE

    def fixed_destination(self, node: ast.AST) -> bool:
        """The code, not the value, decides the host: a literal origin or an untainted base comes first."""
        while isinstance(node, ast.BinOp):
            node = node.left
        if isinstance(node, ast.JoinedStr):
            if not node.values:
                return False
            first = node.values[0]
            if isinstance(first, ast.Constant):
                return bool(_FIXED_HOST.match(str(first.value)))
            node = first.value if isinstance(first, ast.FormattedValue) else first
        if isinstance(node, ast.Constant):
            return bool(_FIXED_HOST.match(str(node.value)))
        return isinstance(node, (ast.Name, ast.Attribute)) and not self.value(node)

    def tool_arguments(self, node: ast.Subscript | ast.Attribute) -> bool:
        """``tool_call.function.arguments``, ``call["args"]``, ``params["arguments"]``, ``block.input``."""
        if not self.file.reads_calls:
            return False
        if isinstance(node, ast.Subscript):
            key = node.slice.value if isinstance(node.slice, ast.Constant) else None
        else:
            key = node.attr
        text = _dotted(node.value).lower()
        if key == "arguments":
            return "param" in text or "call" in text or text.endswith("function")
        return (key == "args" and "call" in text) or (key == "input" and ("tool" in text or text == "block"))

    def local(self, call: ast.Call) -> _Function | None:
        if isinstance(call.func, ast.Name):
            return self.file.functions.get(call.func.id)
        if isinstance(call.func, ast.Attribute) and _dotted(call.func.value) in {"self", "cls"}:
            return self.file.methods.get(call.func.attr)
        return None

    def passed(self, call: ast.Call, function: _Function) -> Env:
        parameters = [row.arg for row in self.file._parameters(function)]
        env = {name: self.value(row) for name, row in zip(parameters, call.args, strict=False)}
        env.update({row.arg: self.value(row.value) for row in call.keywords if row.arg})
        return {name: kinds for name, kinds in env.items() if kinds}

    def call(self, node: ast.Call) -> frozenset[str]:
        receiver = self.value(node.func.value) if isinstance(node.func, ast.Attribute) else NONE
        arguments = [self.value(row) for row in node.args]
        named = {row.arg: self.value(row.value) for row in node.keywords}
        self.sink(node, receiver, arguments, named)
        name = _dotted(node.func)
        last = name.rpartition(".")[2] or (node.func.attr if isinstance(node.func, ast.Attribute) else "")
        if name in _NUMERIC_CALLS or last in {"literal_eval", "startswith", "endswith", "exists", "is_file", "is_dir"}:
            return NONE
        function = self.local(node)
        if function is not None:
            env = self.passed(node, function)
            return self.file._run(function, env)[0] if env else NONE
        if last == "get" and not receiver:
            # A lookup in a table of the application, or a response; the key does not become the value.
            first = node.args[0] if node.args else None
            is_arguments = isinstance(first, ast.Constant) and first.value == "arguments" and self.file.reads_calls
            return ALL if is_arguments else NONE
        kinds = receiver.union(*arguments, *named.values())
        if name in {"shlex.quote", "quote"}:
            return kinds - {PROCESS}
        if last in {"basename", "secure_filename"}:
            return kinds - {PATH}
        if last == "format" and isinstance(node.func, ast.Attribute) and self.fixed_destination(node.func.value):
            return kinds - {URL}
        return kinds

    def sink(self, node: ast.Call, receiver: frozenset, arguments: list[frozenset], named: dict) -> None:
        name = _dotted(node.func)
        module, _, last = name.rpartition(".")
        if not last and isinstance(node.func, ast.Attribute):
            last = node.func.attr
        first = arguments[0] if arguments else NONE
        kind = None
        if name in {"eval", "exec"}:
            kind = CODE if CODE in first else None
        elif self.starts_process(node, module, last, arguments, named):
            kind = PROCESS
        elif last in {"execute", "executemany", "executescript", "raw"} and SQL in first:
            kind = SQL if _SQL_RECEIVER.match(module.rpartition(".")[2]) else None
        elif last in {"urlopen", "urlretrieve"} and URL in first:
            kind = URL
        elif last in _HTTP_VERBS or last == "request":
            destination = arguments[1] if last in {"request", "stream"} and len(arguments) > 1 else first
            client = module in _HTTP_MODULES or _HTTP_CLIENT.search(module)
            kind = URL if client and URL in (destination | named.get("url", NONE)) else None
        if kind is None and (name == "open" or last in _PATH_CALLS.get(module, ())):
            kind = PATH if PATH in (first | named.get("file", NONE)) else None
        elif kind is None and last in _PATH_METHODS and PATH in receiver:
            kind = PATH
        if kind is not None:
            self.file.found.add(Hit(node.lineno, kind))

    def starts_process(self, node: ast.Call, module: str, last: str, arguments: list, named: dict) -> bool:
        first = arguments[0] if arguments else named.get("args", NONE)
        if module == "os" and last in {"system", "popen"}:
            return PROCESS in first
        if last == "create_subprocess_shell":
            return PROCESS in first
        if module == "subprocess" and last in _PROCESS_CALLS:
            shell = any(
                row.arg == "shell" and isinstance(row.value, ast.Constant) and row.value.value is True
                for row in node.keywords
            )
            command = node.args[0] if node.args else next((k.value for k in node.keywords if k.arg == "args"), None)
            if shell or last in {"getoutput", "getstatusoutput"} or not isinstance(command, (ast.List, ast.Tuple)):
                return PROCESS in first
            elements = command.elts
        elif last == "create_subprocess_exec":
            elements = node.args
        else:
            return False
        # Without a shell only the program itself and code handed to an interpreter are commands.
        if elements and PROCESS in self.value(elements[0]):
            return True
        words = [row.value for row in elements if isinstance(row, ast.Constant) and isinstance(row.value, str)]
        interpreter = bool(words and _SHELL.match(words[0])) or (elements and _dotted(elements[0]) == "sys.executable")
        return bool(
            interpreter
            and any(_CODE_FLAG.match(word) for word in words)
            and PROCESS in frozenset().union(*map(self.value, elements))
        )


# ---------------------------------------------------------------------------
# JavaScript and TypeScript
# ---------------------------------------------------------------------------

_TOOL_CALL = re.compile(
    r"(?<![\w$])(?:tool|createTool|defineTool|dynamicTool)\s*\(|\.(?:tool|registerTool|addTool|defineTool)\s*\("
    r"|\bnew\s+(?:Dynamic(?:Structured)?Tool|FunctionTool)\s*\(|\bFunctionTool\s*\.\s*from\s*\("
    r"|\bsetRequestHandler\s*\(\s*CallToolRequestSchema\b"
)
_KEYED_HANDLER = re.compile(
    r"\b(?:execute|func|handler|run|invoke)\s*(?::\s*(?:async\s*)?(?:function\s*\w*\s*)?)?(?=\()"
)
_ARROW = re.compile(r"(?:\([^()]*(?:\([^()]*\)[^()]*)*\)|(?<![\w$.])[A-Za-z_$][\w$]*)\s*(?::[^=;{}]+)?=>")
_FUNCTION = re.compile(
    r"\bfunction\s*\*?\s*(?P<a>[A-Za-z_$][\w$]*)\s*(?=\()"
    r"|\b(?:const|let|var)\s+(?P<b>[A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(?:async\s*)?(?=\([^()]*\)\s*(?::[^=;{}]+)?=>)"
    r"|^[ \t]*(?:(?:private|public|protected|static|async)\s+)*(?P<c>[A-Za-z_$][\w$]*)\s*(?=\([^()]*\)\s*(?::[^;{}]+)?\{)",
    re.MULTILINE,
)
_KEYWORDS = frozenset({"if", "for", "while", "switch", "catch", "return", "function", "constructor"})
_BOUNDED_FIELD = r"(?<![\w$]){}\s*:\s*z\s*\.\s*(?:number|boolean|enum|nativeEnum|literal|coerce\s*\.\s*number)\b"
_JS_ASSIGN = re.compile(
    r"^\s*(?:(?:const|let|var)\s+)?(?:(?P<fields>\{[^=]*\})|(?P<name>[A-Za-z_$][\w$]*))\s*(?::\s*[^=]+)?=(?![=>])\s*(?P<rhs>[\s\S]*)"
)
_JS_SINKS = (
    (CODE, re.compile(r"(?<![\w.$])eval\s*\(|\bnew\s+Function\s*\(|\bvm\s*\.\s*runIn\w*Context\s*\(")),
    (
        PROCESS,
        re.compile(
            r"(?<![\w.$])(?:(?:child_process|childProcess|cp)\s*\.\s*)?"
            r"(?P<call>exec|execSync|execAsync|execPromise|execFile|execFileSync|execFileAsync|spawn|spawnSync)\s*\("
        ),
    ),
    (
        SQL,
        re.compile(
            r"(?i)(?<![\w$])(?:db|database|sql|conn|connection|pool|sequelize|client|knex|prisma)\w*\s*\.\s*"
            r"(?:query|execute|exec|raw|all|run|prepare|\$queryRawUnsafe|\$executeRawUnsafe)\s*\("
        ),
    ),
    (
        URL,
        re.compile(
            r"(?<![\w.$])(?:fetch|got|undici\s*\.\s*(?:fetch|request)|https?\s*\.\s*(?:get|request)"
            r"|axios(?:\s*\.\s*(?:get|post|put|patch|delete|request))?)\s*\("
        ),
    ),
    (
        PATH,
        re.compile(
            r"(?<![\w$])(?:(?:fs|fsp|fsPromises|promises)\s*\.\s*(?:promises\s*\.\s*)?)?"
            r"(?:readFile|readFileSync|writeFile|writeFileSync|appendFile|appendFileSync|createReadStream"
            r"|createWriteStream|readdir|readdirSync|unlink|unlinkSync|rmSync|rmdir)\s*\("
        ),
    ),
)
_JS_REFERENCE = re.compile(r"(?<![\w$.])[A-Za-z_$][\w$]*(?:\s*\??\.\s*[A-Za-z_$][\w$]*)*")
# A file name without its directories, or a number.
_CONVERSION = re.compile(r"(?<![\w$.])(?:(?P<name>(?:path\s*\.\s*)?basename)|Number|parseInt|parseFloat|Boolean)\s*\(")
_REJECTION = re.compile(r"^\s*(?:\{\s*)?(?:throw|return|continue)\b")


def _closing(code: str, opening: int) -> int:
    """Offset of the bracket that closes the one at ``opening``; the end of the text when none does."""
    depth = 0
    for offset in range(opening, len(code)):
        if code[offset] in "([{":
            depth += 1
        elif code[offset] in ")]}":
            depth -= 1
            if depth == 0:
                return offset
    return len(code)


def _split(text: str, separator: str = ",") -> list[str]:
    """Top-level parts of an argument or parameter list, or of a condition."""
    code, parts, depth, start, offset = code_only(text), [], 0, 0, 0
    while offset < len(code):
        if code[offset] in "([{":
            depth += 1
        elif code[offset] in ")]}":
            depth -= 1
        elif depth == 0 and code.startswith(separator, offset):
            parts.append(text[start:offset].strip())
            offset += len(separator)
            start = offset
            continue
        offset += 1
    parts.append(text[start:].strip())
    return [part for part in parts if part]


def _bound_names(pattern: str) -> list[str]:
    """Variables a parameter or destructuring pattern binds."""
    pattern = pattern.strip()
    if not pattern.startswith("{"):
        name = re.match(r"(?:\.\.\.)?([A-Za-z_$][\w$]*)", pattern)
        return [name.group(1)] if name else []
    names = []
    for part in _split(pattern[1 : _closing(code_only(pattern), 0)]):
        _, colon, inner = part.partition(":")
        names.extend(_bound_names(inner if colon else part))
    return names


class _ScriptFile:
    def __init__(self, text: str) -> None:
        self.text = text
        self.code = code_only(text)
        self.functions: dict[str, tuple[list[str], int, int]] = {}
        for match in _FUNCTION.finditer(self.code):
            name = match.group("a") or match.group("b") or match.group("c")
            if name not in _KEYWORDS and (body := self._function(match.end())):
                self.functions.setdefault(name, body)
        self.found: set[Hit] = set()
        self.active: list[str] = []

    def hits(self) -> set[Hit]:
        for call in _TOOL_CALL.finditer(self.code):
            opening = self.code.index("(", call.start())
            end = _closing(self.code, opening)
            handler = _KEYED_HANDLER.search(self.code, opening + 1, end)
            start = handler.end() if handler else None
            if start is None:
                arrow = _ARROW.search(self.code, opening + 1, end)
                start = arrow.start() if arrow else None
            body = self._function(start) if start is not None else self._named_handler(opening, end)
            if body and body[0]:
                declaration = self.text[opening:end]
                chosen = [
                    name
                    for name in _bound_names(body[0][0])
                    if not re.search(_BOUNDED_FIELD.format(re.escape(name)), declaration)
                ]
                self._run(dict.fromkeys(chosen, ALL), body[1], body[2])
        return self.found

    def _named_handler(self, opening: int, end: int) -> tuple[list[str], int, int] | None:
        """``server.tool("name", schema, handler)`` with a function of this file."""
        for part in reversed(_split(self.text[opening + 1 : end])):
            if part in self.functions:
                return self.functions[part]
        return None

    def _function(self, start: int) -> tuple[list[str], int, int] | None:
        """Parameters and body range of the function whose parameter list starts at ``start``."""
        if self.code[start : start + 1] == "(":
            close = _closing(self.code, start)
            parameters = _split(self.text[start + 1 : close])
        else:
            name = re.match(r"[A-Za-z_$][\w$]*", self.code[start:])
            if not name:
                return None
            close, parameters = start + name.end() - 1, [name.group(0)]
        head = re.match(r"\s*(?::[^=;{}]+)?(?:=>\s*)?", self.code[close + 1 :])
        body = close + 1 + head.end()
        if self.code[body : body + 1] in {"{", "("}:
            return parameters, body + 1, _closing(self.code, body)
        end = re.search(r"[;\n]|,\s*\n", self.code[body:])
        return parameters, body, body + end.start() if end else len(self.code)

    def _statements(self, start: int, end: int):
        """``(offset, text)`` per line, joined with the lines its open brackets span, up to 12."""
        offset = start
        lines = self.text[start:end].split("\n")
        codes = self.code[start:end].split("\n")
        for index, line in enumerate(lines):
            depth, last = 0, index
            while last < min(len(lines), index + 12):
                depth += sum(codes[last].count(c) for c in "([") - sum(codes[last].count(c) for c in ")]")
                if depth <= 0 and not codes[last].rstrip().endswith("="):
                    break
                last += 1
            yield offset, "\n".join(lines[index : last + 1]), lines[last + 1 : last + 2]
            offset += len(line) + 1

    def _run(self, env: Env, start: int, end: int) -> frozenset[str]:
        frame = _ScriptFrame(self, env)
        for offset, statement, following in self._statements(start, end):
            frame.statement(offset, statement, following[0] if following else "")
        return frame.returned

    def enter(self, name: str, passed: list[frozenset[str]]) -> frozenset[str] | None:
        """Follow a call into a function of this file; None for another function."""
        if name not in self.functions:
            return None
        if name in self.active or len(self.active) >= _MAX_DEPTH:
            return frozenset().union(*passed) if passed else NONE
        parameters, start, end = self.functions[name]
        env = {
            bound: kinds for row, kinds in zip(parameters, passed, strict=False) if kinds for bound in _bound_names(row)
        }
        if not env:
            return NONE
        self.active.append(name)
        returned = self._run(env, start, end)
        self.active.pop()
        return returned

    def line(self, offset: int) -> int:
        return self.text.count("\n", 0, offset) + 1


class _ScriptFrame:
    """The values of one handler or function body, read line by line."""

    def __init__(self, file: _ScriptFile, env: Env) -> None:
        self.file = file
        self.env = dict(env)
        self.checked: dict[str, frozenset[str]] = {}  # `args.path` → the kinds a check settled
        self.origins: dict[str, set[str]] = {}
        self.returned: frozenset[str] = NONE

    def statement(self, offset: int, text: str, following: str) -> None:
        self.guard(text, following)
        for kind, pattern in _JS_SINKS:
            for match in pattern.finditer(code_only(text)):
                arguments = _split(text[match.end() : _closing(code_only(text), match.end() - 1)])
                if arguments and self.reaches(kind, match, arguments):
                    self.file.found.add(Hit(self.file.line(offset + match.start()), kind))
        assignment = _JS_ASSIGN.match(text)
        if assignment:
            rhs = assignment.group("rhs").rstrip().rstrip(";")
            names = _bound_names(assignment.group("fields") or assignment.group("name"))
            kinds = self.value(rhs)
            sources = {path for path, _ in self.references(rhs)}
            sources |= {origin for path in sources for origin in self.origins.get(path, ())}
            for name in names:
                self.env[name] = kinds
                self.checked = {path: v for path, v in self.checked.items() if path.partition(".")[0] != name}
                self.origins[name] = sources - {name}
            return
        returned = re.match(r"\s*return\b\s*(.*)", text, re.DOTALL)
        kinds = self.value(returned.group(1).rstrip().rstrip(";") if returned else text)
        if returned:
            self.returned |= kinds

    def references(self, text: str) -> list[tuple[str, frozenset[str]]]:
        """Tainted names in the code and the template fields of an expression, with their unchecked kinds."""
        fields = " ".join(re.findall(r"\$\{([^}]*)\}", text))
        rows = []
        for match in _JS_REFERENCE.finditer(f"{code_only(text)} ; {fields}"):
            path = re.sub(r"\s*\??\.\s*", ".", match.group(0))
            kinds = self.env.get(path.partition(".")[0], NONE)
            parts = path.split(".")
            for size in range(1, len(parts) + 1):
                kinds -= self.checked.get(".".join(parts[:size]), NONE)
            if kinds:
                rows.append((path, kinds))
        return rows

    def value(self, text: str) -> frozenset[str]:
        text = re.sub(r"^\s*await\s+", "", text).strip()
        call = re.match(r"(?:this\s*\.\s*)?([A-Za-z_$][\w$]*)\s*\(", text)
        followed = None
        for inner in re.finditer(r"(?<![\w$.])(?:this\s*\.\s*)?([A-Za-z_$][\w$]*)\s*\(", code_only(text)):
            close = _closing(code_only(text), inner.end() - 1)
            result = self.file.enter(inner.group(1), [self.value(row) for row in _split(text[inner.end() : close])])
            if call and inner.start() == 0 and close == len(text) - 1:
                followed = result
        if followed is not None:
            return followed
        if re.match(r"(?:Number|parseInt|parseFloat|Boolean)\s*\(", text) or re.match(r"[\w$.]+\[[^\]]*\]$", text):
            # A number, or a lookup in a table of the application unless the table itself is tainted.
            head = text.partition("[")[0] if "(" not in text else ""
            return self.value(head) if head else NONE
        rest, kinds = text, NONE
        for conversion in reversed(list(_CONVERSION.finditer(code_only(text)))):
            # The converted part keeps its other kinds; what surrounds it is judged as it stands.
            close = _closing(code_only(rest), conversion.end() - 1)
            if conversion.group("name"):
                kinds |= self.value(rest[conversion.end() : close]) - {PATH}
            rest = f"{rest[: conversion.start()]}0{rest[close + 1 :]}"
        kinds = kinds.union(*(found for _, found in self.references(rest)))
        return kinds - {URL} if self.fixed_destination(text) else kinds

    def fixed_destination(self, text: str) -> bool:
        text = re.sub(r"^\s*new\s+URL\s*\(\s*", "", text.strip())
        if text[:1] in {"'", '"', "`"}:
            field = re.match(r"`\$\{([^}]*)\}", text)
            return (
                not self.references(field.group(1))
                if field
                else bool(re.match(r"(?i)https?://[^/?#$\s'\"`]+[/?#]", text[1:]))
            )
        head = _split(text, "+")
        return len(head) > 1 and not self.references(head[0])

    def reaches(self, kind: str, match: re.Match, arguments: list[str]) -> bool:
        first = arguments[0]
        if kind == PROCESS and match.group("call").startswith(("execFile", "spawn")):
            if PROCESS in self.value(first):
                return True
            rest = ", ".join(arguments[1:])
            interpreter = _SHELL.match(first.strip("'\"`")) and re.search(
                r"['\"](?:-c|-e|/c|-command)['\"]", rest, re.I
            )
            return bool(
                (interpreter or re.search(r"\bshell\s*:\s*(?:true|['\"])", rest)) and PROCESS in self.value(rest)
            )
        if kind == URL and first.startswith("{"):
            url = re.search(r"\burl\s*(?::\s*([^,}]+))?", first)
            first = (url.group(1) or "url") if url else ""
        return kind in self.value(first)

    def settle(self, path: str, kinds: frozenset[str]) -> None:
        self.checked[path] = self.checked.get(path, NONE) | kinds
        if kinds <= {URL, PATH}:
            for origin in self.origins.get(path.partition(".")[0], ()):
                self.checked[origin] = self.checked.get(origin, NONE) | kinds

    def guard(self, text: str, following: str) -> None:
        """Checks after which only accepted values go on.

        A positive ``if (ALLOWED.includes(x)) {`` counts from its line on, without following the else branch.
        """
        condition = re.match(r"\s*(?:\}\s*else\s+)?if\s*(\()", text)
        if condition:
            close = _closing(code_only(text), condition.end() - 1)
            test, rest = text[condition.end() : close], text[close + 1 :]
            if _REJECTION.match(rest) or (rest.strip() in {"", "{"} and _REJECTION.match(following)):
                parts = [part[1:].strip() for part in _split(test, "||") if part.startswith("!")]
                # path.relative(base, file).startsWith("..") rejects what lies outside.
                for outside in re.finditer(r"(?<![\w$.!])([A-Za-z_$][\w$]*)\s*\.\s*startsWith\s*\(\s*['\"]\.\.", test):
                    self.settle(outside.group(1), frozenset({PATH}))
            else:
                parts = [part for part in _split(test, "&&") if not part.startswith("!")]
            for part in parts:
                self.accepted(part.strip("()") if part.startswith("(") else part)
            return
        call = re.match(r"\s*(?:await\s+)?(?:this\s*\.\s*)?([A-Za-z_$][\w$.]*)\s*\((.*)", text, re.DOTALL)
        if call and re.match(r"(?i)(?:assert|validate|ensure|check|verify)\w*", call.group(1).rpartition(".")[2]):
            for path, _ in self.references(call.group(2)):
                self.settle(path, ALL)

    def accepted(self, test: str) -> None:
        call = re.match(
            r"(?P<head>[\s\S]*?)(?:\??\.\s*)?(?P<name>[A-Za-z_$][\w$]*)\s*\((?P<arguments>[\s\S]*)\)\s*$", test
        )
        if not call:
            return
        name, head = call.group("name"), call.group("head")
        inside = [path for path, _ in self.references(call.group("arguments"))]
        if name in {"includes", "has"} and not self.references(head):
            for path in inside:
                host = path.rpartition(".")[2] in {"hostname", "host", "origin"}
                self.settle(path.rpartition(".")[0] if host else path, frozenset({URL}) if host else ALL)
                if not host:
                    self.settle(path, frozenset({URL}))
        elif name == "startsWith":
            prefix = call.group("arguments").strip()
            scheme = prefix[:1] in {"'", '"', "`"} and not _FIXED_HOST.match(prefix[1:])
            for path, _ in self.references(head):
                self.settle(path, frozenset({PATH} if scheme else {PATH, URL}))
        elif (name == "test" and not self.references(head)) or _VALIDATOR_NAME.search(name):
            for path in inside:
                self.settle(path, ALL)
