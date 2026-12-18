"""Language-specific leads for bounded injection reviews. No source code is executed."""

from __future__ import annotations

import ast
import re

from shared._source_lex import call_end, code_only, without_comments

from analyzers.injection_source import STRING_LITERAL

# Match a declaration, not just a call at the end of a line. Receivers precede Go method names.
_DECLARATION = re.compile(
    r"^\s*(?:(?:export|default|public|private|protected|internal|open|static|final|async|override|suspend|pub|mutating)\s+)*"
    r"(?:(?:def|function|fun|func|fn)\s+(?:\([^)]*\)\s+)?(?:self\.)?&?([\w$]+)\s*(?:<[^>]+>\s*)?\("
    r"|(?:const|var|let)\s+([\w$]+)\s*(?::[^=]+)?=\s*(?:async\s*)?(?:\([^)]*\)|\w+)\s*(?::[^=]+)?=>"
    r"|(?:[\w.\[\]?]+(?:<[^>]+>)?\s+)?([\w$]+)\s*\([^)]*\)\s*(?:throws\s+[\w., ]+)?(?:\{|=>|:\s*[\w.]))"
)
_RUBY_DEF = re.compile(r"^\s*def\s+(?:self\.)?(\w+)")
_CALL = re.compile(r"\b([A-Za-z_$][\w$]*)\s*\(")
_FIELD = re.compile(r"(?:\.|->)([A-Za-z_]\w*)\b")
_WRITE = re.compile(r"(?:\.|->)([A-Za-z_]\w*)\s*=(?!=)|\bset([A-Z]\w*)\s*\(")
_ASSIGNMENT = re.compile(r"(?<![.\w])\$?([A-Za-z_]\w*)\s*(?::=|=(?![=>]))")
_NAME = re.compile(r"[A-Za-z_]\w*")
_CONTROL = {"if", "while", "switch", "for", "catch", "return", "when", "with", "match", "try", "else"}


def routine(line: str, suffix: str) -> str | None:
    if line.lstrip().startswith(("return ", "await ", "yield ", "throw ", "new ")):
        return None
    match = (_RUBY_DEF if suffix == ".rb" else _DECLARATION).match(line)
    if match:
        name = next(filter(None, match.groups()))
        if name not in _CONTROL:
            return name
    return None


def source_lines(text: str, suffix: str, limit: int):
    """Keep offsets for the snapshot's line numbers. Comments and strings cannot declare callers."""
    code = without_comments(text, python=suffix in {".py", ".rb"})
    for raw, line in zip(code.splitlines(), code_only(code).splitlines()):
        if limit <= 0:
            break
        limit -= 1
        yield raw[:512], line[:512]


def symbols(line: str, declaration: str | None):
    for name in _CALL.findall(line):
        if name != declaration and name not in _CONTROL:
            yield name


def writes(line: str):
    for field, setter in _WRITE.findall(line):
        yield (field or setter).lower()


def assignment(line: str):
    match = _ASSIGNMENT.search(line)
    return match[1] if match else None


def references(line: str):
    return set(_NAME.findall(line))


def fields(line: str):
    for field in _FIELD.findall(line):
        key = field[3:] if field.startswith("get") and field[3:4].isupper() else field
        yield key.lower()


def _python_inputs(line: str) -> set[str] | None:
    """Collect simple names from interpolations, concatenations and formatting arguments."""
    try:
        tree = ast.parse(line.strip())
    except (SyntaxError, ValueError, RecursionError):
        return None
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.FormattedValue):
            args = [node.value]
        elif isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
            args = [node.left, node.right]
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
            args = [*node.args, *(k.value for k in node.keywords)]
        else:
            continue
        pending = list(args)
        while pending:
            arg = pending.pop()
            if isinstance(arg, ast.Name):
                names.add(arg.id)
            elif isinstance(arg, ast.Attribute):
                names.add(arg.attr)
            elif isinstance(arg, ast.Subscript):
                if (
                    isinstance(arg.slice, ast.Constant)
                    and isinstance(arg.slice.value, str)
                    and arg.slice.value.isidentifier()
                ):
                    names.add(arg.slice.value)
                else:
                    pending.append(arg.value)
            elif isinstance(arg, (ast.List, ast.Tuple)):
                pending.extend(arg.elts)
            elif isinstance(arg, ast.Call):
                pending.extend(arg.args)
    return names


_MEMBER = r"([A-Za-z_]\w*(?:\.\w+)*)"
_CONCAT = re.compile(r"\+\s*\$?" + _MEMBER + r"\b(?!\s*\()")
_TEMPLATE = re.compile(r"(?<!\\)\$\{\s*" + _MEMBER)
_DOLLAR = re.compile(r"(?<!\\)\$(?:\{\s*)?" + _MEMBER)
_RUBY = re.compile(r"(?<!\\)#\{\s*" + _MEMBER)
_CSHARP = re.compile(r"(?<!\{)\{\s*" + _MEMBER)
_SQL_USE = re.compile(
    r"\.(?:execute(?:many|Query|Update)?|query(?:ForList|ForObject)?|\$queryRawUnsafe|\$executeRawUnsafe)\s*\(\s*(?:text\s*\(\s*)?(\w+)\s*[,)]"
)


def _template_names(line: str, suffix: str):
    for literal in STRING_LITERAL.finditer(line):
        quote = literal["q"]
        if suffix in {".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"} and quote == "\x60":
            pattern = _TEMPLATE
        elif suffix == ".rb" and quote != "'":
            pattern = _RUBY
        elif suffix == ".cs" and line[: literal.start()].endswith(("$", "$@")):
            pattern = _CSHARP
        elif suffix == ".dart" or (suffix in {".kt", ".kts", ".php", ".scala"} and quote == '"'):
            pattern = _DOLLAR
        else:
            continue
        yield from pattern.findall(literal["body"])


def inserted_names(lines: list[str], suffix: str, index: int) -> set[str] | None:
    """A lower bound on distinct inputs at the use. Missing names can veto, never prove, exclusion."""
    line = lines[index]
    if len(line) > 2048:
        return None
    code = code_only(line)
    if code.count("(") > code.count(")"):
        opening = code.index("(")
        block = "\n".join(lines[index:])[:2048]
        end = call_end(block, opening)
        if block[end - 1] != ")":
            return None
        line = block[:end]
    if match := _SQL_USE.search(line):
        for prior in reversed(lines[:index]):
            if assignment(code_only(prior)) == match[1]:
                if len(prior) > 2048:
                    return None
                line = prior
                break
    if suffix == ".py":
        return _python_inputs(line)
    code = code_only(without_comments(line, python=suffix == ".rb"))
    names = _CONCAT.findall(code)
    names.extend(_template_names(line, suffix))
    if suffix == ".php":
        names.extend(re.findall(r"\.\s*\$(\w+)", code))
    if suffix == ".go":
        for args in re.findall(r"\bfmt\.Sprintf\s*\(([^()]*)\)", code):
            names.extend(s.strip() for s in args.split(",")[1:] if re.fullmatch(_MEMBER, s.strip()))
    return {name.split(".")[-1] for name in names}
