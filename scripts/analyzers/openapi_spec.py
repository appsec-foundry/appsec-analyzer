"""analyzers/openapi_spec.py: the operations an OpenAPI or Swagger description declares.

A framework-neutral reader for descriptions an application loads to register its
routes; ``analyzers/connexion_routes.py`` decides which files that are. A
description that no code loads may be outdated, so it is never read as routes.

The YAML node tree is used instead of plain data: it keeps the line of each
operation, and an alias stays one shared node, so nothing is expanded. JSON is
read by the same parser. ``$ref`` is followed for path items and operations,
within the file and to other files of the repository, never over the network.
Files are bounded in size; an unreadable part is reported, not guessed.
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import yaml
from shared._path_guard import is_safe_to_read

METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
MAX_SPEC_BYTES = 1_000_000
MAX_OPERATIONS = 2000
MAX_REF_DEPTH = 8
#: Stands for a template value that is only known at run time.
UNRESOLVED = "__unresolved__"

_TEMPLATE_RE = re.compile(r"\{\{\s*(?P<expr>[^{}\n]*?)\s*\}\}")
_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


@dataclass(frozen=True)
class Operation:
    method: str
    path: str
    operation_id: str | None
    #: Module prefix of the handler (`x-openapi-router-controller`, in Swagger 2 `x-swagger-router-controller`).
    controller: str | None
    #: A security requirement is declared. That says nothing about whether the application enforces it.
    security_declared: bool
    file: str
    line: int


@dataclass
class Specification:
    base_path: str = ""
    operations: list[Operation] = field(default_factory=list)
    #: Some paths or operations could not be read.
    incomplete: bool = False


def _get(node: yaml.Node | None, key: str) -> yaml.Node | None:
    if isinstance(node, yaml.MappingNode):
        for name, value in node.value:
            if isinstance(name, yaml.ScalarNode) and name.value == key:
                return value
    return None


def _text(node: yaml.Node | None) -> str | None:
    return node.value if isinstance(node, yaml.ScalarNode) and node.value else None


class _Files:
    """The description and the repository files it refers to."""

    def __init__(self, root: Path, arguments: Mapping[str, str]) -> None:
        self.root = root
        self.arguments = arguments
        self.documents: dict[str, yaml.Node | None] = {}

    def load(self, rel: str) -> yaml.Node | None:
        if rel not in self.documents:
            self.documents[rel] = self._parse(rel)
        return self.documents[rel]

    def _parse(self, rel: str) -> yaml.Node | None:
        path = self.root / rel
        try:
            if not path.is_file() or not is_safe_to_read(path, self.root) or path.stat().st_size > MAX_SPEC_BYTES:
                return None
            text = path.read_text(encoding="utf-8", errors="replace")
            text = _TEMPLATE_RE.sub(lambda m: self.arguments.get(m.group("expr"), UNRESOLVED), text)
            return yaml.compose(text, Loader=_LOADER)
        except (OSError, yaml.YAMLError, RecursionError, ValueError):
            return None

    def deref(self, node: yaml.Node | None, rel: str) -> tuple[yaml.Node | None, str]:
        """The node a chain of ``$ref`` leads to and its file, or None when it leaves the repository."""
        for _ in range(MAX_REF_DEPTH):
            reference = _text(_get(node, "$ref"))
            if reference is None:
                return node, rel
            file, _, pointer = reference.partition("#")
            if file:
                rel = posixpath.normpath(posixpath.join(posixpath.dirname(rel), file))
                if "://" in file or rel.startswith(("/", "../")):
                    return None, rel
            node = self.load(rel)
            for part in pointer.strip("/").split("/") if pointer.strip("/") else ():
                node = _get(node, part.replace("~1", "/").replace("~0", "~"))
        return None, rel


def _base_path(document: yaml.Node) -> str:
    """The path prefix the description declares: `basePath`, or the path of the first server."""
    if _get(document, "swagger") is not None:
        return (_text(_get(document, "basePath")) or "").rstrip("/")
    servers = _get(document, "servers")
    first = servers.value[0] if isinstance(servers, yaml.SequenceNode) and servers.value else None
    url = _text(_get(first, "url")) or ""
    variables = _get(first, "variables")
    for name in set(re.findall(r"\{([^{}]+)\}", url)):
        default = _text(_get(_get(variables, name), "default"))
        url = url.replace(f"{{{name}}}", default if default is not None else UNRESOLVED)
    try:
        return urlsplit(url).path.rstrip("/")
    except ValueError:
        return UNRESOLVED


def _declares_security(node: yaml.Node | None, inherited: bool) -> bool:
    """Whether a `security` list requires a credential; an empty alternative (`{}`) makes it optional."""
    if not isinstance(node, yaml.SequenceNode):
        return inherited
    return bool(node.value) and all(isinstance(item, yaml.MappingNode) and item.value for item in node.value)


def read_specification(root: Path, rel: str, arguments: Mapping[str, str] | None = None) -> Specification | None:
    """The operations of the description at ``rel``, or None when it is no readable description.

    ``arguments`` are the literal values the application passes for ``{{ name }}`` placeholders.
    """
    files = _Files(root, arguments or {})
    document = files.load(rel)
    version = "swagger" if _get(document, "swagger") is not None else "openapi"
    paths, paths_file = files.deref(_get(document, "paths"), rel)
    if _get(document, version) is None or not isinstance(paths, yaml.MappingNode):
        return None
    spec = Specification(base_path=_base_path(document))
    default_security = _declares_security(_get(document, "security"), False)
    for name, raw_item in paths.value:
        path = _text(name)
        if path is None or not path.startswith("/"):
            # `x-` entries are extensions; a placeholder may hide a path.
            spec.incomplete |= bool(path and UNRESOLVED in path)
            continue
        item, item_file = files.deref(raw_item, paths_file)
        if not isinstance(item, yaml.MappingNode) or UNRESOLVED in path:
            spec.incomplete = True
            continue
        for key, raw_operation in item.value:
            method = _text(key)
            if method not in METHODS:
                continue
            operation, file = files.deref(raw_operation, item_file)
            if not isinstance(operation, yaml.MappingNode) or len(spec.operations) >= MAX_OPERATIONS:
                spec.incomplete = True
                continue
            line = operation.start_mark.line if operation is not raw_operation else key.start_mark.line
            spec.operations.append(
                Operation(
                    method=method.upper(),
                    path=path,
                    operation_id=_text(_get(operation, "operationId")),
                    controller=_text(_get(operation, f"x-{version}-router-controller")),
                    security_declared=_declares_security(_get(operation, "security"), default_security),
                    file=file,
                    line=line + 1,
                )
            )
    return spec
