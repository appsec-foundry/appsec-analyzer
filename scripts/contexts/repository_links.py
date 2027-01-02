"""Links between the selected repositories, found before any model call (REQ-002).

A combined assessment treats the selected repositories as one system. Before it
starts, Analyzer looks for a local signal that each repository connects to the
others, directly or through another selected repository:

- a host it names that another repository declares as its repository, package,
  service, workload or image name,
- a route that another repository serves and that it requests,
- a dependency on another repository's package,
- a queue or topic name that both use.

The check reads only the admitted source. It runs no repository code and sends
nothing anywhere. Repository text can fake or hide a link, so the result is a
hint against an unintended selection, not a security control.
"""

from __future__ import annotations

import json
import posixpath
import re
import tomllib

import yaml
from analyzers.client_api_flows import client_calls

from contexts.reconcile_multi_repo_architecture import _address_parts, compose_bindings

# Larger manifests and configuration files are not parsed for names.
_MAX_PARSED_BYTES = 262_144
_URL = re.compile(r"(?i)\b[a-z][a-z0-9+.-]{1,15}://[^\s'\"`<>()\[\]{}\\,;]+")
_HOST_PORT = re.compile(r"(?i)(?<![\w./:@-])([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9-]{1,63})*):(\d{2,5})\b")
# A setting whose name says it holds a host, such as REDIS_HOST=redis.
_HOST_SETTING = re.compile(
    r"(?i)\b\w*(?:host|hostname|server|addr|address|endpoint)[\"']?[ \t]*[:=][ \t]*[\"']?([a-z0-9][a-z0-9.-]{0,252})"
)
_WORKLOAD_KINDS = frozenset({"Service", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "Pod"})
# A line that declares, sends to or reads from a queue, topic or stream.
_MESSAGING_LINE = re.compile(
    r"(?i)\b(?:queues?|routing_?key|topics?|exchange|subject|stream|send_?to_?queue|assert_?queue|basic_?publish|"
    r"basic_?consume|queue_?declare|lpush|rpush|lpop|rpop|blpop|brpop|xadd|xread|xreadgroup|publish|subscribe|"
    r"kafka_?listener|rabbit_?listener|jms_?listener)\b"
)
_LITERAL = re.compile(r"""["']([A-Za-z0-9][A-Za-z0-9._:/-]{2,99})["']""")
# Values that name a messaging mechanism or a format, not a channel.
_GENERIC_LITERALS = frozenset(
    {
        "direct",
        "topic",
        "fanout",
        "headers",
        "default",
        "utf-8",
        "utf8",
        "json",
        "application/json",
        "text/plain",
        "localhost",
        "true",
        "false",
        "none",
        "null",
        "message",
        "messages",
        "data",
        "error",
        "close",
        "connect",
        "ready",
        "event",
        "events",
    }
)
# Routes that most services serve; a request for one names no particular service.
_GENERIC_ROUTES = frozenset(
    {"", "/", "*", "/*", "/health", "/healthz", "/ready", "/readyz", "/live", "/livez", "/metrics", "/status", "/ping"}
)
_PROSE_SUFFIXES = (".md", ".markdown", ".rst", ".txt", ".adoc", ".html", ".htm")
_MANIFEST_NAMES = frozenset({"package.json", "pyproject.toml", "setup.py", "setup.cfg", "go.mod"})


def _texts(repo) -> list[tuple[str, str]]:
    """The admitted text files of a repository, outside vendored dependencies."""
    found = []
    for path, data in sorted(repo.files.items()):
        parts = path.split("/")
        if "node_modules" in parts or "vendor" in parts or b"\x00" in data[:1024]:
            continue
        found.append((path, data.decode("utf-8", "replace")))
    return found


def _line(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _variants(name: str) -> set[str]:
    """A declared name as hosts, packages and dependencies spell it."""
    name = name.strip().lower()
    if not name:
        return set()
    names = {name, name.rsplit("/", 1)[-1]}
    return names | {re.sub(r"[_.]+", "-", value) for value in names}


def _json(text: str) -> dict:
    try:
        document = json.loads(text)
    except (ValueError, RecursionError):
        return {}
    return document if isinstance(document, dict) else {}


def _toml(text: str) -> dict:
    try:
        return tomllib.loads(text)
    except (ValueError, RecursionError):
        return {}


def _yaml_documents(text: str) -> list:
    try:
        return [document for document in yaml.safe_load_all(text) if isinstance(document, dict)]
    except yaml.YAMLError:
        return []


def _requirement_name(value: str) -> str | None:
    match = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)", value)
    return match[1] if match else None


def _manifests(texts) -> tuple[set[str], set[str]]:
    """Package names a repository declares and the packages it depends on."""
    names: set[str] = set()
    needs: set[str] = set()
    for path, text in texts:
        base = posixpath.basename(path)
        if len(text) > _MAX_PARSED_BYTES:
            continue
        if base == "package.json":
            document = _json(text)
            if isinstance(document.get("name"), str):
                names.add(document["name"])
            for key in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
                if isinstance(document.get(key), dict):
                    needs.update(name for name in document[key] if isinstance(name, str))
        elif base == "pyproject.toml":
            document = _toml(text)
            project = document.get("project") if isinstance(document.get("project"), dict) else {}
            poetry = (document.get("tool") or {}).get("poetry") if isinstance(document.get("tool"), dict) else None
            poetry = poetry if isinstance(poetry, dict) else {}
            for name in (project.get("name"), poetry.get("name")):
                if isinstance(name, str):
                    names.add(name)
            declared = project.get("dependencies")
            for value in declared if isinstance(declared, list) else ():
                if isinstance(value, str) and (name := _requirement_name(value)):
                    needs.add(name)
            if isinstance(poetry.get("dependencies"), dict):
                needs.update(name for name in poetry["dependencies"] if isinstance(name, str))
        elif base in ("setup.py", "setup.cfg"):
            names.update(re.findall(r"""(?m)^\s*name\s*[=:]\s*["']?([A-Za-z0-9][A-Za-z0-9._-]*)""", text))
        elif base.startswith("requirements") and base.endswith(".txt"):
            for value in text.splitlines():
                value = value.split("#", 1)[0].strip()
                egg = re.search(r"[#&]egg=([A-Za-z0-9._-]+)", value)
                if egg:
                    needs.add(egg[1])
                elif "://" in value:
                    needs.add(value.rstrip("/").rsplit("/", 1)[-1].removesuffix(".git"))
                elif value and not value.startswith("-") and (name := _requirement_name(value)):
                    needs.add(name)
        elif base == "go.mod":
            module = re.search(r"(?m)^module\s+(\S+)", text)
            if module:
                names.add(module[1])
            needs.update(re.findall(r"(?m)^\s*(?:require\s+)?([a-z0-9.-]+\.[a-z]+/\S+)\s+v\d", text))
    return names, needs


def _workloads(texts) -> set[str]:
    """Kubernetes workload and service names a repository declares, and the images they run."""
    names: set[str] = set()

    def images(node) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "image" and isinstance(value, str):
                    image = value.split("@", 1)[0].rsplit("/", 1)[-1]
                    names.add(image.split(":", 1)[0])
                else:
                    images(value)
        elif isinstance(node, list):
            for item in node:
                images(item)

    for path, text in texts:
        if not path.endswith((".yaml", ".yml")) or len(text) > _MAX_PARSED_BYTES:
            continue
        for document in _yaml_documents(text):
            if document.get("kind") not in _WORKLOAD_KINDS:
                continue
            name = (document.get("metadata") or {}).get("name") if isinstance(document.get("metadata"), dict) else None
            if isinstance(name, str):
                names.add(name)
            images(document.get("spec"))
    return names


def _peer(address: str) -> str | None:
    """The service an address names: a single-label host or a cluster-local ``<service>.<namespace>.svc`` name.

    A public host names no selected repository, so it links nothing.
    """
    _host, name, _port = _address_parts(address)
    labels = name.split(".") if name else []
    if labels and (len(labels) == 1 or (len(labels) >= 3 and labels[2] == "svc")):
        return labels[0]
    return None


def _named_hosts(texts) -> dict[str, dict]:
    """Service names that the hosts in a repository's files name, each with its first location."""
    found: dict[str, dict] = {}
    for path, text in texts:
        if path.endswith(_PROSE_SUFFIXES):
            continue
        matches = [(m.start(), m.group(0)) for m in _URL.finditer(text)]
        matches += [(m.start(), m.group(0)) for m in _HOST_PORT.finditer(text)]
        matches += [
            (m.start(1), m.group(1)) for m in _HOST_SETTING.finditer(text) if text[m.end(1) : m.end(1) + 3] != "://"
        ]
        for offset, address in sorted(matches):
            name = _peer(address)
            if name and name not in found:
                found[name] = {"file": path, "line": _line(text, offset)}
    return found


def _channels(texts) -> dict[str, dict]:
    """Queue, topic and stream names on messaging lines, each with its first location."""
    found: dict[str, dict] = {}
    for path, text in texts:
        if path.endswith(_PROSE_SUFFIXES):
            continue
        for number, line in enumerate(text.splitlines(), 1):
            if not _MESSAGING_LINE.search(line):
                continue
            for value in _LITERAL.findall(line):
                if "://" in value or value.lower() in _GENERIC_LITERALS or value in found:
                    continue
                found[value] = {"file": path, "line": number}
    return found


def find_links(scope, inventories: dict[str, dict]) -> dict:
    """Links between the selected repositories and the repositories without one.

    ``inventories`` maps each repository ID to its deterministic inventory; only
    ``route_rows`` (the routes it serves) is read. Returns ``links`` with the
    first location of each signal, ``groups`` of connected repository IDs and
    ``unlinked``: every repository outside the one largest group, or every
    repository when no group is larger than all others.
    """
    repos = sorted(scope.repositories, key=lambda row: row.repository_id)
    texts = {repo.repository_id: _texts(repo) for repo in repos}
    compose = compose_bindings(scope)
    packages: dict[str, set[str]] = {}
    declared: dict[str, set[str]] = {}
    needs: dict[str, set[str]] = {}
    for repo in repos:
        rid = repo.repository_id
        names, depends = _manifests(texts[rid])
        packages[rid] = {variant for name in names | {repo.root.name} for variant in _variants(name)}
        workloads = _workloads(texts[rid]) | {row["name"] for row in compose.get(rid, [])}
        declared[rid] = packages[rid] | {variant for name in workloads for variant in _variants(name)}
        needs[rid] = {variant for name in depends for variant in _variants(name)}
    links: list[dict] = []
    seen: set[tuple[str, str, str]] = set()

    def link(source: str, target: str, signal: str, evidence: dict) -> None:
        if source != target and (source, target, signal) not in seen:
            seen.add((source, target, signal))
            links.append({"from": source, "to": target, "signal": signal, "repository_id": source, **evidence})

    channels = {}
    for repo in repos:
        rid = repo.repository_id
        for name, evidence in _named_hosts(texts[rid]).items():
            for other in repos:
                if name in declared[other.repository_id]:
                    link(rid, other.repository_id, "host", evidence)
        for other in repos:
            if needs[rid] & packages[other.repository_id]:
                manifest = next((p for p, _ in texts[rid] if posixpath.basename(p) in _MANIFEST_NAMES), "")
                link(rid, other.repository_id, "package", {"file": manifest, "line": 1})
        served = [
            (other.repository_id, row)
            for other in repos
            if other.repository_id != rid
            for row in (inventories.get(other.repository_id) or {}).get("route_rows") or []
            if str(row.get("path") or "").rstrip("/").lower() not in _GENERIC_ROUTES
        ]
        if served:
            calls = client_calls(repo.files, [row for _, row in served])
            for index, rows in sorted(calls.items()):
                link(rid, served[index][0], "route", rows[0])
        channels[rid] = _channels(texts[rid])
    for repo in repos:
        for other in repos:
            if repo.repository_id < other.repository_id:
                shared = sorted(channels[repo.repository_id].keys() & channels[other.repository_id].keys())
                if shared:
                    link(repo.repository_id, other.repository_id, "queue", channels[repo.repository_id][shared[0]])
    groups = _groups([repo.repository_id for repo in repos], links)
    largest = max(len(group) for group in groups)
    main = [group for group in groups if len(group) == largest]
    unlinked = (
        []
        if len(groups) == 1
        else sorted(rid for group in groups if len(main) > 1 or group is not main[0] for rid in group)
    )
    return {"links": links, "groups": groups, "unlinked": unlinked}


def _groups(ids: list[str], links: list[dict]) -> list[list[str]]:
    parent = {rid: rid for rid in ids}

    def root(rid: str) -> str:
        while parent[rid] != rid:
            parent[rid] = parent[parent[rid]]
            rid = parent[rid]
        return rid

    for row in links:
        parent[root(row["from"])] = root(row["to"])
    groups: dict[str, list[str]] = {}
    for rid in ids:
        groups.setdefault(root(rid), []).append(rid)
    return sorted(groups.values())
