"""List the addresses and network entry points the source declares for the application itself (REQ-070).

Fixed rules, no model and no network: a listed address is never contacted. Two kinds of place count. Deployment files
declare what accepts traffic, such as a published port, an ingress or a load balancer. Settings name an address of the
application under a name that means its own address, such as an allowed host or a sign-in redirect. A name that can also
mean another service, such as a plain ``base_url``, is left out: a missing address is better than a foreign one. Only
scheme, host and port leave this module, never a path, a query or credentials.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections.abc import Iterator, Mapping
from pathlib import Path, PurePosixPath
from urllib.parse import urlsplit

import yaml

from appsec_analyzer import secret_check

MAX_ROWS = 200
MAX_SOURCES = 20
MAX_TEXT = 200
_MAX_FILE = 1024 * 1024
_MAX_LINE = 2000
_MAX_BLOCK = 60

DEPLOYMENT, SETTING = "deployment", "setting"

_CONFIG = frozenset(
    ".yml .yaml .json .json5 .toml .ini .cfg .conf .config .properties .env .xml .template .tmpl .production .prod "
    ".staging .tfvars".split()
)
_CODE = frozenset(
    ".py .rb .php .js .mjs .cjs .jsx .ts .mts .cts .tsx .java .kt .groovy .go .cs .scala .rs .ex .exs .sh .bash".split()
)

# ---------------------------------------------------------------- hosts
_HOST = re.compile(r"(?:\*?\.)?(?:[a-z0-9](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,24}|xn--[a-z0-9-]{2,59})")
# Reserved names (RFC 2606, RFC 6761), names inside a cluster, and public names that resolve to the own machine.
_NOT_EXTERNAL = re.compile(
    r"(?:^|\.)(?:example\.(?:com|net|org|edu)|example|test|invalid|localhost|localdomain|cluster\.local|svc"
    r"|lvh\.me|localtest\.me|vcap\.me|lacolhost\.com|docker\.internal|containers\.internal)$"
)
_PLACEHOLDER = re.compile(
    r"(?:^|[.-])(?:your|my|some|change-?me|placeholder|replace)[a-z0-9]*(?:-[a-z0-9]+)*\.|example|(?:^|\.)(?:domain|foo|bar|foobar|acme|site|host|yoursite)\.[a-z]+$"
)
# `${NAME:-default}` of a shell and Compose, `${name:default}` of Spring.
_DEFAULT = re.compile(r"\$\{[\w.]+(?::-|-|:(?![?+]))([^${}]*)\}")
# An environment entry of a Kubernetes manifest keeps name and value on two lines.
_ENTRY_NAME = re.compile(r"^\s*(?:-\s+)?name:\s*[\"']?([A-Za-z_][\w.]*)[\"']?\s*$")
_ENTRY_VALUE = re.compile(r"^(\s*value:\s*)\S")


def _expand(value: str) -> str:
    """A variable with a default as the default the file itself states."""
    return _DEFAULT.sub(r"\1", value)


def own_host(value: str) -> str | None:
    """The host in lower case when it can belong to a real deployment, else None."""
    host = value.strip().rstrip(".").lower()
    try:
        address = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        pass
    else:
        return address.compressed if address.is_global and not address.is_multicast else None
    if len(host) > 253 or not _HOST.fullmatch(host) or _NOT_EXTERNAL.search(host) or _PLACEHOLDER.search(host):
        return None
    return f"*{host}" if host.startswith(".") else host


def own_address(value: str) -> str | None:
    """``scheme://host[:port]`` of a URL or the plain host; None for anything that names no external address."""
    value = value.strip()
    if "://" not in value:
        host, _, port = value.partition(":")
        found = own_host(host.split("/")[0])
        return f"{found}:{port}" if found and port.isdigit() and len(port) < 6 else found
    try:
        parts = urlsplit(value)
        host, port = own_host(parts.hostname or ""), parts.port
    except ValueError:
        return None
    if not host or not re.fullmatch(r"https?|wss?", parts.scheme.lower()):
        return None
    shown = f"[{host}]" if ":" in host else host
    return f"{parts.scheme.lower()}://{shown}{f':{port}' if port else ''}"


# ---------------------------------------------------------------- settings
# Names that mean the address of the application itself, in snake case.
_OWN = re.compile(
    r"(?:allowed_hosts?|server_names?|server_alias|virtual_host|letsencrypt_host|csrf_trusted_origins|trusted_hosts"
    r"|config_hosts|default_host|custom_domains?"
    r"|(?:public|site|app|application|external|canonical|platform|frontend|backend|root)_(?:base_)?"
    r"(?:url|uri|host|hostname|domain|origin))"
)
_REDIRECT = re.compile(
    r"(?:(?:authori[sz]ed|allowed|valid|oauth|oauth2|oidc|login|signin|post_logout|logout)_)*"
    r"(?:redirect(?:s|_ur[il]s?)|callback_ur[il]s?|reply_urls?)"
)
# Words before such a name that leave its meaning unchanged. `SLACK_APP_URL` or `DOCS_SITE_URL` names something else.
_NEUTRAL = frozenset(
    "next nuxt vite react expo gatsby vue public my the our default config settings main prod env".split()
)
# The cheap search that decides which lines are looked at.
_HINT = re.compile(
    r"hosts?\b|server_?names?|server_?alias|virtual_host|letsencrypt|trusted_?origins|domains?\b|ur[il]s?\b|origin\b"
    r"|host_?name|redirects?\b",
    re.IGNORECASE,
)
_KEY = re.compile(
    r"(?<![\w$])(?P<key>[A-Za-z_][\w.-]*)[\"'`]?\]?"
    r"(?:\s*:\s*(?:str|string|String|Optional\[str\]|list\[str\]|List\[str\])\s*(?==))?"
    r"\s*(?:=(?![=>])|=>|:(?![:=])|<<|,|\|\||\?\?)\s*"
)
_DIRECTIVE = re.compile(r"^\s*(?P<key>server_name|ServerName|ServerAlias)\s+")
_LITERAL = re.compile(r"\"([^\"\\\n]*)\"|'([^'\\\n]*)'|`([^`\\\n$]*)`")
_COMMENT = re.compile(r"\s*(?:#|//|/\*|\*|;|--|<!--)")
_ROUTER_RULE = re.compile(r"\bHost\(([^)\n]{1,500})\)")


def _snake(key: str) -> str:
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", key).replace("-", "_").replace(".", "_").lower()


# Names that mean something else in program code: a label of a server, or the service a generated client talks to.
_CONFIG_ONLY = re.compile(r"server_names?|server_alias|root_(?:base_)?ur[il]")


def _meaning(key: str, project: frozenset[str], config: bool) -> str | None:
    """`own-address` or `sign-in-redirect` when the name means the application's own address."""
    if key == "BASE_URL":
        # As an environment variable it names the service that reads it; `baseUrl` is mostly a client's target.
        return "own-address"
    # A dotted name counts as a whole and by its last part: `spring.app.url`, `config.hosts`.
    for name in {_snake(key), _snake(key.rsplit(".", 1)[-1])}:
        words = name.strip("_").split("_")
        while words:
            rest = "_".join(words)
            if _OWN.fullmatch(rest) and (config or key.isupper() or not _CONFIG_ONLY.fullmatch(rest)):
                return "own-address"
            if _REDIRECT.fullmatch(rest):
                return "sign-in-redirect"
            if words[0] not in _NEUTRAL and words[0] not in project:
                break
            words = words[1:]
    return None


def _values(line: str, config: bool) -> list[str]:
    """The values of a line: string literals in code, every word in a configuration file."""
    line = _expand(line)
    if config:
        line = re.sub(r"\$?\{\{.*?\}\}|\$\{[^}]*\}|<[^>\s]*>", "$", line)
        return [word for word in re.split(r"[\s,;\"'`\[\]{}()|]+", line.split(" #")[0]) if word]
    # A value a condition compares with is none the name receives.
    line = re.sub(r"[!=]==?\s*(?:\"[^\"]*\"|'[^']*')", "", line)
    parts = ("".join(groups) for groups in _LITERAL.findall(line))
    return [word for part in parts for word in re.split(r"[\s,;]+", part) if word]


def _local(value: str) -> bool:
    """A loopback or private address: a list entry that starts with one describes a development machine."""
    host = value.split("://", 1)[-1].split("/")[0].rsplit(":", 1)[0]
    try:
        return not ipaddress.ip_address(host).is_global
    except ValueError:
        return host == "localhost" or bool(_NOT_EXTERNAL.search(host))


def _block(lines: list[str], index: int) -> Iterator[tuple[int, str]]:
    """The more deeply indented lines and list items after a name without a value on its line."""
    indent = len(lines[index]) - len(lines[index].lstrip())
    for at in range(index + 1, min(len(lines), index + 1 + _MAX_BLOCK)):
        line = lines[at]
        if not line.strip() or _COMMENT.match(line):
            continue
        depth = len(line) - len(line.lstrip())
        if depth < indent or (depth == indent and not line.lstrip().startswith("- ")):
            return
        yield at, line


def settings(path: str, text: str, project: frozenset[str] = frozenset()) -> Iterator[tuple[str, str, int]]:
    """(address, form, line) of every own address a file names."""
    name = PurePosixPath(path)
    suffix = name.suffix.lower()
    config = suffix in _CONFIG or name.name.startswith(".env") or not suffix
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if len(line) > _MAX_LINE or _COMMENT.match(line):
            continue
        for match in _ROUTER_RULE.finditer(line) if config else ():
            for value in re.findall(r"[`\"']([^`\"']+)[`\"']", _expand(match[1])):
                if address := own_address(value):
                    yield address, "router-rule", index + 1
        entry = _ENTRY_VALUE.match(line) if config and index else None
        if entry and (named := _ENTRY_NAME.match(lines[index - 1])):
            line = f"{named[1]}: {line[entry.end(1) :]}"
        if not _HINT.search(line):
            continue
        directive = _DIRECTIVE.match(line) if config else None
        for match in [directive] if directive else _KEY.finditer(line):
            form = _meaning(match["key"], project, config)
            if form is None:
                continue
            rest = line[match.end() :]
            if form == "own-address" and directive:
                form = "web-server"
            # Where a whole URL is expected, `posts.id` is a field and no host.
            whole = form == "sign-in-redirect" or (
                not config and bool(re.search(r"ur[il]$", match["key"], re.IGNORECASE))
            )
            opened = rest.strip().rstrip("\\") in ("", "[", "(", "{", "|", ">", "%w[", "[[")
            rows = _block(lines, index) if opened else [(index, rest)]
            for at, part in rows:
                values = _values(part, config)
                for value in values:
                    if opened and _local(value):
                        break
                    if (not whole or "://" in value) and (address := own_address(value)):
                        yield address, form, at + 1
                        if opened:
                            break
            break


def api_servers(path: str, text: str) -> Iterator[tuple[str, str, int]]:
    """The servers an OpenAPI or Swagger description of the repository names."""
    name = PurePosixPath(path)
    if not re.search(r"openapi|swagger", name.stem, re.IGNORECASE) or name.suffix not in (".json", ".yml", ".yaml"):
        return
    from renderers.compose_services import load_yaml_bounded

    try:
        document = json.loads(text) if name.suffix == ".json" else load_yaml_bounded(text)
    except (ValueError, yaml.YAMLError, RecursionError):
        return
    if not isinstance(document, dict) or not ("openapi" in document or "swagger" in document):
        return
    servers = document.get("servers")
    found = [row.get("url") for row in servers if isinstance(row, dict)] if isinstance(servers, list) else []
    if isinstance(document.get("host"), str):
        found.append(document["host"])
    for value in found:
        # A relative server has no host and a templated one no fixed host.
        if isinstance(value, str) and (address := own_address(value)):
            line = next((i for i, row in enumerate(text.splitlines(), 1) if value in row), 1)
            yield address, "api-description", line


# ---------------------------------------------------------------- deployment files
# Terraform resources that accept traffic from outside unless an attribute says otherwise.
_TF_ENTRY = {
    "aws_lb": "load-balancer",
    "aws_alb": "load-balancer",
    "aws_elb": "load-balancer",
    "aws_cloudfront_distribution": "cdn",
    "aws_apigatewayv2_api": "api-gateway",
    "aws_api_gateway_rest_api": "api-gateway",
    "aws_lambda_function_url": "function-url",
    "google_compute_global_forwarding_rule": "load-balancer",
    "google_api_gateway_gateway": "api-gateway",
    "azurerm_application_gateway": "load-balancer",
    "azurerm_cdn_frontdoor_endpoint": "cdn",
    "azurerm_api_management": "api-gateway",
}
_TF_DNS = re.compile(
    r"aws_route53_record|google_dns_record_set|azurerm_dns_(?:a|cname)_record|cloudflare(?:_dns)?_record"
)
_TF_NAME = re.compile(r"^\s*(?:name|domain_name|aliases|domain)\s*=\s*(.+)$", re.MULTILINE)
_TF_PUBLIC = re.compile(
    r"^\s*(?:associate_public_ip_address|assign_public_ip|publicly_accessible)\s*=\s*\"?true\"?\s*$", re.MULTILINE
)
_K8S = frozenset({"Service", "Ingress", "Route", "Gateway", "HTTPRoute", "VirtualService"})


def _row(form: str, path: str, line: int | None, address: str | None = None, detail: str = "") -> dict:
    return {
        "kind": DEPLOYMENT,
        "form": form,
        "address": address,
        "detail": detail,
        "path": path,
        "line": line or 1,
    }


def _ports(values) -> str:
    """Port numbers and ranges; a port only the environment sets is named as such."""
    shown = list(
        dict.fromkeys(str(v) if re.fullmatch(r"\d+(?:-\d+)?", str(v)) else "set at deployment" for v in values)
    )
    return f"port{'s' if len(shown) > 1 else ''} {', '.join(shown)}"


def _compose(root: Path) -> Iterator[dict]:
    from renderers.compose_services import parse_compose_file, primary_compose_file

    primary, _ = primary_compose_file(root)
    for service in parse_compose_file(primary, root) if primary else []:
        # Docker publishes on every interface unless the entry names an address.
        ports = [
            port.host for port in service.ports if port.host and not port.loopback_only and not _private(port.host_ip)
        ]
        if ports:
            yield _row("published-port", service.file, service.line, detail=f"{_ports(ports)}, service {service.name}")


def _private(host_ip: str) -> bool:
    try:
        address = ipaddress.ip_address(host_ip)
    except ValueError:
        return False
    return address.is_private and not address.is_unspecified


def _strings(value) -> list[str]:
    rows = value if isinstance(value, list) else [value]
    found = (row.get("host", row.get("hostname")) if isinstance(row, dict) else row for row in rows)
    return [row for row in found if isinstance(row, str)]


def _internal(metadata: dict) -> bool:
    """Whether an annotation keeps the load balancer in the private network, as the large clouds do it."""
    notes = metadata.get("annotations")
    return isinstance(notes, dict) and any(
        ("internal" in str(key).lower() and str(value).lower() not in ("false", "")) or str(value).lower() == "internal"
        for key, value in notes.items()
        if "load-balancer" in str(key).lower()
    )


def _kubernetes(root: Path) -> Iterator[dict]:
    from analyzers.deployment_inventory import _k8s_docs

    for path, document, line in _k8s_docs(root, kinds=_K8S):
        spec, kind = document.get("spec") or {}, document["kind"]
        name = str(document["metadata"].get("name") or "")
        if kind == "Service":
            if spec.get("type") in ("LoadBalancer", "NodePort") and not _internal(document["metadata"]):
                key = "port" if spec["type"] == "LoadBalancer" else "nodePort"
                ports = [p.get(key) for p in spec.get("ports") or [] if isinstance(p, dict)]
                form = "load-balancer" if spec["type"] == "LoadBalancer" else "node-port"
                yield _row(form, path, line, detail=f"{_ports(ports)}, service {name}" if ports else f"service {name}")
            continue
        hosts = _strings(spec.get("host")) + _strings(spec.get("hosts") or []) + _strings(spec.get("hostnames") or [])
        hosts += _strings(spec.get("rules") or []) if kind == "Ingress" else []
        for section in (spec.get("servers"), spec.get("listeners")):
            for row in section if isinstance(section, list) else []:
                if isinstance(row, dict):
                    hosts += _strings(row.get("hosts") or []) + _strings(row.get("hostname"))
        found = [address for host in hosts if (address := own_address(host))]
        for address in found:
            yield _row("ingress", path, line, address, f"{kind} {name}")
        if not found and kind in ("Ingress", "Route", "Gateway"):
            yield _row("ingress", path, line, detail=f"{kind} {name}, no fixed host name")


def _helm(root: Path) -> Iterator[dict]:
    from analyzers.deployment_inventory import _line_of, _read, _rel, _walk
    from renderers.compose_services import load_yaml_bounded

    for chart in _walk(root, lambda p: p.name == "Chart.yaml", max_files=16):
        path = chart.parent / "values.yaml"
        text = _read(path, root)
        try:
            values = load_yaml_bounded(text)
        except yaml.YAMLError:
            continue
        if not isinstance(values, dict):
            continue
        where = _rel(path, root)
        label = f"Helm chart {chart.parent.name}"
        ingress, service = values.get("ingress"), values.get("service")
        if isinstance(ingress, dict) and ingress.get("enabled") is True:
            hosts = _strings(ingress.get("hosts") or []) + _strings(ingress.get("host"))
            hosts += _strings(ingress.get("hostname"))
            found = [address for host in hosts if (address := own_address(host))]
            line = _line_of(text, r"^ingress:")
            for address in found:
                yield _row("ingress", where, line, address, label)
            if not found:
                yield _row("ingress", where, line, detail=f"{label}, no fixed host name")
        if isinstance(service, dict) and service.get("type") in ("LoadBalancer", "NodePort"):
            form = "load-balancer" if service["type"] == "LoadBalancer" else "node-port"
            yield _row(form, where, _line_of(text, r"^service:"), detail=label)


def _terraform(root: Path) -> Iterator[dict]:
    from analyzers.deployment_inventory import _attr, _tf_blocks, _tf_roots

    for files in _tf_roots(root).values():
        blocks, _ = _tf_blocks(root, files)
        for resource, (body, path, line) in blocks.items():
            kind, name = resource.split(".", 1)
            form = "dns-record" if _TF_DNS.fullmatch(kind) else _TF_ENTRY.get(kind)
            if form is None and _TF_PUBLIC.search(body):
                form = "public-address"
            if form is None:
                continue
            if form == "load-balancer" and _attr(body, "internal") not in ("", "false"):
                continue  # internal, or decided by a variable
            if form == "dns-record" and _attr(body, "type") not in ("", "A", "AAAA", "CNAME"):
                continue
            if form == "function-url" and _attr(body, "authorization_type") != "NONE":
                continue
            literals = [v for m in _TF_NAME.finditer(body) for v in re.findall(r'"([^"$]+)"', m[1])]
            found = list(dict.fromkeys(a for value in literals if (a := own_address(value))))
            if form == "public-address":
                found = []
            for address in found:
                yield _row(form, path, line, address, f"Terraform {resource}")
            if not found and form != "dns-record":
                yield _row(form, path, line, detail=f"Terraform {resource}")


def deployment(root: Path) -> list[dict]:
    """What the deployment files of one checkout declare as reachable from outside the host or cluster."""
    return [row for read in (_compose, _kubernetes, _helm, _terraform) for row in read(root)]


# ---------------------------------------------------------------- assembly
def _relevant(path: str) -> bool:
    from analyzers.scan_excludes import is_excluded

    name = PurePosixPath(path)
    suffix = name.suffix.lower()
    known = suffix in _CONFIG or suffix in _CODE or name.name.startswith(".env")
    # The files of a build pipeline name addresses of the platform and of registries, not of the application.
    pipeline = secret_check.PIPELINE.search(path) or name.parts[0] in (".github", ".gitlab", ".forgejo", ".gitea")
    return known and not (pipeline or secret_check.TEST_PATH.search(path) or is_excluded(path))


def _clean(text: str) -> str:
    return "".join(char for char in text if char.isprintable())[:MAX_TEXT]


def check_repository(repo, root: Path) -> dict:
    """The rows of one repository; ``root`` holds its masked copy for the readers of deployment files."""
    files, rows = 0, []
    project = frozenset(re.split(r"[^a-z0-9]+", repo.root.name.lower())) - {""}
    for path, text, _captured in secret_check.sources(repo):
        if text is None or len(text) > _MAX_FILE or not _relevant(path):
            continue
        files += 1
        for address, form, line in (*settings(path, text, project), *api_servers(path, text)):
            kind = DEPLOYMENT if form in ("web-server", "router-rule") else SETTING
            rows.append(_row(form, path, line, address) | {"kind": kind})
    rows += [row for row in deployment(root) if not secret_check.TEST_PATH.search(row["path"])]
    return {"files": files, "rows": rows}


def check(scope, names) -> dict:
    """The report block `meta.declared_addresses` of an assessment."""
    files, merged = 0, {}
    for repo in scope.repositories:
        with scope.scanner_snapshot(repo.repository_id) as root:
            result = check_repository(repo, root)
        files += result["files"]
        for row in result["rows"]:
            source = {"path": names.qualify(repo.repository_id, row["path"]), "line": row["line"]}
            address, detail = row["address"] and _clean(row["address"]), _clean(row["detail"])
            # One address of one kind is one row; an entry without an address is told apart by its description.
            key = (row["kind"], address) if address else (row["kind"], row["form"], detail)
            entry = merged.setdefault(
                key,
                {"kind": row["kind"], "form": row["form"], "address": address, "detail": detail, "sources": []},
            )
            if source not in entry["sources"]:
                entry["sources"].append(source)
    # A plain host name joins the full address of the same host.
    hosts = {(kind, urlsplit(key[0]).netloc): (kind, *key) for kind, *key in merged if key[0] and "://" in key[0]}
    for key in [key for key in merged if key[1] and "://" not in key[1] and key in hosts]:
        target = merged[hosts[key]]["sources"]
        target += [source for source in merged.pop(key)["sources"] if source not in target]
    for row in merged.values():
        # The file closest to the root is the likeliest place of the real deployment.
        row["sources"].sort(key=lambda s: (s["path"].count("/"), s["path"], s["line"]))
    rows = sorted(
        merged.values(),
        key=lambda r: (r["kind"] != DEPLOYMENT, r["address"] is None, r["sources"][0]["path"], r["sources"][0]["line"]),
    )
    for row in rows:
        row["sources_total"] = len(row["sources"])
        row["sources"] = row["sources"][:MAX_SOURCES]
    return {"files": files, "entries_total": len(rows), "entries": rows[:MAX_ROWS]}


def outcome(found: Mapping) -> tuple[str, str]:
    """The symbol and text of the start checks on the console."""
    named = sum(row["address"] is not None for row in found["entries"])
    other = found["entries_total"] - named
    if not found["entries_total"]:
        return "·", "none declared for the application in the source"
    parts = [f"{named} address{'' if named == 1 else 'es'}"] if named else []
    parts += [f"{other} entry point{'' if other == 1 else 's'} without a host name"] if other else []
    return "✓", f"{' and '.join(parts)} declared in the source"
