#!/usr/bin/env python3
"""Technology overview of a repository for the security score (REQ-036).

Names the frontend and backend frameworks, databases and security libraries the
repository declares in its dependency manifests, its application languages and
its deployment and CI files, and says how far the score's scanners read them.

This is a declaration, not proof of use: only names from the ``stack`` section
of ``data/deployment-technology.yaml`` appear, and versions are the declared
ones. Nothing here is a finding and nothing changes a score.

Repository content is untrusted. Files are read in one pass bounded in count and
size, symlinks are not followed, nothing is executed, and malformed manifests
count as empty. Tests, fixtures, examples, documentation and vendored code are
left out, as are development-only and test-only backend dependencies.
"""

from __future__ import annotations

import json
import re
import tomllib
from collections import Counter, defaultdict
from fnmatch import fnmatchcase
from functools import cache
from pathlib import Path
from typing import Any, NamedTuple

from shared._lib_manifest import is_manifest_path, parse_manifest

from analyzers import deployment_inventory, repo_profile
from analyzers.serving_units import is_runtime_path

MAX_MANIFESTS = 200
MAX_MANIFEST_BYTES = 512 * 1024
# Mirror maxItems / maxLength in schemas/security-score.schema.yaml.
MAX_COMPONENTS = 100
MAX_LANGUAGES = 30
MAX_SECURITY_LIBRARIES = 40
NAME_MAX = 120

_LANGUAGE_ALIASES = {"JavaScript (JSX)": "JavaScript", "TypeScript (TSX)": "TypeScript"}
# A component's language comes from the languages its package ecosystem builds, so that scripts served by a Java
# application do not name its backend.
_ECOSYSTEM_LANGUAGES = {
    "npm": ("JavaScript", "TypeScript"),
    "pip": ("Python",),
    "maven": ("Java", "Kotlin", "Scala", "Groovy"),
    "go": ("Go",),
    "composer": ("PHP",),
    "gem": ("Ruby",),
    "nuget": ("C#",),
    "cargo": ("Rust",),
}
# Bundled third-party code outside a vendor directory; it says nothing about the repository's own language.
_BUNDLED_RE = re.compile(r"[.-]min\.(?:js|mjs)$|\.bundle\.js$")
_REQUIREMENTS_RE = re.compile(r"^requirements[\w.-]*\.txt$")
_DEV_REQUIREMENTS_RE = re.compile(r"dev|test|lint|doc", re.I)
_CI_FILES = {
    ".gitlab-ci.yml": "GitLab CI",
    "Jenkinsfile": "Jenkins",
    ".circleci/config.yml": "CircleCI",
    "azure-pipelines.yml": "Azure Pipelines",
    "bitbucket-pipelines.yml": "Bitbucket Pipelines",
    ".travis.yml": "Travis CI",
}


class Package(NamedTuple):
    ecosystem: str
    name: str
    version: str | None
    development: bool = False


class Manifest(NamedTuple):
    directory: str
    packages: list[Package]
    runtime: str | None = None
    # A Spring Boot version declared for this directory and the modules below it.
    boot_version: str | None = None


@cache
def vocabulary() -> dict[str, Any]:
    return deployment_inventory._vocab()["stack"]


@cache
def _security_pattern() -> re.Pattern[str]:
    roles = deployment_inventory._vocab()["roles"]
    patterns = [p for role in vocabulary()["security_roles"] for p in roles[role]["patterns"]]
    return re.compile("|".join(f"(?:{p})" for p in patterns + vocabulary()["security_packages"]), re.I)


def major_version(declared: object, *, minor: bool = False) -> str | None:
    """The declared major version, ``major.minor`` for 0.x or on request, ``N+`` for an open lower bound."""
    text = str(declared or "").strip().strip("\"'")
    m = re.match(r"(>=|>|\^|~>|~=|~|===?|v)?\s*v?(\d{1,4})(?:\.(\d{1,4}))?", text)
    if not m or re.match(r"\d+[^\d.\s,<>|+*xX-]", text):
        return None
    operator, major, second = m.groups()
    number = f"{major}.{second}" if second is not None and (minor or major == "0") else major
    return number + ("+" if operator in (">=", ">") and "<" not in text else "")


# ================================================================ manifests
def _read(root: Path, rel: str) -> str:
    path = root / rel
    try:
        if path.is_symlink() or path.stat().st_size > MAX_MANIFEST_BYTES:
            return ""
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def _mapping(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _runtime(label: str, version: str | None) -> str | None:
    return f"{label} {version}" if version else None


def _npm(text: str, directory: str) -> Manifest:
    data = _mapping(json.loads(text))
    used = {**_mapping(data.get("optionalDependencies")), **_mapping(data.get("dependencies"))}
    development = {**_mapping(data.get("peerDependencies")), **_mapping(data.get("devDependencies"))}
    packages = [Package("npm", str(name), str(version)) for name, version in used.items()]
    packages += [Package("npm", str(n), str(v), True) for n, v in development.items() if n not in used]
    node = major_version(_mapping(data.get("engines")).get("node"))
    return Manifest(directory, packages, _runtime("Node.js", node))


_REQUIREMENT_RE = re.compile(r"\s*([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*\(?\s*([^;)]*)")


def _requirement(text: object, *, development: bool = False) -> Package | None:
    m = _REQUIREMENT_RE.match(str(text))
    return Package("pip", m.group(1), m.group(2).strip() or None, development) if m else None


def _pyproject(text: str, directory: str) -> Manifest:
    data = tomllib.loads(text)
    project = _mapping(data.get("project"))
    declared = project.get("dependencies")
    packages = [p for item in (declared if isinstance(declared, list) else []) if (p := _requirement(item))]
    poetry = _mapping(_mapping(_mapping(data.get("tool")).get("poetry")).get("dependencies"))
    for name, spec in poetry.items():
        if name.lower() != "python":
            packages.append(Package("pip", name, str(spec.get("version") if isinstance(spec, dict) else spec)))
    python = major_version(project.get("requires-python") or poetry.get("python"), minor=True)
    return Manifest(directory, packages, _runtime("Python", python))


def _xml_value(text: str, tag: str) -> str | None:
    m = re.search(rf"<{re.escape(tag)}>\s*([^<]{{1,200}}?)\s*</", text)
    return m.group(1) if m else None


def _pom(text: str, directory: str) -> Manifest:
    # Linear on purpose: a lazy pattern over many unclosed comments is quadratic.
    head, *comments = text.split("<!--")
    text = head + "".join(part.partition("-->")[2] for part in comments)

    def resolved(value: str | None) -> str | None:
        m = re.fullmatch(r"\$\{([\w.-]{1,100})\}", value or "")
        return _xml_value(text, m.group(1)) if m else value

    # Managed dependencies fix versions for other modules; they do not declare use.
    start = text.find("<dependencyManagement>")
    end = text.find("</dependencyManagement>", start) if start >= 0 else -1
    used = text[:start] + text[end:] if end > start >= 0 else text
    packages = []
    for chunk in used.split("<dependency>")[1:]:
        chunk = chunk.split("</dependency>", 1)[0]
        group, artifact = _xml_value(chunk, "groupId"), _xml_value(chunk, "artifactId")
        if group and artifact:
            version = resolved(_xml_value(chunk, "version"))
            packages.append(Package("maven", f"{group}:{artifact}", version, _xml_value(chunk, "scope") == "test"))
    boot = re.search(
        r"<artifactId>\s*spring-boot-(?:starter-parent|dependencies)\s*</artifactId>\s*<version>([^<]{1,100})<", text
    )
    java = next(
        (v for tag in ("java.version", "maven.compiler.release", "release") if (v := resolved(_xml_value(text, tag)))),
        None,
    )
    java_version = major_version((java or "").removeprefix("1."))
    return Manifest(
        directory, packages, _runtime("Java", java_version), resolved(boot.group(1).strip()) if boot else None
    )


def _gradle(text: str, directory: str, declared: list[Package]) -> Manifest:
    boot = re.search(r"org\.springframework\.boot['\"]\s*\)?\s*version\s*\(?\s*['\"]([\w.-]{1,40})['\"]", text)
    java = re.search(
        r"JavaLanguageVersion\.of\(\s*(\d{1,2})|sourceCompatibility\s*=\s*['\"]?(?:JavaVersion\.VERSION_)?(?:1[._])?(\d{1,2})",
        text,
    )
    version = (java.group(1) or java.group(2)) if java else None
    return Manifest(directory, declared, _runtime("Java", version), boot.group(1) if boot else None)


def _project_file(text: str, directory: str, declared: list[Package]) -> Manifest:
    m = re.search(r"<TargetFrameworks?>\s*(?:net|netcoreapp)(\d{1,2})\.\d", text)
    version = m.group(1) if m else None
    # The web SDK brings ASP.NET Core in without a package reference.
    if re.search(r"<Project\s[^>]{0,200}Sdk=\"Microsoft\.NET\.Sdk\.Web\"", text):
        declared = [*declared, Package("nuget", "Microsoft.AspNetCore.App", version)]
    return Manifest(directory, declared, _runtime(".NET", version))


def read_manifest(root: Path, rel: str) -> Manifest | None:
    """Declared packages and runtime of one manifest; ``None`` when it is unreadable or malformed."""
    path = root / rel
    directory = path.relative_to(root).parent.as_posix()
    text = _read(root, rel)
    if not text:
        return None
    try:
        if path.name == "package.json":
            return _npm(text, directory)
        if path.name == "pyproject.toml":
            return _pyproject(text, directory)
        if path.name == "pom.xml":
            return _pom(text, directory)
        if _REQUIREMENTS_RE.match(path.name):
            development = bool(_DEV_REQUIREMENTS_RE.search(path.name.removeprefix("requirements")))
            lines = (line.split("#", 1)[0].strip() for line in text.splitlines())
            wanted = (line for line in lines if line and not line.startswith("-"))
            return Manifest(directory, [p for line in wanted if (p := _requirement(line, development=development))])
        lines = text.splitlines()
        declared = [
            Package(d.ecosystem, d.package, d.version, lines[d.line - 1].strip().lower().startswith("test"))
            for d in parse_manifest(path, root)
        ]
        if path.name.startswith("build.gradle"):
            return _gradle(text, directory, declared)
        if path.suffix == ".csproj":
            return _project_file(text, directory, declared)
        if path.name == "go.mod":
            m = re.search(r"^go\s+(\d+\.\d+)", text, re.M)
            return Manifest(directory, declared, _runtime("Go", m.group(1) if m else None))
        if path.name == "composer.json":
            data = _mapping(json.loads(text))
            development = _mapping(data.get("require-dev"))
            declared = [p._replace(development=p.name in development) for p in declared]
            php = major_version(_mapping(data.get("require")).get("php"), minor=True)
            return Manifest(directory, declared, _runtime("PHP", php))
        if path.name == "Cargo.toml":
            versions = _mapping(tomllib.loads(text).get("dependencies"))
            return Manifest(
                directory,
                [
                    Package("cargo", name, str(spec.get("version") if isinstance(spec, dict) else spec))
                    for name, spec in versions.items()
                ],
            )
        return Manifest(directory, declared)
    except (ValueError, RecursionError, IndexError):  # JSONDecodeError and TOMLDecodeError are ValueErrors
        return None


# ================================================================ overview
def _matches(technology: dict, package: Package) -> bool:
    # Development dependencies count for the frontend only: bundled UI frameworks are often declared there.
    if package.development and technology["side"] in ("backend", "data"):
        return False
    patterns = technology["packages"].get(package.ecosystem, ())
    return any(fnmatchcase(package.name.lower(), pattern.lower()) for pattern in patterns)


def _nearest(directory: str, candidates) -> str | None:
    """The deepest candidate directory that is ``directory`` or one of its parents."""
    parents = [c for c in candidates if c == "." or directory == c or directory.startswith(c + "/")]
    return max(parents, key=lambda c: 0 if c == "." else len(c), default=None)


def _languages(files: list[str]) -> tuple[list[dict], dict[str, str]]:
    """Application languages with their share of the application source files, and the language of each file."""
    known = vocabulary()["languages"]
    by_file = {}
    for rel in files:
        language = repo_profile.classify(rel)[0]
        language = _LANGUAGE_ALIASES.get(language, language)
        if language in known and not _BUNDLED_RE.search(rel):
            by_file[rel] = language
    # Files, not bytes: one large bundled script must not outweigh the sources around it.
    counts = Counter(by_file.values())
    rows = [
        {"name": name, "share": round(100.0 * count / len(by_file), 1), "files": count, **known[name]}
        for name, count in sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    ]
    return rows[:MAX_LANGUAGES], by_file


def _deployment(root: Path, files: list[str]) -> list[str]:
    names = {rel.rsplit("/", 1)[-1] for rel in files}
    found = []
    if any(deployment_inventory._DOCKERFILE_RE.match(name) for name in names):
        found.append("Dockerfile")
    if names & set(deployment_inventory._COMPOSE_NAMES):
        found.append("Docker Compose")
    if deployment_inventory._k8s_docs(root.resolve()):
        found.append("Kubernetes")
    if "Chart.yaml" in names:
        found.append("Helm")
    if any(name.endswith(".tf") for name in names):
        found.append("Terraform")
    if any(re.fullmatch(r"\.github/workflows/[^/]+\.ya?ml", rel) for rel in files):
        found.append("GitHub Actions")
    return found + [label for rel, label in _CI_FILES.items() if rel in files]


def _dockerfile_runtime(root: Path, directory: str) -> str | None:
    text = _read(root, "Dockerfile" if directory == "." else f"{directory}/Dockerfile")
    images = re.findall(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", text, re.M | re.I)
    return deployment_inventory.runtime_label(images[::-1]) or None


def _technology(definition: dict, version: str | None, side: str) -> dict[str, Any]:
    row: dict[str, Any] = {"name": definition["name"], "version": version}
    if side == "backend":
        read = "routes" in definition
        row["coverage"] = definition.get("coverage") or ("covered" if read else "partial")
        if row["coverage"] == "partial":
            row["limit"] = definition.get("limit") or "routes are not read"
    return row


def detect(root: Path, routes: list[dict] | None = None) -> dict[str, Any]:
    """The technology overview of ``root``. ``routes`` are the route inventory's, ``None`` when it did not complete."""
    paths = [
        rel for rel, _ in repo_profile.scan_tree(root)[0] if is_runtime_path(rel) and not repo_profile.is_vendored(rel)
    ]
    languages, by_file = _languages(paths)

    selected = [r for r in paths if is_manifest_path(Path(r)) or _REQUIREMENTS_RE.match(r.rsplit("/", 1)[-1])]
    selected.sort(key=lambda rel: (rel.count("/"), rel))
    manifests = [m for rel in selected[:MAX_MANIFESTS] if (m := read_manifest(root, rel))]
    boot_versions = {m.directory: m.boot_version for m in manifests if m.boot_version}
    directories = {m.directory for m in manifests}

    language_files: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
    for rel, language in by_file.items():
        owner = _nearest(Path(rel).parent.as_posix(), directories)
        if owner is not None:
            language_files[owner][language] += 1

    databases: set[str] = set()
    libraries: set[str] = set()
    components: dict[tuple[str, str], dict[str, Any]] = {}
    definitions: dict[tuple[str, str], dict[str, dict]] = defaultdict(dict)
    ecosystems: dict[tuple[str, str], set[str]] = defaultdict(set)
    for manifest in manifests:
        for package in manifest.packages:
            if not package.development and _security_pattern().fullmatch(package.name):
                name = package.name.split(":")[-1] if package.ecosystem == "maven" else package.name
                libraries.add(name[:NAME_MAX])
        for definition in vocabulary()["technologies"]:
            package = next((p for p in manifest.packages if _matches(definition, p)), None)
            if package is None:
                continue
            if definition["side"] == "data":
                databases.add(definition["name"])
                continue
            version = package.version
            if definition["name"] == "Spring Boot" and not version:
                parent = _nearest(manifest.directory, boot_versions)
                version = boot_versions[parent] if parent is not None else None
            sides = ("frontend", "backend") if definition["side"] == "fullstack" else (definition["side"],)
            for side in sides:
                key = (side, manifest.directory)
                if definition["name"] in definitions[key]:
                    continue
                definitions[key][definition["name"]] = definition
                ecosystems[key].add(package.ecosystem)
                component = components.setdefault(key, {"side": side, "directory": key[1], "technologies": []})
                component["technologies"].append(_technology(definition, major_version(version), side))

    for (side, directory), component in components.items():
        built = {name for ecosystem in ecosystems[side, directory] for name in _ECOSYSTEM_LANGUAGES[ecosystem]}
        found = {name: count for name, count in language_files[directory].items() if name in built}
        if found:
            component["language"] = min(found, key=lambda name: (-found[name], name))
        if side == "backend":
            runtime = next((m.runtime for m in manifests if m.directory == directory and m.runtime), None)
            runtime = runtime or _dockerfile_runtime(root, directory)
            if runtime:
                component["runtime"] = runtime

    if routes is not None:
        _count_routes(routes, components, definitions)
    rows = sorted(components.values(), key=lambda c: (c["side"] != "frontend", c["directory"] != ".", c["directory"]))
    return {
        "languages": languages,
        "components": rows[:MAX_COMPONENTS],
        "databases": sorted(databases),
        "security_libraries": sorted(libraries, key=str.lower)[:MAX_SECURITY_LIBRARIES],
        "deployment": _deployment(root, paths),
    }


def _count_routes(routes: list[dict], components: dict, definitions: dict) -> None:
    """Attribute each route to the nearest component that declares its framework; other routes are not counted."""
    owners: dict[str, dict[str, dict]] = defaultdict(dict)
    for (side, directory), component in components.items():
        for row in component["technologies"] if side == "backend" else ():
            names = definitions[side, directory][row["name"]].get("routes") or []
            # Two technologies can share one route reader; the first one listed keeps the count.
            for framework in [names] if isinstance(names, str) else names:
                if directory not in owners[framework]:
                    row["routes"] = 0
                    owners[framework][directory] = row
    for route in routes:
        candidates = owners.get(str(route.get("framework")), {})
        owner = _nearest(Path(str(route.get("handler_file") or "")).parent.as_posix(), candidates)
        if owner is None and len(candidates) == 1:
            owner = next(iter(candidates))
        if owner is not None:
            candidates[owner]["routes"] += 1
    for candidates in owners.values():
        # A technology with two route readers has its count from either of them.
        if not any(row["routes"] for row in candidates.values()):
            for row in candidates.values():
                row.update(coverage="partial", limit="no routes were found")
