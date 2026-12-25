"""Choose the dependency files to check and reduce the scanner's matches to fixed fields (REQ-057)."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from pathlib import PurePosixPath

MAX_PACKAGES = 500
# File names that record package versions, by the manifest whose dependencies they cover. The scanner reads each.
_LOCKS = {
    "package.json": ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock"),
    "pyproject.toml": ("poetry.lock", "uv.lock", "pdm.lock", "pylock.toml"),
    "Pipfile": ("Pipfile.lock",),
    "composer.json": ("composer.lock",),
    "Gemfile": ("Gemfile.lock",),
    "gems.rb": ("gems.locked",),
    "Cargo.toml": ("Cargo.lock",),
    "build.gradle": ("gradle.lockfile", "buildscript-gradle.lockfile", "verification-metadata.xml"),
    "build.gradle.kts": ("gradle.lockfile", "buildscript-gradle.lockfile", "verification-metadata.xml"),
    "pubspec.yaml": ("pubspec.lock",),
    "mix.exs": ("mix.lock",),
}
_PROJECT_LOCKS = ("packages.lock.json", "packages.config")
LOCKFILES = frozenset(
    name
    for names in (*_LOCKS.values(), _PROJECT_LOCKS, ("go.mod", "pom.xml", "conan.lock", "renv.lock"))
    for name in names
)
MANIFESTS = (*_LOCKS, "pom.xml")
_DECLARES = {
    "pyproject.toml": re.compile(r"^\s*dependencies\s*=\s*\[\s*[\"'\n]|^\[tool\.poetry\.dependencies\]", re.M),
    "Pipfile": re.compile(r"^\[packages\]\s*\n\s*[\w\"]", re.M),
    "Gemfile": re.compile(r"^\s*gem\s", re.M),
    "gems.rb": re.compile(r"^\s*gem\s", re.M),
    "Cargo.toml": re.compile(r"^\[(?:workspace\.)?dependencies", re.M),
    "build.gradle": re.compile(r"\b(?:implementation|api|compile|runtimeOnly)\b[\s(]+['\"\w]"),
    "build.gradle.kts": re.compile(r"\b(?:implementation|api|compile|runtimeOnly)\s*\("),
    "pubspec.yaml": re.compile(r"^dependencies:", re.M),
    "mix.exs": re.compile(r"\bdeps\b"),
}
# Files of tests, samples and vendored code do not describe what the application itself installs.
_NOT_SHIPPED = re.compile(
    r"(?:^|/)(?:tests?|__tests__|spec|e2e|cypress|fixtures?|testdata|examples?|samples?|mocks?|node_modules|vendor)/",
    re.I,
)
_DEVELOPMENT_GROUPS = {"dev", "development", "dev-dependencies", "devdependencies", "test", "tests", "testing"}
_LABELS = {"CRITICAL": 9.0, "HIGH": 7.0, "MODERATE": 4.0, "MEDIUM": 4.0, "LOW": 0.1}
_ID = re.compile(r"[A-Z][A-Z0-9]*-[A-Za-z0-9-]{1,60}")
_NAME = re.compile(r"[A-Za-z0-9@_][A-Za-z0-9@._/:+~-]{0,199}")
_VERSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+~_:!-]{0,99}")
_CWE = re.compile(r"CWE-\d{1,5}")
_CVE = re.compile(r"CVE-\d{4}-\d{4,}")
_TITLE = 110
_REQUIREMENTS = re.compile(r"[\w.-]*requirements[\w.-]*\.(?:txt|lock)", re.I)
_PINNED = re.compile(
    r"([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*={2,3}\s*([A-Za-z0-9][\w.!+-]*)\s*(?:;.*|--hash.*|\\\\)?$"
)
_DEVELOPMENT_FILE = re.compile(r"(?:^|[-_./])(?:dev|develop|development|tests?|testing|lint|docs?)(?:[-_./]|$)", re.I)
# Appended to the path of a requirements file, whose pinned lines alone are scanned from a file of the usual name.
_PINS = ".pins/requirements.txt"
NO_LOCKFILE = "no lockfile"
TOO_LARGE = "too large"
NO_VERSION = "no exact version"
UNREAD = "not readable by the scanner"


def is_lockfile(path: str) -> bool:
    name = PurePosixPath(path).name
    if _REQUIREMENTS.fullmatch(name):
        return True
    if name == "verification-metadata.xml":
        return PurePosixPath(path).parent.name == "gradle"
    return name in LOCKFILES


def scan_input(files: Mapping[str, bytes]) -> tuple[dict[str, bytes], dict[str, int]]:
    """What the scanner reads, and per requirements file how many entries name no exact version.

    The scanner takes the lower bound of a range such as `requests>=2.0` for the installed version, which would
    report vulnerabilities of a version nobody uses. Only pinned entries reach it.
    """
    prepared: dict[str, bytes] = {}
    open_versions: dict[str, int] = {}
    for path, data in files.items():
        if not _REQUIREMENTS.fullmatch(PurePosixPath(path).name):
            prepared[path] = data
            continue
        pins, loose = [], 0
        for line in data.decode("utf-8", "replace").splitlines():
            line = re.sub(r"(?:^|\s)#.*", "", line).strip()
            if not line or line.startswith("-"):
                continue  # Options, hashes and includes; an included file is checked on its own.
            if found := _PINNED.fullmatch(line):
                pins.append(f"{found[1]}=={found[2]}")
            else:
                loose += 1
        if pins:
            prepared[path + _PINS] = ("\n".join(pins) + "\n").encode()
        if loose:
            open_versions[path] = loose
    return prepared, open_versions


def source_path(path: str) -> str:
    """The repository path of a scanned file."""
    return path.removesuffix(_PINS)


def _is_development(row: dict, path: str) -> bool:
    groups = {str(g).lower() for g in row.get("dependency_groups") or []}
    if groups:
        return groups <= _DEVELOPMENT_GROUPS
    return bool(_REQUIREMENTS.fullmatch(PurePosixPath(path).name) and _DEVELOPMENT_FILE.search(path))


def names_package(line: str, name: str) -> bool:
    """Whether a line of a dependency file names this package and not one whose name contains it."""
    return re.search(rf"(?<![\w@.-]){re.escape(name)}(?![\w-]|\.\w|/)", line, re.I) is not None


def shipped(path: str) -> bool:
    return not _NOT_SHIPPED.search(path)


def _declares_dependencies(name: str, data: bytes) -> bool:
    text = data.decode("utf-8", "replace")
    if name in ("package.json", "composer.json"):
        key = "dependencies" if name == "package.json" else "require"
        try:
            found = json.loads(text).get(key)
        except (ValueError, AttributeError, RecursionError):
            return False
        names = found if isinstance(found, dict) else {}
        # PHP itself and its extensions are no packages.
        return any(name == "package.json" or "/" in str(package) for package in names)
    if name.endswith((".csproj", ".fsproj", ".vbproj")):
        return "<PackageReference" in text
    return bool(_DECLARES[name].search(text))


def without_lockfile(files: Mapping[str, bytes], locks: Iterable[str]) -> list[str]:
    """Manifests that declare dependencies but whose versions no lockfile records, here or in a parent directory."""
    present = set(locks)
    missing = []
    for path, data in files.items():
        name = PurePosixPath(path).name
        project = name.endswith((".csproj", ".fsproj", ".vbproj"))
        if not (project or name in _LOCKS) or not shipped(path) or not _declares_dependencies(name, data):
            continue
        wanted = _PROJECT_LOCKS if project else _LOCKS[name]
        if name == "pyproject.toml" and any(
            _REQUIREMENTS.fullmatch(PurePosixPath(p).name) and PurePosixPath(p).parent in PurePosixPath(path).parents
            for p in present
        ):
            continue
        # A workspace keeps one lockfile above its packages; Gradle keeps one of its files in a subdirectory.
        folders = PurePosixPath(path).parents
        if not any(
            str(folder / part) in present for folder in folders for lock in wanted for part in (lock, f"gradle/{lock}")
        ):
            missing.append(path)
    return sorted(missing)


def _key(version: str) -> tuple:
    """An order for release numbers of all ecosystems; a pre-release sorts before its release."""
    release, _, rest = re.sub(r"^v(?=\d)", "", version.split("+", 1)[0]).partition("-")
    numbers = [int(part) for part in re.findall(r"\d+", release)]
    while numbers and numbers[-1] == 0:
        numbers.pop()
    early = bool(
        re.search(
            r"(?i)(?:^|[^a-z])(?:a|b|rc|alpha|beta|snapshot|dev|pre|m)\d*", rest or re.sub(r"^[\d.]+", "", release)
        )
    )
    return (numbers, not early)


def _fixed_version(package: dict, advisory: dict) -> str | None:
    """The version that ends the affected range the used version lies in."""
    used = _key(package["version"])
    for affected in advisory.get("affected") or []:
        named = affected.get("package") or {}
        if named.get("name", "").lower() != package["name"].lower():
            continue
        for span in affected.get("ranges") or []:
            if span.get("type") == "GIT":
                continue
            start = None
            for event in span.get("events") or []:
                if "introduced" in event:
                    start = event["introduced"]
                elif isinstance(end := event.get("fixed"), str) and start is not None:
                    if (start == "0" or _key(start) <= used) and used < _key(end) and _VERSION.fullmatch(end):
                        return end
                    start = None
    return None


def _score(group: dict, advisories: list[dict]) -> float:
    """The highest known CVSS score of one vulnerability, or the value of its advisory's rating without one."""
    try:
        score = float(group.get("max_severity") or 0)
    except ValueError:
        score = 0.0
    if score:
        return score
    labels = [str((row.get("database_specific") or {}).get("severity") or "").upper() for row in advisories]
    return max((_LABELS.get(label, 0.0) for label in labels), default=0.0)


def _cwes(advisories: list[dict]) -> list[str]:
    found = [c for row in advisories for c in (row.get("database_specific") or {}).get("cwe_ids") or []]
    return list(dict.fromkeys(c for c in found if isinstance(c, str) and _CWE.fullmatch(c)))[:3]


def _named(advisories: list[dict]) -> dict:
    """The names of one vulnerability: its CVE, or the advisory's ID without one, the OSV entry, and a short title."""
    ids = [str(row["id"]) for row in advisories]
    known = [*ids, *(str(alias) for row in advisories for alias in row.get("aliases") or [])]
    title = next((" ".join(str(row["summary"]).split()) for row in advisories if row.get("summary")), "")
    if len(title) > _TITLE:
        title = title[:_TITLE].rsplit(" ", 1)[0].rstrip(",;:") + " …"
    return {
        "id": next((name for name in known if _CVE.fullmatch(name)), ids[0]),
        "osv_id": ids[0],
        **({"title": title} if title else {}),
    }


def _published(advisories: list[dict]) -> str | None:
    """The day the vulnerability became public, as its earliest advisory names it."""
    days = [str(row.get("published") or "")[:10] for row in advisories]
    return min((day for day in days if re.fullmatch(r"\d{4}-\d\d-\d\d", day)), default=None)


def _package(row: dict, path: str) -> dict | None:
    named = row.get("package") or {}
    values = {key: str(named.get(key) or "") for key in ("name", "version", "ecosystem")}
    if not _NAME.fullmatch(values["name"]) or not _VERSION.fullmatch(values["version"]):
        return None
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9 .:-]{0,39}", values["ecosystem"]):
        return None
    return {**values, "lockfile": source_path(path)}


def evaluate(report: dict) -> dict:
    """Malicious packages, packages to update, and how many vulnerabilities stay out of the finding."""
    malicious: dict[tuple, dict] = {}
    outdated: dict[tuple, dict] = {}
    counts = {"vulnerabilities": 0, "development": 0, "below_high": 0, "without_update": 0}
    for result in report.get("results") or []:
        for row in result["packages"]:
            package = _package(row, result["path"])
            if package is None:
                continue
            identity = (package["ecosystem"], package["name"], package["version"])
            development = _is_development(row, package["lockfile"])
            by_id = {a.get("id"): a for a in row.get("vulnerabilities") or [] if not a.get("withdrawn")}
            worst, targets, cwes, ids, public, named = 0.0, [], [], [], [], {}
            reported = []
            for group in row.get("groups") or []:
                members = [i for i in group.get("ids") or [] if i in by_id and _ID.fullmatch(str(i))]
                if not members:
                    continue
                if malware := [i for i in members if i.startswith("MAL-")]:
                    reported += malware
                    continue
                advisories = [by_id[i] for i in members]
                counts["vulnerabilities"] += 1
                if development:
                    counts["development"] += 1
                    continue
                if (score := _score(group, advisories)) < _LABELS["HIGH"]:
                    counts["below_high"] += 1
                    continue
                fixed = next(filter(None, (_fixed_version(package, a) for a in advisories)), None)
                if fixed is None:
                    counts["without_update"] += 1
                    continue
                if score > worst:
                    worst, cwes, named = score, _cwes(advisories), _named(advisories)
                targets.append(fixed)
                ids += members[:1]
                public += filter(None, [_published(advisories)])
            if reported:
                # Its other advisories describe the same malicious release or do not matter next to it.
                entry = malicious.setdefault(identity, {**package, "reports": []})
                entry["reports"] = list(dict.fromkeys([*entry["reports"], *reported]))[:5]
            elif targets:
                outdated.setdefault(
                    identity,
                    {
                        **package,
                        "severity": "Critical" if worst >= _LABELS["CRITICAL"] else "High",
                        "score": worst,
                        "fixed_version": max(targets, key=_key),
                        "vulnerabilities": len(targets),
                        "advisories": ids[:5],
                        "cwes": cwes,
                        "worst": named,
                        **({"public_since": min(public)} if public else {}),
                    },
                )
    # Critical first, and among equals the vulnerability that has been public longest: it is the easiest to exploit.
    ordered = sorted(
        outdated.values(),
        key=lambda p: (
            p["severity"] != "Critical",
            p.get("public_since", "9999"),
            -p["score"],
            p["name"],
            p["version"],
        ),
    )
    return {
        "malicious": sorted(malicious.values(), key=lambda p: (p["name"], p["version"]))[:MAX_PACKAGES],
        "outdated": ordered[:MAX_PACKAGES],
        "counts": {**counts, "malicious": len(malicious), "outdated": len(ordered)},
    }


def _deprecated(files: Mapping[str, bytes]) -> set[tuple[str, str, str]]:
    """The production packages a project names itself that npm marked as deprecated when the lockfile was written."""
    found = set()
    for path, data in files.items():
        if PurePosixPath(path).name != "package-lock.json":
            continue
        try:
            entries = json.loads(data).get("packages")
        except (ValueError, AttributeError, RecursionError):
            continue
        entries = {k: v for k, v in entries.items() if isinstance(v, dict)} if isinstance(entries, dict) else {}
        for folder, project in entries.items():
            if "node_modules/" in folder or not isinstance(project.get("dependencies"), dict):
                continue
            for name in project["dependencies"]:
                # A workspace keeps its own copy only when its version differs from the shared one.
                entry = entries.get(f"{folder}/node_modules/{name}") or entries.get(f"node_modules/{name}") or {}
                if entry.get("deprecated"):
                    found.add((path, str(entry.get("name") or name), str(entry.get("version"))))
    return found


def unsupported(report: dict, files: Mapping[str, bytes], products: list[dict], today: str) -> list[dict]:
    """Production packages whose release line is out of support, and direct ones their maintainers deprecated."""
    lines = {package.lower(): product for product in products for package in product["packages"]}
    deprecated = _deprecated(files)
    found: dict[tuple, dict] = {}
    for result in report.get("results") or []:
        for row in result["packages"]:
            package = _package(row, result["path"])
            if package is None or _is_development(row, package["lockfile"]):
                continue
            product = lines.get(f"{package['ecosystem']}/{package['name']}".lower())
            ended = _support_end(product["ended"], package["version"]) if product else None
            if ended is True or (ended and str(ended) <= today):
                state = {"status": "end_of_life", **({} if ended is True else {"since": str(ended)})}
                key = (product["name"], package["version"])
            elif (package["lockfile"], package["name"], package["version"]) in deprecated:
                state = {"status": "deprecated"}
                key = (package["ecosystem"], package["name"], package["version"])
            else:
                continue
            found.setdefault(key, {**package, **state})
    # The end of support that is longest ago first; deprecated packages carry no date and come last.
    ordered = sorted(
        found.values(), key=lambda p: (p["status"] != "end_of_life", p.get("since", ""), p["name"], p["version"])
    )
    return ordered[:MAX_PACKAGES]


def _support_end(ended: Mapping[str, object], version: str) -> object:
    """The end of support of the longest release line the version belongs to; None without such a line."""
    parts = re.sub(r"^v(?=\d)", "", version).split(".")
    lines = (".".join(parts[:length]) for length in range(len(parts), 0, -1))
    return next((ended[line] for line in lines if line in ended), None)


def unversioned(report: dict) -> dict[str, int]:
    """Per file, how many dependencies it names without a version, such as a Maven version from a parent POM."""
    found: dict[str, int] = {}
    for result in report.get("results") or []:
        count = sum(1 for row in result["packages"] if not (row.get("package") or {}).get("version"))
        if count:
            found[source_path(result["path"])] = count
    return found


def bill_of_materials(report: dict, *, name: str, created: str, tool: list[dict], complete: bool) -> dict:
    """The CycloneDX inventory of every package version found, with its known vulnerabilities by ID.

    It is built here because the scanner's own export names the private copy of the source as location.
    """
    components: dict[tuple, dict] = {}
    places: dict[tuple, set[str]] = {}
    production: set[tuple] = set()
    known: dict[str, dict] = {}
    for result in report.get("results") or []:
        for row in result["packages"]:
            package = _package(row, result["path"])
            if package is None:
                continue
            identity = (package["ecosystem"], package["name"], package["version"])
            purl = str((row.get("package") or {}).get("purl") or "").partition("?")[0]
            reference = purl if purl.startswith("pkg:") and len(purl) <= 400 else "/".join(identity)
            component = {
                "type": "library",
                "bom-ref": reference,
                "name": package["name"],
                "version": package["version"],
            }
            if purl == reference:
                component["purl"] = purl
            components.setdefault(identity, component)
            places.setdefault(identity, set()).add(package["lockfile"])
            if not _is_development(row, package["lockfile"]):
                production.add(identity)
            for advisory in row.get("vulnerabilities") or []:
                key = str(advisory.get("id"))
                if advisory.get("withdrawn") or not _ID.fullmatch(key):
                    continue
                entry = known.setdefault(
                    key,
                    {
                        "id": key,
                        "source": {"name": "OSV", "url": f"https://osv.dev/vulnerability/{key}"},
                        "affects": [],
                    },
                )
                if {"ref": reference} not in entry["affects"]:
                    entry["affects"].append({"ref": reference})
    rows = []
    for identity in sorted(components):
        rows.append(
            {
                **components[identity],
                # CycloneDX: a component that is not part of the running application, such as a build or test tool.
                "scope": "required" if identity in production else "excluded",
                "evidence": {"occurrences": [{"location": place} for place in sorted(places[identity])]},
            }
        )
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "timestamp": created,
            "tools": {"components": [{"type": "application", **row} for row in tool]},
            "component": {"type": "application", "bom-ref": "assessed-source", "name": name},
        },
        "components": rows,
        "vulnerabilities": [known[key] for key in sorted(known)],
        "compositions": [{"aggregate": "unknown" if complete else "incomplete", "assemblies": ["assessed-source"]}],
    }
