"""The dependency check of an assessment, its saved result and its report block (REQ-057).

It runs only on request. Its result never reaches a model role: findings and the report block join the model
after all model work is done.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath

from appsec_analyzer.artifacts import read_bounded
from appsec_analyzer.dependency_check import evaluate, scanner

SCHEMA_VERSION = 1
ARTIFACT = "dependency-check.json"
SBOM = "sbom.cdx.json"
MAX_LOCKFILE_BYTES = 32 * 1024 * 1024
MAX_UNCHECKED = 50
_MAX_SAVED = 64 * 1024 * 1024
NOT_REQUESTED = "skipped; add --sca to check dependencies for known vulnerabilities and malware"


def _files(scope, names) -> tuple[dict[str, bytes], dict[str, bytes], list[dict]]:
    """Lockfiles and all captured files under their report paths, and lockfiles that cannot be read."""
    from runtime.multi_repo_scope import ScopeError
    from runtime.multi_repo_scope import _read as read_source

    locks, captured, unread = {}, {}, []
    for repo in scope.repositories:
        rid = repo.repository_id
        captured.update({names.qualify(rid, path): data for path, data in repo.files.items()})
        for path, data in repo.files.items():
            if evaluate.is_lockfile(path) and evaluate.shipped(path):
                locks[names.qualify(rid, path)] = data
        # Lockfiles are often larger than the source files an assessment reads.
        for row in repo.exclusions:
            path = row["path"]
            if row["reason"] != "oversized" or not evaluate.is_lockfile(path) or not evaluate.shipped(path):
                continue
            try:
                locks[names.qualify(rid, path)] = read_source(repo.root, path, limit=MAX_LOCKFILE_BYTES)
            except ScopeError:
                unread.append({"path": names.qualify(rid, path), "reason": evaluate.TOO_LARGE})
    return locks, captured, unread


def _place(package: dict, captured: dict[str, bytes]) -> dict | None:
    """The line that names the package: in the lockfile, or for an uncaptured one in the manifest beside it."""
    lock = PurePosixPath(package["lockfile"])
    candidates = [lock, *(lock.parent / name for name in evaluate.MANIFESTS)]
    short = package["name"].rpartition(":")[2]
    for path in map(str, candidates):
        if (data := captured.get(path)) is None:
            continue
        lines = data.decode("utf-8", "replace").splitlines()
        found = [i for i, line in enumerate(lines, 1) if evaluate.names_package(line, short)]
        exact = next((i for i in found if package["version"] in "\n".join(lines[i - 1 : i + 2])), None)
        if exact or found or path == str(lock):
            return {"file": path, "line": exact or (found[0] if found else 1)}
    return None


def _failed(reason: str) -> dict:
    return {
        "schema_version": SCHEMA_VERSION,
        "checked_at": _now(),
        "outcome": "failed",
        "reason": reason,
        "scanner": None,
        "database": None,
        "lockfiles": [],
        "unchecked": [],
        "packages": 0,
        "malicious": [],
        "outdated": [],
        "counts": {},
    }


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def check(scope, names, say: Callable[[str, str], None]) -> tuple[dict, dict | None]:
    """The result of one check and the inventory of the packages it found."""
    locks, captured, unchecked = _files(scope, names)
    unchecked += [{"path": path, "reason": evaluate.NO_LOCKFILE} for path in evaluate.without_lockfile(captured, locks)]
    prepared, loose = evaluate.scan_input(locks)
    spec = scanner.release()
    document = {**_failed(""), "outcome": "completed", "reason": None}
    report: dict = {"results": []}
    if prepared:
        files = f"{len(locks)} dependency file{'' if len(locks) == 1 else 's'}"
        if scanner.has_saved_database():
            say("·", f"SCA running: comparing {files} with the updated OSV database")
        else:
            say("·", f"SCA running: comparing {files}; the first download of the OSV database can take minutes")
        report, updated, current = scanner.scan(prepared)
        document["scanner"] = {"name": spec["name"], "version": spec["version"]}
        document["database"] = {"updated_at": updated, "current": current}
        read = {evaluate.source_path(row["path"]) for row in report["results"]}
        failed = {evaluate.source_path(path) for path in prepared} - read
        unchecked += [{"path": path, "reason": evaluate.UNREAD} for path in sorted(failed)]
        for path, count in evaluate.unversioned(report).items():
            loose[path] = loose.get(path, 0) + count
    unchecked += [{"path": path, "reason": evaluate.NO_VERSION, "packages": loose[path]} for path in sorted(loose)]
    found = evaluate.evaluate(report)
    found["unsupported"] = evaluate.unsupported(
        report, locks, scanner.supported_products(), document["checked_at"][:10]
    )
    for package in (*found["malicious"], *found["outdated"]):
        if place := _place(package, captured):
            package["evidence"] = place
    label = ", ".join(sorted(names.prefix.values()))
    tools = [{"name": spec["name"], "version": spec["version"]}] if prepared else []
    inventory = evaluate.bill_of_materials(
        report, name=label, created=document["checked_at"], tool=tools, complete=not unchecked
    )
    document.update(
        lockfiles=sorted(locks),
        unchecked=unchecked[:MAX_UNCHECKED],
        unchecked_total=len(unchecked),
        packages=len(inventory["components"]),
        **found,
    )
    if not inventory["components"]:
        document.update(outcome="not_checked", reason="no dependency versions were found in the selected source")
        return document, None
    return document, inventory


def _reusable(directory: Path, fingerprint: str) -> dict | None:
    try:
        document = json.loads(read_bounded(directory / ARTIFACT, _MAX_SAVED))
    except (OSError, ValueError, RecursionError):
        return None
    if not isinstance(document, dict) or document.get("schema_version") != SCHEMA_VERSION:
        return None
    if document.get("source_sha256") != fingerprint or document.get("outcome") == "failed":
        return None
    if document["outcome"] == "completed" and not (directory / SBOM).is_file():
        return None
    return document


def run_phase(scope, names, directory: Path, *, resume: bool, say: Callable[[str, str], None]) -> dict:
    """Check once per run and keep a finished result for a resumed run."""
    from shared._atomic_io import atomic_write_json

    fingerprint = scope.inventory()["scope_sha256"]
    if resume and (saved := _reusable(directory, fingerprint)) is not None:
        say(*start_check(saved))
        return saved
    inventory, started = None, time.monotonic()
    try:
        document, inventory = check(scope, names, say)
    except scanner.ScanError as exc:
        document = _failed(str(exc))
    except Exception:  # noqa: BLE001 - a defect in the check must not stop the source analysis
        document = _failed("the check could not finish")
    document["source_sha256"] = fingerprint
    directory.mkdir(mode=0o700, exist_ok=True)
    (directory / SBOM).unlink(missing_ok=True)
    if inventory is not None:
        atomic_write_json(directory / SBOM, inventory)
    atomic_write_json(directory / ARTIFACT, document)
    say(*start_check(document, time.monotonic() - started))
    return document


def start_check(document: dict, seconds: float | None = None) -> tuple[str, str]:
    """The result as one start check: symbol and text; without ``seconds`` it comes from an earlier attempt."""
    if document["outcome"] == "failed":
        return "⚠", f"not checked: {document['reason']}"
    missing = document.get("unchecked_total", len(document["unchecked"]))
    gap = f"; {missing} file(s) not or only partly checked" if missing else ""
    if document["outcome"] == "not_checked":
        return "⚠" if missing else "·", f"not checked: {document['reason']}{gap}"
    counts = document["counts"]
    # Packages as in the finding, which counts a package with several versions once.
    malicious, outdated = (len({(r["ecosystem"], r["name"]) for r in document[k]}) for k in ("malicious", "outdated"))
    text = (
        f"SCA {f'done in {seconds:.0f}s' if seconds is not None else 'reused from the earlier attempt'}: "
        f"{document['packages']} package versions compared · {outdated or 'no'} "
        f"package{'' if outdated == 1 else 's'} to update · "
        + (f"{malicious} reported as malicious" if malicious else "no malware reported")
    )
    if not document["database"]["current"]:
        text += f"; database of {document['database']['updated_at'] or 'unknown date'}, no update possible"
    return ("⚠" if counts["malicious"] or missing or not document["database"]["current"] else "✓"), text + gap


def report_block(document: dict | None) -> dict | None:
    """The `meta.dependency_check` block of the model."""
    if document is None:
        return None
    return {key: value for key, value in document.items() if key not in ("schema_version", "source_sha256")}
