"""Execute the existing scanner set on an admitted snapshot for either workflow."""

from __future__ import annotations

import hashlib
import json
import tempfile
from pathlib import Path

from appsec_analyzer import resource_root
from appsec_analyzer.engine import initialize
from appsec_analyzer.scanners.execution import call_in_process as _scanner_call

initialize()
from analyzers import (
    architecture_coverage_checks,
    authz_confirm,
    config_iac_scanner,
    database_privilege_separation,
    mass_assignment_scanner,
    source_auth_scanner,
)
from analyzers.route_inventory import build_inventory
from jsonschema import Draft202012Validator
from runtime.assessment_diagnostics import ScannerFailure
from shared._atomic_io import atomic_write_json
from validators.validate_intermediate import validate_config_scan_findings

COVERAGE_SCHEMA = resource_root() / "schemas" / "architecture-coverage.schema.json"
# All three scanners write the source-auth sidecar shape single-repository
# merging ingests; authz_confirm reads the route inventory first.
SIDECARS = (".source-auth-findings.json", ".authz-confirm-findings.json", ".mass-assignment-findings.json")


def _run_scanners(root: Path, output: Path) -> None:
    atomic_write_json(output / ".route-inventory.json", build_inventory(root))
    argv = ["--repo-root", str(root), "--output-dir", str(output)]
    for name, scanner, flags in (
        ("source-auth", source_auth_scanner, ["--quiet"]),
        ("authz-confirm", authz_confirm, []),
        ("mass-assignment", mass_assignment_scanner, ["--quiet"]),
    ):
        _scanner_call(name, lambda: scanner.main([*argv, *flags]))


def config_scan(root: Path, depth: str) -> dict | None:
    """Run the config/IaC catalog on one snapshot; None without an IaC surface.

    The single-repository pipeline gates the catalog on the same surface
    check, so a repository without IaC files reports no catalog absences.
    """
    # Imported here: the controller imports this module lazily as well.
    from analyzers.iac_surface import has_iac_surface

    if not has_iac_surface(root):
        return None
    with tempfile.TemporaryDirectory(prefix="appsec-config-") as directory:
        path = Path(directory) / ".config-scan-findings.json"
        _scanner_call(
            "config-iac",
            lambda: config_iac_scanner.main(
                ["--repo-root", str(root), "--output", str(path), "--assessment-depth", depth]
            ),
        )
        if not path.is_file():
            raise ScannerFailure("config-iac", "missing_sidecar")
        document = json.loads(path.read_text(encoding="utf-8"))
    # The deterministic producer emits canonical values, so the legacy
    # normalize_config_scan pass has nothing to repair here.
    valid, _ = validate_config_scan_findings(document)
    if not valid or "parse_error" in document:
        raise ValueError("The config/IaC scanner wrote an invalid sidecar")
    return document


def architecture_scan(root: Path, output: Path, depth: str) -> dict:
    """Run the architecture coverage on one snapshot whose route inventory ``output`` holds.

    At thorough depth the database privilege separation runs first; the
    coverage reads its sidecar only at that depth.
    """
    argv = ["--repo-root", str(root), "--output-dir", str(output), "--assessment-depth", depth]
    if depth == "thorough":
        _scanner_call("database-privilege-separation", lambda: database_privilege_separation._main(argv))
    _scanner_call("architecture-coverage", lambda: architecture_coverage_checks._main(argv))
    path = output / ".architecture-coverage.json"
    if not path.is_file():
        raise ScannerFailure("architecture-coverage", "missing_sidecar")
    document = json.loads(path.read_text(encoding="utf-8"))
    if not Draft202012Validator(json.loads(COVERAGE_SCHEMA.read_text(encoding="utf-8"))).is_valid(document):
        raise ValueError("The architecture coverage wrote an invalid sidecar")
    return document


# Where a resumable run keeps scanner results, and the plugin fingerprint they are valid for.
_cache: dict = {"directory": None, "runtime_sha256": None}


def use_scanner_cache(directory: Path | None, runtime_sha256: str | None = None) -> None:
    """Keep scanner results of frozen snapshots in ``directory`` until called again with None.

    A result is reused only for the same source files, depth and plugin fingerprint, so a changed
    source or scanner never returns an older answer. The directory must be private to the run:
    never one inside the analyzed checkout, whose files a repository controls.
    """
    _cache.update(directory=directory, runtime_sha256=runtime_sha256)


def _cache_path(scope, rid: str, depth: str, architecture: str | None) -> Path | None:
    directory, runtime = _cache["directory"], _cache["runtime_sha256"]
    if directory is None or runtime is None:
        return None
    repo = next(row for row in scope.repositories if row.repository_id == rid)
    key = hashlib.sha256(
        json.dumps(
            [1, runtime, depth, architecture, repo.inventory()["files"], list(repo.exclusions)],
            sort_keys=True,
            separators=(",", ":"),
        ).encode()
    ).hexdigest()
    return directory / f"scan-{key}.json"


def _cache_read(path: Path):
    """The stored result, or None when it is missing, damaged or altered."""
    try:
        if path.is_symlink() or not path.is_file():
            return None
        stored = json.loads(path.read_text(encoding="utf-8"))
        payload = stored["payload"]
        if stored["sha256"] != hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest():
            return None
        documents, config, coverage = payload
        return documents, config, coverage
    except (OSError, ValueError, KeyError, TypeError):
        return None


def _cache_write(path: Path, result) -> None:
    payload = [result[0], result[1], result[2]]
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        digest = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
        atomic_write_json(path, {"sha256": digest, "payload": payload})
    except (OSError, ValueError, TypeError):
        pass  # a result that cannot be kept is recomputed next time


def snapshot_outputs(
    scope, rid: str, depth: str, *, architecture: str | None
) -> tuple[list[dict], dict | None, dict | None]:
    """Run the deterministic scanners on one frozen repository snapshot.

    ``architecture`` names the depth of the architecture coverage; None skips it. A resumed or taken-over
    run reuses the result of an identical snapshot (see ``use_scanner_cache``).
    """
    cached = _cache_path(scope, rid, depth, architecture)
    if cached is not None and (hit := _cache_read(cached)) is not None:
        return hit
    result = _compute_snapshot_outputs(scope, rid, depth, architecture=architecture)
    if cached is not None:
        _cache_write(cached, result)
    return result


def _compute_snapshot_outputs(
    scope, rid: str, depth: str, *, architecture: str | None
) -> tuple[list[dict], dict | None, dict | None]:
    with scope.scanner_snapshot(rid) as root, tempfile.TemporaryDirectory(prefix="appsec-scan-") as directory:
        output = Path(directory)
        try:
            _run_scanners(root, output)
            documents = [json.loads((output / name).read_text(encoding="utf-8")) for name in SIDECARS]
            config = config_scan(root, depth)
            coverage = None if architecture is None else architecture_scan(root, output, architecture)
        except ScannerFailure as error:
            raise ScannerFailure(
                error.scanner, error.reason, error.exit_code, repository_id=rid, output=error.output
            ) from error.__cause__
    return documents, config, coverage
