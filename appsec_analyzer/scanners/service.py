"""Build the scan-sources result independently of argument parsing and presentation."""

from __future__ import annotations

import hashlib
import json
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

import yaml
from jsonschema import Draft202012Validator

from appsec_analyzer import INTERFACE_VERSION, resource_root
from appsec_analyzer.compromise_check import check_files
from appsec_analyzer.scanners.snapshot import SIDECARS, snapshot_outputs

if TYPE_CHECKING:
    from runtime.multi_repo_scope import AssessmentScope, RepositoryView


def scan_local(repositories: list[str], *, output: str | None, depth: str, trust_mode: str) -> dict:
    """Check local checkouts and return a validated result while the snapshots are current."""
    from runtime.multi_repo_scope import ScopeError, admit
    from runtime.source_preflight import check_repositories as _assessment_preflight

    if trust_mode not in ("trusted", "untrusted") or depth not in ("quick", "standard", "thorough"):
        raise ValueError("invalid source scan settings")
    if trust_mode == "untrusted":
        _assessment_preflight(repositories, trust_option=True)
    with tempfile.TemporaryDirectory(prefix="appsec-scan-output-") as temporary:
        requested_output = output or temporary
        # The scan never writes into a checkout. This avoids changing the
        # admitted source while checking it and makes output authority explicit.
        if output:
            selected = Path(output)
            if not selected.is_dir() or selected.resolve() != selected.absolute():
                raise ValueError("--output must name an existing real directory")
        try:
            scope = admit(repositories, requested_output, minimum=1)
        except ScopeError as exc:
            raise ValueError(f"repository selection rejected: {exc}") from exc
        if scope.output_in_checkout():
            raise ValueError("scan output must be outside every selected checkout")
        inventory = scope.inventory()
        sidecar_schema = yaml.safe_load(
            (resource_root() / "schemas/source-auth-findings.schema.yaml").read_text(encoding="utf-8")
        )
        validator = Draft202012Validator(sidecar_schema)
        results = [
            _scan_repository(scope, view, depth, validator)
            for view in sorted(scope.repositories, key=lambda row: row.repository_id)
        ]
        scope.verify_unchanged()
        return _build_result(inventory["scope_sha256"], depth, results)


def _scan_repository(scope: AssessmentScope, view: RepositoryView, depth: str, validator: Draft202012Validator) -> dict:
    """Validate scanner records against the files of their own repository."""
    documents, config, _ = snapshot_outputs(scope, view.repository_id, depth, architecture=None)
    records = []
    for name, document in zip(SIDECARS, documents, strict=True):
        if list(validator.iter_errors(document)) or "parse_error" in document:
            scanner = name.removeprefix(".").removesuffix("-findings.json")
            raise ValueError(f"the {scanner} scanner produced an invalid sidecar; no scan result was written")
        for finding in document["findings"]:
            path = finding["file"]
            if path not in view.files or type(finding.get("line")) is not int or finding["line"] < 1:
                raise ValueError("a scanner finding cites source outside the admitted snapshot")
            records.append(
                {
                    "scanner": name.removeprefix(".").removesuffix("-findings.json"),
                    "source_sha256": hashlib.sha256(view.files[path]).hexdigest(),
                    "finding": finding,
                }
            )
    if config is not None:
        for finding in config["findings"]:
            paths = finding.get("searched_files") if finding.get("evidence_kind") == "absence" else [finding["file"]]
            if not isinstance(paths, list) or any(p not in view.files for p in paths):
                raise ValueError("a config finding cites source outside the admitted snapshot")
            records.append({"scanner": "config-iac", "finding": finding})
    signs = check_files(view.files, view.exclusions, view.root)
    return {
        "repository_id": view.repository_id,
        "label": view.root.name,
        "head": view.head,
        **({"without_git": True} if view.without_git else {}),
        "state_sha256": view.state_sha256,
        "captured_files": len(view.files),
        "excluded_files": list(view.exclusions),
        "config_iac_applicable": config is not None,
        **({"unparsed_config_files": config["unparsed_iac"]} if config and "unparsed_iac" in config else {}),
        "compromise_signs": [row for row in signs["signs"] if row["file"]],
        "compromise_notes": [row for row in signs["notes"] if row["file"]],
        "findings": records,
    }


def _build_result(scope_sha256: str, depth: str, repositories: list[dict]) -> dict:
    """Assemble and validate the public scan document."""
    result = {
        "interface_version": INTERFACE_VERSION,
        "kind": "deterministic-scan",
        "scan_status": "completed",
        "assessment_status": "not_run",
        "scope_sha256": scope_sha256,
        "depth": depth,
        "coverage": {
            "scanners": ["source-auth", "authz-confirm", "mass-assignment", "config-iac"],
            "semantic_analysis": False,
            "component_assignment": False,
            "evidence_verification": False,
        },
        "repositories": repositories,
    }
    schema = json.loads((resource_root() / "schemas/deterministic-scan-result.schema.json").read_text())
    if list(Draft202012Validator(schema).iter_errors(result)):
        raise ValueError("deterministic scan result failed its public schema")
    return result
