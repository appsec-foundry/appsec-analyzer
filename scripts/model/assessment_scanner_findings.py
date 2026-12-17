"""Deterministic source scanners for every repository of a combined assessment.

The scanners read frozen snapshots only. Each finding keeps its repository,
its file hash and an owner from its own repository's components. The
evidence verifier then decides it like a STRIDE finding.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import yaml
from analyzers.arch_coverage_to_threats import select_and_build
from jsonschema import Draft202012Validator

from appsec_analyzer.scanners.snapshot import snapshot_outputs
from model.finding_intake import apply_intake
from model.merge_threats import _config_finding_to_threat, _source_auth_finding_to_threat
from model.reclassify_components import resolve_owner

SCHEMA = Path(__file__).resolve().parents[2] / "schemas" / "source-auth-findings.schema.yaml"
LOCAL_ID_PREFIX = "deterministic-scan-"


def renumber_hypotheses(document: dict, counters: dict[str, int]) -> None:
    """Number one repository's hypotheses after those of the repositories before it.

    A coverage document numbers its hypotheses per prefix. The posture sidecar
    and the scanner findings number them across repositories in repository
    order, so a promoted hypothesis keeps the ID the sidecar lists.
    """
    renamed = {}
    for hypothesis in document["threat_hypotheses"]:
        prefix = hypothesis["hypothesis_id"].rsplit("-", 1)[0]
        counters[prefix] = counters.get(prefix, 0) + 1
        renamed[hypothesis["hypothesis_id"]] = f"{prefix}-{counters[prefix]:03d}"
        hypothesis["hypothesis_id"] = renamed[hypothesis["hypothesis_id"]]
    for assessment in document["control_assessments"]:
        if "hypothesis_ids" in assessment:
            assessment["hypothesis_ids"] = [renamed[key] for key in assessment["hypothesis_ids"]]


def _architecture_threats(coverage: dict) -> list[dict]:
    """Threats of the high-confidence anti-patterns and confirmed hypotheses that cite a source line.

    A hit without a source line gives the evidence review nothing to read; the
    posture sidecar keeps it.
    """
    threats, _ = select_and_build(coverage)
    anchored = []
    for threat in threats:
        evidence = threat.get("evidence") or {}
        if type(evidence.get("line")) is int and evidence["line"] >= 1:
            threat.pop("t_id", None)
            anchored.append(threat)
    return anchored


def _config_anchor(finding: dict) -> str | None:
    """The file a config/IaC finding is anchored at; None for an absence that searched nothing."""
    if finding.get("evidence_kind") != "absence":
        return finding["file"]
    searched = finding.get("searched_files") or []
    if not searched:
        return None
    return finding["file"] if finding["file"] in searched else searched[0]


def _anchor_files(scope, repo, depth: str) -> set[str]:
    """Files of one repository that a deterministic scanner finding can cite.

    Standard depth selects a superset of the files quick depth scans. The
    architecture coverage runs at the assessment's depth, because only
    thorough depth adds database privilege separation hits.
    """
    documents, config, coverage = snapshot_outputs(scope, repo.repository_id, "standard", architecture=depth)
    files = {finding["file"] for document in documents for finding in document.get("findings") or []}
    files.update(anchor for finding in (config or {}).get("findings", []) if (anchor := _config_anchor(finding)))
    files.update(threat["evidence"]["file"] for threat in _architecture_threats(coverage))
    return {path for path in files if path in repo.files}


def own_scanner_anchors(scope, components: list[dict], depth: str = "standard") -> int:
    """Give every file a scanner finding can cite an owner that lists it; return how many were added.

    The combined model accepts a finding only when its component lists the
    cited file. A file no component lists, such as a root Dockerfile or
    package manifest, goes to the owner the single-repository rule picks
    (`resolve_owner`), as a literal path. Component finalization calls this
    before the inventory fingerprint is taken.
    """
    added = 0
    for repo in sorted(scope.repositories, key=lambda row: row.repository_id):
        rid = repo.repository_id
        rows = [row for row in components if rid in row["repository_ids"]]
        listed = {p["path"] for row in rows for p in row["paths"] if p["repository_id"] == rid}
        registry = [
            {
                "id": row["id"],
                "name": row["name"],
                "tier": row.get("tier"),
                "paths": [p["path"] for p in row["paths"] if p["repository_id"] == rid],
            }
            for row in rows
        ]
        by_id = {row["id"]: row for row in rows}
        for path in sorted(_anchor_files(scope, repo, depth) - listed):
            owner = resolve_owner(path, registry)
            if owner is None:
                continue  # No component in this repository; scanner intake refuses its findings.
            paths = by_id[owner[0]]["paths"]
            paths.append({"repository_id": rid, "path": path, "sha256": hashlib.sha256(repo.files[path]).hexdigest()})
            paths.sort(key=lambda p: (p["repository_id"], p["path"]))
            added += 1
    return added


def _qualify(threat: dict, rid: str, repo, owned: list[dict]) -> None:
    threat["local_id"] = f"{LOCAL_ID_PREFIX}{len(owned) + 1:03d}"
    evidence = threat["evidence"]
    # An absence keeps its kind and searched files, as in single-repository merging.
    threat["evidence"] = {
        **{key: evidence[key] for key in ("kind", "searched_files", "searched_file_count") if key in evidence},
        "repository_id": rid,
        "file": evidence["file"],
        "line": evidence["line"],
        "sha256": hashlib.sha256(repo.files[evidence["file"]]).hexdigest(),
    }
    # REQ-009: a scanner's constant or configuration source lies in the same repository.
    for row in (threat.get("input_source") or {}).get("evidence") or []:
        row.update(repository_id=rid, sha256=hashlib.sha256(repo.files[row["file"]]).hexdigest())
    owned.append(threat)


# What the run console calls each scanner, in the order its hits are counted.
SCANNER_LABELS = (
    "Source auth",
    "AuthZ confirm",
    "Mass assignment",
    "Config/IaC",
    "Architecture",
)


def scan(
    scope, components: dict, *, depth: str = "standard", tally: dict[str, int] | None = None
) -> dict[str, list[dict]]:
    """Return verifier-ready scanner findings keyed by finalized component ID.

    ``tally``, when given, receives the hits of every scanner in ``SCANNER_LABELS``, including
    those with none, summed over the repositories.

    Config/IaC findings join the source-scanner findings. An absence finding
    is anchored at line 1 of the first file it searched, the file-level
    convention of the SARIF export; the verifier decides it by reading that
    file. An absence that searched no file (a missing file or a repository
    capability without a candidate file) has no captured anchor; the posture
    sidecar keeps it and its receipt records that it was not merged.
    High-confidence architecture anti-patterns and confirmed architecture
    hypotheses join them as well, anchored at their first evidence line.
    """
    validator = Draft202012Validator(yaml.safe_load(SCHEMA.read_text(encoding="utf-8")))
    scope.verify_unchanged()
    result: dict[str, list[dict]] = {row["id"]: [] for row in components["components"]}
    if tally is not None:
        tally.update(dict.fromkeys(SCANNER_LABELS, 0))
    hypotheses: dict[str, int] = {}
    for repo in sorted(scope.repositories, key=lambda row: row.repository_id):
        rid = repo.repository_id
        # The repository-local view keeps the existing owner rule: the most
        # specific owning component, else that repository's primary one.
        local = [
            {
                "id": row["id"],
                "name": row["name"],
                "tier": row["tier"],
                "paths": [p["path"] for p in row["paths"] if p["repository_id"] == rid],
            }
            for row in components["components"]
            if rid in row["repository_ids"]
        ]
        documents, config, coverage = snapshot_outputs(scope, rid, depth, architecture=depth)
        threats = []
        for label, document in zip(SCANNER_LABELS, documents):
            errors = sorted(validator.iter_errors(document), key=lambda error: list(error.path))
            # The shared schema also admits an error stub; here it would hide
            # a failed scan behind an empty finding list.
            if errors or "parse_error" in document:
                raise ValueError("A deterministic source scanner wrote an invalid sidecar")
            for finding in document["findings"]:
                if finding["file"] not in repo.files or not finding["line"]:
                    raise ValueError("A deterministic scanner finding lacks a source line in its repository")
                threats.append(_source_auth_finding_to_threat(finding, local))
                if tally is not None:
                    tally[label] += 1
        for finding in (config or {}).get("findings", []):
            anchor = _config_anchor(finding)
            if anchor is None:
                continue
            if finding.get("evidence_kind") == "absence":
                if any(path not in repo.files for path in finding["searched_files"]):
                    raise ValueError("A config/IaC absence searched a file outside its repository")
            elif finding["file"] not in repo.files or not finding.get("line"):
                raise ValueError("A config/IaC finding lacks a source line in its repository")
            threat = _config_finding_to_threat(finding)
            if threat["evidence"].get("kind") == "absence":
                threat["evidence"].update(file=anchor, line=1)
            # A config finding names no owner; resolve it like a source scan.
            owner = resolve_owner(anchor, local)
            if owner is None:
                raise ValueError("A deterministic scanner finding has no owner in its repository")
            apply_intake(threat, dispatch_component=owner[0], component_name=owner[1])
            threats.append(threat)
            if tally is not None:
                tally["Config/IaC"] += 1
        renumber_hypotheses(coverage, hypotheses)
        for threat in _architecture_threats(coverage):
            anchor = threat["evidence"]["file"]
            if anchor not in repo.files:
                raise ValueError("An architecture rule hit cites a file outside its repository")
            # The bridge names a coarse owner; resolve it like a config finding.
            owner = resolve_owner(anchor, local)
            if owner is None:
                raise ValueError("A deterministic scanner finding has no owner in its repository")
            apply_intake(threat, dispatch_component=owner[0], component_name=owner[1])
            threats.append(threat)
            if tally is not None:
                tally["Architecture"] += 1
        owned = {row["id"]: set(row["paths"]) for row in local}
        for threat in threats:
            if threat["component_id"] not in result:
                raise ValueError("A deterministic scanner finding has no owner in its repository")
            # The combined model requires the owner to list the cited file.
            # Finalization makes every scanner anchor owned; stop here, before
            # any model call, if that ever fails.
            if threat["evidence"]["file"] not in owned[threat["component_id"]]:
                raise ValueError("A deterministic scanner finding cites a file its component does not own")
            _qualify(threat, rid, repo, result[threat["component_id"]])
    scope.verify_unchanged()
    return result
