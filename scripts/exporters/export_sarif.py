#!/usr/bin/env python3
"""
exporters/export_sarif.py — generate `threat-model.sarif.json` (SARIF v2.1.0)
deterministically from a `threat-model.yaml` export.

Replaces the previous LLM-authored SARIF write in
`schemas/threat-model.output.schema.yaml`. The yaml is the single source of truth;
the SARIF shape and CVSS / mitigation / location handling rules are pinned
in the output schema and reproduced verbatim here.

CLI:

    python3 exporters/export_sarif.py \
        --threat-model $OUTPUT_DIR/threat-model.yaml \
        --output       $OUTPUT_DIR/threat-model.sarif.json

Exit codes: 0 success, 1 yaml not found, 2 schema-invalid yaml, 3 write error.
"""

from __future__ import annotations

# Direct CLI execution must resolve the same packages as imports from scripts/.
import sys as _sys
from pathlib import Path as _Path

if not __package__:
    _sys.path.insert(0, str(_Path(__file__).resolve().parents[1]))


import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import quote

import yaml

# RC.C — single source of truth for arch-source enums.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from model.case_outcomes import load_catalog  # noqa: E402
from shared._boundary_criticality import facts_of as _boundary_facts  # noqa: E402
from shared._finding_state import is_confirmed, is_review_contradicted  # noqa: E402
from shared._shared_sources import ARCH_COVERAGE_SOURCES  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
SARIF_ABSENCE_LOCATIONS = 10


def _default_tool_version() -> str:
    """Read the packaged engine version; avoid a second release-version copy."""
    try:
        manifest = json.loads((ROOT / "engine.json").read_text(encoding="utf-8"))
        version = manifest.get("engine_version")
        if isinstance(version, str) and version:
            return version
    except (OSError, json.JSONDecodeError):
        pass
    return "unknown"


SARIF_SCHEMA_URL = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"
)
SARIF_VERSION = "2.1.0"
TOOL_NAME = "appsec-analyzer"
DEFAULT_TOOL_VERSION = _default_tool_version()

RISK_TO_LEVEL = {
    "Critical": "error",
    "High": "error",
    "Medium": "warning",
    "Low": "note",
}

_SENTENCE_BREAK = re.compile(r"(?<=[.!?])\s+")
_SLUG = re.compile(r"[^a-z0-9]+")


def _slugify(text: str, max_len: int = 40) -> str:
    s = _SLUG.sub("-", (text or "").lower()).strip("-")
    return s[:max_len] or "unnamed"


def _first_sentence(text: str) -> str:
    if not text:
        return ""
    parts = _SENTENCE_BREAK.split(text.strip(), maxsplit=1)
    return parts[0].strip() if parts else text.strip()


def _evidence_entries(threat: dict) -> list[dict]:
    """Normalise `evidence` to a list. The canonical yaml schema declares it as
    `array[object]`, but legacy producers still emit a single dict; accept
    both."""
    ev = threat.get("evidence")
    if isinstance(ev, list):
        return [e for e in ev if isinstance(e, dict) and e.get("file")]
    if isinstance(ev, dict) and ev.get("file"):
        return [ev]
    return []


def _mitigation_ids(threat: dict) -> list[str]:
    """Return mitigation IDs from the canonical `mitigation_ids` field, or the
    legacy `mitigations` field used by older fixtures."""
    raw = threat.get("mitigation_ids") or threat.get("mitigations") or []
    if not isinstance(raw, list):
        return []
    return [m for m in raw if isinstance(m, str) and m.startswith("M-")]


def _threat_id(threat: dict) -> str | None:
    """Canonical field is `id` (T-NNN or F-NNN). Legacy fixtures use `t_id`."""
    for key in ("id", "t_id"):
        v = threat.get(key)
        if isinstance(v, str) and v.strip():
            return v.strip()
    return None


def _help_uri(threat: dict, mitigations_by_id: dict[str, dict]) -> str | None:
    direct = threat.get("remediation_reference")
    if isinstance(direct, str) and direct.strip():
        return direct.strip()
    for mid in _mitigation_ids(threat):
        m = mitigations_by_id.get(mid)
        if not m:
            continue
        ref = m.get("reference")
        if isinstance(ref, str) and ref.strip():
            return ref.strip()
    return None


def _build_rule(threat: dict, mitigations_by_id: dict[str, dict]) -> dict:
    tid = _threat_id(threat)
    stride = threat.get("stride") or threat.get("stride_category") or ""
    title = threat.get("title") or ""
    scenario = threat.get("scenario") or ""
    risk = threat.get("risk") or threat.get("severity")

    rule: dict[str, Any] = {
        "id": tid,
        "name": f"{stride}/{_slugify(title)}" if stride else _slugify(title),
        "shortDescription": {"text": _first_sentence(scenario) or title or tid},
        "fullDescription": {"text": scenario or title or tid},
        "defaultConfiguration": {"level": RISK_TO_LEVEL.get(risk, "warning")},
        "properties": {
            "tags": ["security", (stride or "").lower()] if stride else ["security"],
            "stride": stride or None,
            "likelihood": threat.get("likelihood"),
            "impact": threat.get("impact"),
            "risk": risk,
        },
    }

    contradicted = is_review_contradicted(threat)
    if contradicted:
        rule["defaultConfiguration"]["level"] = "none"
        for key in ("risk", "likelihood", "impact"):
            rule["properties"].pop(key)
    help_uri = None if contradicted else _help_uri(threat, mitigations_by_id)
    if help_uri:
        rule["helpUri"] = help_uri

    cwe = threat.get("cwe")
    if isinstance(cwe, str) and cwe.strip():
        rule["properties"]["cwe"] = cwe.strip()

    for field, prefix, property_name in (
        ("owasp_llm_ids", "owasp-llm:", "owaspLlmIds"),
        ("owasp_asi_ids", "owasp-asi:", "owaspAsiIds"),
    ):
        raw_ids = threat.get(field)
        ids = (
            [value.strip() for value in raw_ids if isinstance(value, str) and value.strip()]
            if isinstance(raw_ids, list)
            else []
        )
        if ids:
            rule["properties"][property_name] = ids
            rule["properties"]["tags"].extend(f"{prefix}{value}" for value in ids)

    source = threat.get("source")
    if isinstance(source, str) and source.strip():
        rule["properties"]["source"] = source.strip()
    arch_rule_id = threat.get("rule_id")
    if isinstance(arch_rule_id, str) and arch_rule_id.strip():
        rule["properties"]["architectureCoverageRuleId"] = arch_rule_id.strip()
    hyp_id = threat.get("hypothesis_id")
    if isinstance(hyp_id, str) and hyp_id.strip():
        rule["properties"]["threatHypothesisId"] = hyp_id.strip()

    cvss = threat.get("cvss_v4")
    if isinstance(cvss, dict) and not contradicted:
        score = cvss.get("base_score")
        vector = cvss.get("vector")
        version = "4.0" if (isinstance(vector, str) and vector.startswith("CVSS:4")) else cvss.get("version_fallback")
        if score is not None:
            rule["properties"]["security-severity"] = f"{float(score):.1f}"
        if isinstance(vector, str) and vector.strip():
            rule["properties"]["cvss-v4-vector"] = vector.strip()
        if version:
            rule["properties"]["cvss-version"] = str(version)

    # Drop null property values so the SARIF stays clean.
    rule["properties"] = {k: v for k, v in rule["properties"].items() if v is not None}
    return rule


def _result_trust_boundaries(threat: dict, boundary_facts: dict[str, dict]) -> list[dict]:
    """The finding's boundary references, resolved to crossing and exposure.

    Each entry stands on its own — a consumer that shows only the result
    property bag can read `external → C-01 (internet-facing)` without joining
    anything. The run-level catalogue is for consumers that can. Order and
    de-duplication follow `boundary_refs[]`; an id with no catalogue row still
    travels, because dropping it would hide that the reference existed.
    """
    entries: list[dict] = []
    for ref in threat.get("boundary_refs") or []:
        if not isinstance(ref, dict):
            continue
        boundary_id = str(ref.get("boundary_id") or "")
        if not boundary_id or any(entry["id"] == boundary_id for entry in entries):
            continue
        entry = dict(boundary_facts.get(boundary_id) or {"id": boundary_id})
        rationale = ref.get("rationale")
        if isinstance(rationale, str) and rationale.strip():
            entry["rationale"] = rationale.strip()
        entries.append(entry)
    return entries


def _catalog_cases() -> dict[str, dict]:
    """Catalog test cases by ID; empty when the catalog cannot be read or is invalid."""
    try:
        document = load_catalog()
    except (OSError, yaml.YAMLError, ValueError):
        return {}
    return {case["id"]: case for case in document.get("test_cases", []) if isinstance(case, dict) and "id" in case}


def _linked_case(threat: dict, cases: dict[str, dict]) -> str | None:
    """The test case that names a finding in SARIF: its first linked, catalog-known test case."""
    for case_id in threat.get("test_case_ids") or []:
        if case_id in cases:
            return case_id
    return None


def _build_case_rule(case: dict) -> dict:
    stride = case.get("stride") or []
    return {
        "id": case["id"],
        "name": f"{stride[0]}/{_slugify(case['title'])}" if stride else _slugify(case["title"]),
        "shortDescription": {"text": case["title"]},
        "fullDescription": {"text": " ".join(str(case.get("objective", "")).split()) or case["title"]},
        "properties": {
            "tags": ["security", str(case.get("aspect", "")).lower(), *(value.lower() for value in stride)],
            "aspect": case.get("aspect"),
            "stride": stride,
            "cwe": case.get("cwe") or [],
        },
    }


def _physical_location(ev: dict, uri: str, qualified: bool) -> dict:
    line = ev.get("line")
    physical: dict[str, Any] = {
        "artifactLocation": {
            "uri": quote(uri, safe="/") if qualified else uri,
            "uriBaseId": ev["repository_id"] if qualified else "%SRCROOT%",
        },
        "region": {"startLine": line if type(line) is int and line > 0 else 1},
    }
    if qualified:
        physical["properties"] = {"repositoryId": ev["repository_id"]}
        # An absence may name searched files whose hashes were not captured.
        if uri == ev["file"]:
            physical["properties"]["sourceSha256"] = ev["sha256"]
    return physical


def _secret_locations(meta: dict, combined: dict) -> list[dict]:
    """The places of the credential finding (REQ-062); several repositories qualify a path with their label."""
    labels = {
        r["label"]: r["repository_id"] for r in (combined.get("source_inventory") or {}).get("repositories") or []
    }
    locations = []
    for row in (meta.get("secret_check") or {}).get("locations") or []:
        if "finding" in row:
            continue
        label, _, path = row["path"].partition("/")
        artifact = (
            {"uri": quote(path, safe="/"), "uriBaseId": labels[label]}
            if label in labels
            else {"uri": row["path"], "uriBaseId": "%SRCROOT%"}
        )
        locations.append({"physicalLocation": {"artifactLocation": artifact, "region": {"startLine": row["line"]}}})
    return locations


def _injection_flows(source: dict, qualified: bool) -> list[dict]:
    """Preserve path boundaries and citation order, even for two callers of one operation."""
    flows = []
    for path in source.get("values") or []:
        steps = []
        for ev in path["evidence"]:
            if not isinstance(ev, dict) or not isinstance(ev.get("file"), str) or not ev["file"]:
                continue
            if type(ev.get("line")) is not int or ev["line"] < 1:
                continue
            # A saved path is a relative file name, never a URL supplied by the review.
            file = ev["file"]
            if file.startswith("/") or "\\" in file or ".." in file.split("/") or re.match(r"^[^/]*:", file):
                continue
            if qualified and not (ev.get("repository_id") and ev.get("sha256")):
                continue
            physical = _physical_location(ev, file if qualified else quote(file, safe="/"), qualified)
            steps.append({"location": {"physicalLocation": physical}})
        if steps:
            flows.append(
                {
                    "message": {
                        "text": f"{path['name']} ({path['kind']}, safeguard {path['safeguard']}). {path['flow']}"
                    },
                    "threadFlows": [{"locations": steps}],
                }
            )
    return flows


def _build_result(
    threat: dict,
    mitigations_by_id: dict[str, dict],
    boundary_facts: dict[str, dict],
    *,
    qualified: bool = False,
    cases: dict[str, dict] | None = None,
    deployment: str = "deployment",
    secrets: list[dict] | None = None,
) -> dict:
    tid = _threat_id(threat)
    risk = threat.get("risk") or threat.get("severity")
    scenario = threat.get("scenario") or threat.get("title") or tid

    result: dict[str, Any] = {
        "ruleId": tid,
        "level": RISK_TO_LEVEL.get(risk, "warning"),
        "message": {"text": scenario},
    }

    locations: list[dict] = []
    evidence = _evidence_entries(threat)
    if qualified:
        evidence += [row for row in threat.get("instances", []) if isinstance(row, dict) and row.get("file")]
    seen = set()
    for ev in evidence:
        line = ev.get("line")
        # An absence names a check's display path (often a glob); the files it
        # searched are the real artifacts. Code-scanning consumers require a
        # region, so file-level results keep the conventional startLine 1.
        uris = [ev["file"]]
        if ev.get("kind") == "absence" and ev.get("searched_files"):
            uris = list(ev["searched_files"])[:SARIF_ABSENCE_LOCATIONS]
        for uri in uris:
            key = (ev.get("repository_id") if qualified else None, uri, line)
            if qualified and key in seen:
                continue
            seen.add(key)
            locations.append({"physicalLocation": _physical_location(ev, uri, qualified)})
    if threat.get("source") == "deployment-check":
        # REQ-053: no source file is affected. Code scanning expects a relative path, so a fixed name stands
        # for the deployment and the logical location carries the address.
        locations = [
            {
                "physicalLocation": {"artifactLocation": {"uri": "deployment"}, "region": {"startLine": 1}},
                "logicalLocations": [{"fullyQualifiedName": deployment, "kind": "resource"}],
            }
        ]
    if threat.get("source") == "secret-check":
        # REQ-062: files such as `.env` stay out of the captured source, so the check itself names the places.
        locations = secrets or []
    if locations:
        result["locations"] = locations

    contradicted = is_review_contradicted(threat)
    mids = [] if contradicted else _mitigation_ids(threat)
    properties: dict[str, Any] = {}
    if mids:
        fixes: list[dict] = []
        for mid in mids:
            m = mitigations_by_id.get(mid)
            if not m:
                continue
            title = m.get("title") or m.get("mitigation_title")
            if isinstance(title, str) and title.strip():
                fixes.append({"description": {"text": title.strip()}})
        if fixes:
            result["fixes"] = fixes
        properties["mitigationIds"] = mids
    boundaries = _result_trust_boundaries(threat, boundary_facts)
    if boundaries:
        properties["trustBoundaries"] = boundaries
    # REQ-008: whether exploitation is confirmed or only the insecure practice is shown.
    if contradicted:
        reason = threat["evidence_review_contradicted"]["reason"]
        result.update(
            level="none", kind="informational", message={"text": f"Evidence review contradicts this finding. {reason}"}
        )
        properties["evidenceReviewContradicted"] = True
    else:
        properties["evidenceTier"] = "confirmed-exploitable" if is_confirmed(threat) else "insecure-practice"
    source = threat.get("input_source")
    if isinstance(source, dict) and source.get("kind"):
        properties["inputSource"] = source["kind"]
        if not contradicted and source.get("basis") == "review":
            if flows := _injection_flows(source, qualified):
                result["codeFlows"] = flows
    case_id = _linked_case(threat, cases or {})
    if case_id:
        # The test case names the rule; the finding keeps its own ID for lookups.
        result["ruleId"] = case_id
        properties["findingId"] = tid
        properties["testCaseIds"] = [value for value in threat["test_case_ids"] if value in (cases or {})]
        if threat.get("rule_ids"):
            properties["scannerRuleIds"] = list(threat["rule_ids"])
    if properties:
        result["properties"] = properties

    return result


_ARCH_SOURCES = ARCH_COVERAGE_SOURCES


def _is_sarif_exportable(threat: dict) -> tuple[bool, str | None]:
    """Defensive filter for architecture-coverage / threat-hypothesis threats.

    arch.md §Renderer-Rules: SARIF MUST NOT export unconfirmed hypotheses.
    The validator already enforces that unconfirmed hypotheses cannot reach
    threats[] (they live in threat_hypotheses[] until promoted). This is the
    defense-in-depth layer in case a manual edit or a future schema relaxation
    lets an under-evidenced row through.

    Returns (exportable, skip_reason).
    """
    source = threat.get("source")
    if source not in _ARCH_SOURCES:
        return True, None

    rule_id = threat.get("rule_id")
    if not isinstance(rule_id, str) or not rule_id.startswith("ARCH-"):
        return False, f"missing rule_id for source={source!r}"

    if source == "threat-hypothesis":
        hyp_id = threat.get("hypothesis_id")
        if not isinstance(hyp_id, str) or not hyp_id.startswith("ARCH-HYP-"):
            return False, f"missing hypothesis_id for source={source!r}"

    if not _evidence_entries(threat):
        return False, f"missing concrete evidence.file for source={source!r}"

    return True, None


def build_sarif(
    data: dict,
    tool_version: str = DEFAULT_TOOL_VERSION,
) -> dict:
    qualified = isinstance(data.get("meta"), dict) and data["meta"].get("schema_version") == 2
    if qualified:
        from validators.validate_intermediate import validate_threat_model_output

        if not validate_threat_model_output(data)[0]:
            raise ValueError("Cannot export an invalid multi-repository model")
    threats = [t for t in (data.get("threats") or []) if isinstance(t, dict)]
    mitigations = [m for m in (data.get("mitigations") or []) if isinstance(m, dict)]
    mitigations_by_id: dict[str, dict] = {}
    for m in mitigations:
        mid = m.get("id") or m.get("m_id")
        if isinstance(mid, str):
            mitigations_by_id[mid] = m

    boundary_facts = _boundary_facts(data)
    meta = data.get("meta") if isinstance(data.get("meta"), dict) else {}
    secrets = _secret_locations(meta, data if qualified else {})
    deployment = str((meta.get("deployment") or {}).get("base_url") or "deployment")

    rules: list[dict] = []
    results: list[dict] = []
    seen_rule_ids: set[str] = set()
    cases = _catalog_cases() if any(t.get("test_case_ids") for t in threats) else {}
    for threat in threats:
        tid = _threat_id(threat)
        if not tid:
            continue
        exportable, _reason = _is_sarif_exportable(threat)
        if not exportable:
            continue
        case_id = _linked_case(threat, cases)
        rule_id = case_id or tid
        if rule_id not in seen_rule_ids:
            rules.append(_build_case_rule(cases[case_id]) if case_id else _build_rule(threat, mitigations_by_id))
            seen_rule_ids.add(rule_id)
        results.append(
            _build_result(
                threat,
                mitigations_by_id,
                boundary_facts,
                qualified=qualified,
                cases=cases,
                deployment=deployment,
                secrets=secrets,
            )
        )

    run: dict[str, Any] = {
        "tool": {
            "driver": {
                "name": TOOL_NAME,
                "version": tool_version,
                "semanticVersion": tool_version,
                "rules": rules,
            }
        },
        "results": results,
        "columnKind": "utf16CodeUnits",
    }
    # The whole catalogue, not just the referenced rows: a consumer building a
    # boundary view needs the crossings no finding reached as well.
    if boundary_facts:
        run["properties"] = {"trustBoundaries": list(boundary_facts.values())}
    if qualified:
        inventory = data["source_inventory"]
        # These are portable source namespaces, not machine-local checkout
        # paths. A consuming tool supplies its own authorized checkout mapping.
        run["originalUriBaseIds"] = {
            row["repository_id"]: {"uri": f"appsec-repository://{row['repository_id']}/"}
            for row in inventory["repositories"]
        }
        run.setdefault("properties", {})["sourceScope"] = {
            "sha256": inventory["scope_sha256"],
            "repositories": [
                {key: row[key] for key in ("repository_id", "label", "head", "dirty", "state_sha256")}
                for row in inventory["repositories"]
            ],
        }

    return {
        "$schema": SARIF_SCHEMA_URL,
        "version": SARIF_VERSION,
        "runs": [run],
    }


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--threat-model", required=True, help="Path to threat-model.yaml")
    p.add_argument("--output", required=True, help="Destination threat-model.sarif.json")
    p.add_argument(
        "--tool-version",
        default=None,
        help=f"Tool version string (default: {DEFAULT_TOOL_VERSION} or meta.plugin_version when present in yaml)",
    )
    args = p.parse_args()

    yaml_path = Path(args.threat_model)
    if not yaml_path.is_file():
        print(f"ERROR: threat-model.yaml not found: {yaml_path}", file=sys.stderr)
        sys.exit(1)

    try:
        with yaml_path.open() as f:
            data = yaml.safe_load(f) or {}
    except yaml.YAMLError as e:
        print(f"ERROR: cannot parse threat-model.yaml: {e}", file=sys.stderr)
        sys.exit(2)

    if not isinstance(data, dict):
        print("ERROR: threat-model.yaml root is not a mapping", file=sys.stderr)
        sys.exit(2)

    tool_version = args.tool_version
    if not tool_version:
        meta = data.get("meta") or {}
        if isinstance(meta, dict):
            tool_version = meta.get("plugin_version") or DEFAULT_TOOL_VERSION
        else:
            tool_version = DEFAULT_TOOL_VERSION

    try:
        sarif = build_sarif(data, tool_version=tool_version)
    except ValueError:
        print("ERROR: invalid multi-repository model; SARIF was not written", file=sys.stderr)
        sys.exit(2)

    out_path = Path(args.output)
    try:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with out_path.open("w") as f:
            json.dump(sarif, f, indent=2, ensure_ascii=False)
            f.write("\n")
    except OSError as e:
        print(f"ERROR: cannot write SARIF output: {e}", file=sys.stderr)
        sys.exit(3)

    n_rules = len(sarif["runs"][0]["tool"]["driver"]["rules"])
    n_results = len(sarif["runs"][0]["results"])
    print(f"VALID: wrote SARIF v{SARIF_VERSION} with {n_rules} rules and {n_results} results → {out_path}")


if __name__ == "__main__":
    main()
