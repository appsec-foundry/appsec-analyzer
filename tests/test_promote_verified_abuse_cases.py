"""Tests for deterministic promotion of confirmed abuse-case source probes."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import jsonschema
import pytest
import yaml

ROOT = Path(__file__).parent.parent
SCRIPT = ROOT / "scripts" / "model/promote_verified_abuse_cases.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("model.promote_verified_abuse_cases", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["model.promote_verified_abuse_cases"] = mod
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


mod = _load_module()


def _write(path: Path, value: dict) -> None:
    path.write_text(json.dumps(value), encoding="utf-8")


def _sidecars(
    tmp_path: Path,
    *,
    with_metadata: bool = True,
    verdict: str = "confirmed",
    evidence_file: str = "src/template.ts",
) -> None:
    finding = {
        "title": "Untrusted template input reaches dynamic evaluation",
        "cwe": "CWE-94",
        "stride": "Elevation of Privilege",
        "severity": "High",
        "mitigation_title": "Remove dynamic template evaluation",
        "remediation": "Use fixed templates and data-only rendering.",
    }
    step = {
        "step": 1,
        "label": "Template evaluation reaches executable code",
        "grants": "code_execution",
        "description": "Attacker input reaches an evaluation sink.",
        "probe": {"sink_patterns": ["eval\\("]},
    }
    if with_metadata:
        step["finding"] = finding
    _write(
        tmp_path / ".threats-merged.json",
        {
            "version": 1,
            "generated_at": "2026-07-14T00:00:00Z",
            "threats": [{"t_id": "T-001", "title": "Existing finding"}],
        },
    )
    _write(
        tmp_path / ".abuse-case-matches.json",
        {
            "schema_version": 1,
            "matches": [
                {
                    "abuse_case_id": "REPO-AC-001",
                    "case": {"id": "REPO-AC-001", "chain": [step]},
                    "step_matches": [
                        {
                            "step": 1,
                            "match_basis": "source_probe",
                            "matched_finding_id": None,
                            "evidence": {"file": evidence_file, "line": 17, "excerpt": "eval(input)"},
                        }
                    ],
                    "matched_finding_ids": [],
                }
            ],
        },
    )
    _write(
        tmp_path / ".abuse-case-verdicts.json",
        {
            "schema_version": 1,
            "verdicts": [
                {
                    "abuse_case_id": "REPO-AC-001",
                    "chain_verdict": "fully_viable",
                    "step_verdicts": [
                        {
                            "step": 1,
                            "verdict": verdict,
                            "matched_finding_id": None,
                            "evidence": {"file": evidence_file, "line": 17},
                        }
                    ],
                }
            ],
        },
    )


def test_confirmed_source_probe_becomes_normal_bound_finding(tmp_path: Path) -> None:
    _sidecars(tmp_path)

    count, notes = mod.promote(tmp_path)

    assert count == 1
    assert "promoted 1" in notes[0]
    merged = json.loads((tmp_path / ".threats-merged.json").read_text())
    created = merged["threats"][-1]
    assert created["t_id"] == "T-002"
    assert created["source"] == "source-scan"
    assert created["evidence_check"] == "verified"
    assert created["evidence_basis"] == "llm-verified"
    assert created["abuse_case_id"] == "REPO-AC-001"
    assert created["abuse_case_step"] == 1
    assert created["mitigation_title"] == "Remove dynamic template evaluation"
    assert created["remediation"]["how"] == "Use fixed templates and data-only rendering."

    # The promoted record must be acceptable to the same merged-threat contract
    # that Stage 11 consumes, then produce a normal YAML finding and mitigation.
    merged_schema = yaml.safe_load((ROOT / "schemas" / "threats-merged.schema.yaml").read_text())
    jsonschema.Draft202012Validator(merged_schema).validate(
        {"version": 1, "generated_at": "2026-07-14T00:00:00Z", "threats": [created]}
    )
    sys.path.insert(0, str(ROOT / "scripts"))
    import model.build_threat_model_yaml as builder  # type: ignore[import-not-found]

    yaml_threats, warnings = builder.build_threats({"threats": [created]})
    assert not warnings
    assert yaml_threats[0]["id"] == "T-002"
    assert yaml_threats[0]["evidence"] == [{"file": "src/template.ts", "line": 17}]
    mitigations = builder.build_mitigations(yaml_threats)
    assert mitigations[0]["threat_ids"] == ["T-002"]
    assert yaml_threats[0]["mitigation_ids"] == [mitigations[0]["id"]]

    matches = json.loads((tmp_path / ".abuse-case-matches.json").read_text())
    assert matches["matches"][0]["matched_finding_ids"] == ["T-002"]
    assert matches["matches"][0]["step_matches"][0]["match_basis"] == "promoted_source_probe"
    verdicts = json.loads((tmp_path / ".abuse-case-verdicts.json").read_text())
    assert verdicts["verdicts"][0]["step_verdicts"][0]["matched_finding_id"] == "T-002"


def test_promotion_is_idempotent_when_next_scan_rediscovers_same_source_probe(tmp_path: Path) -> None:
    _sidecars(tmp_path)
    assert mod.promote(tmp_path)[0] == 1
    matches_path = tmp_path / ".abuse-case-matches.json"
    matches = json.loads(matches_path.read_text())
    step = matches["matches"][0]["step_matches"][0]
    step["match_basis"] = "source_probe"
    step["matched_finding_id"] = None
    matches["matches"][0]["matched_finding_ids"] = []
    _write(matches_path, matches)

    count, _ = mod.promote(tmp_path)

    assert count == 0
    merged = json.loads((tmp_path / ".threats-merged.json").read_text())
    assert len(merged["threats"]) == 2
    rebound = json.loads(matches_path.read_text())["matches"][0]["step_matches"][0]
    assert rebound["matched_finding_id"] == "T-002"


def _with_existing_finding(tmp_path: Path, **finding: object) -> None:
    merged_path = tmp_path / ".threats-merged.json"
    merged = json.loads(merged_path.read_text())
    merged["threats"] = [{"t_id": "T-001", "title": "Existing finding", **finding}]
    _write(merged_path, merged)


@pytest.mark.parametrize(
    ("evidence_file", "existing_cwe"),
    [
        ("src/template.ts", "CWE-94"),
        # Sibling CWE of the same family, under an unrelated path.
        ("lib/render/view.js", "CWE-95"),
    ],
)
def test_confirmed_step_binds_to_the_finding_already_at_its_location(
    tmp_path: Path, evidence_file: str, existing_cwe: str
) -> None:
    _sidecars(tmp_path, evidence_file=evidence_file)
    _with_existing_finding(tmp_path, cwe=existing_cwe, evidence={"file": evidence_file, "line": 17})

    count, _ = mod.promote(tmp_path)

    assert count == 0
    assert [t["t_id"] for t in json.loads((tmp_path / ".threats-merged.json").read_text())["threats"]] == ["T-001"]
    step = json.loads((tmp_path / ".abuse-case-matches.json").read_text())["matches"][0]["step_matches"][0]
    assert step["matched_finding_id"] == "T-001"
    assert step["match_basis"] == "finding"
    verdict = json.loads((tmp_path / ".abuse-case-verdicts.json").read_text())["verdicts"][0]["step_verdicts"][0]
    assert verdict["matched_finding_id"] == "T-001"
    # A rediscovered probe stays bound to the same finding.
    assert mod.promote(tmp_path)[0] == 0


@pytest.mark.parametrize(
    "existing",
    [
        {"cwe": "CWE-79", "evidence": {"file": "src/template.ts", "line": 17}},
        {"cwe": "CWE-94", "evidence": {"file": "src/template.ts", "line": 18}},
        {"cwe": "CWE-94", "evidence": {"file": "src/template.ts", "line": 17}, "evidence_check": "refuted"},
    ],
    ids=["other-family-same-line", "same-family-other-line", "refuted-finding"],
)
def test_step_is_promoted_when_no_live_finding_shares_its_identity(tmp_path: Path, existing: dict) -> None:
    _sidecars(tmp_path)
    _with_existing_finding(tmp_path, **existing)

    assert mod.promote(tmp_path)[0] == 1
    step = json.loads((tmp_path / ".abuse-case-matches.json").read_text())["matches"][0]["step_matches"][0]
    assert step["matched_finding_id"] == "T-002"
    assert step["match_basis"] == "promoted_source_probe"


def test_unconfirmed_or_unclassified_probe_is_never_promoted(tmp_path: Path) -> None:
    _sidecars(tmp_path, verdict="blocked")
    assert mod.promote(tmp_path)[0] == 0
    assert len(json.loads((tmp_path / ".threats-merged.json").read_text())["threats"]) == 1

    _sidecars(tmp_path, with_metadata=False, verdict="confirmed")
    count, notes = mod.promote(tmp_path)
    assert count == 0
    assert "missing finding metadata" in notes[-1]
    assert len(json.loads((tmp_path / ".threats-merged.json").read_text())["threats"]) == 1


def test_source_probe_evidence_wins_when_verifier_omits_a_file(tmp_path: Path) -> None:
    _sidecars(tmp_path)
    verdicts_path = tmp_path / ".abuse-case-verdicts.json"
    verdicts = json.loads(verdicts_path.read_text())
    verdicts["verdicts"][0]["step_verdicts"][0]["evidence"] = {"excerpt": "confirmed by control-flow trace"}
    _write(verdicts_path, verdicts)

    assert mod.promote(tmp_path)[0] == 1
    created = json.loads((tmp_path / ".threats-merged.json").read_text())["threats"][-1]
    assert created["evidence"] == {"file": "src/template.ts", "line": 17}


@pytest.mark.parametrize(
    ("verifier_evidence", "expected"),
    [
        ({"file": "src/missing.ts", "line": 40, "excerpt": "eval(input)"}, {"file": "src/template.ts", "line": 17}),
        ({"file": "lib/run.py", "line": 3, "excerpt": "exec(payload)"}, {"file": "src/template.ts", "line": 17}),
        ({"file": "lib/run.py", "line": 3, "excerpt": "run(eval(code))"}, {"file": "lib/run.py", "line": 3}),
    ],
    ids=["file-not-in-repo", "excerpt-not-at-line", "excerpt-found"],
)
def test_verifier_location_wins_only_when_its_excerpt_is_in_the_code(
    tmp_path: Path, verifier_evidence: dict, expected: dict
) -> None:
    """A confirmed source probe never becomes a verified finding at a location
    the deterministic excerpt gate cannot find; the probe's own hit stands."""
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "lib").mkdir()
    (repo / "src" / "template.ts").write_text("\n" * 16 + "eval(input)\n")
    (repo / "lib" / "run.py").write_text("\n\nrun(eval(code))\n")
    _write(tmp_path / ".skill-config.json", {"repo_root": str(repo)})
    _sidecars(tmp_path)
    verdicts_path = tmp_path / ".abuse-case-verdicts.json"
    verdicts = json.loads(verdicts_path.read_text())
    verdicts["verdicts"][0]["step_verdicts"][0]["evidence"] = verifier_evidence
    _write(verdicts_path, verdicts)

    assert mod.promote(tmp_path)[0] == 1
    created = json.loads((tmp_path / ".threats-merged.json").read_text())["threats"][-1]
    assert created["evidence"] == expected


def _registry(tmp_path: Path, components: list[dict]) -> None:
    (tmp_path / "threat-model.yaml").write_text(
        yaml.safe_dump({"components": components}, sort_keys=False), encoding="utf-8"
    )


def _promoted_component(tmp_path: Path) -> tuple[str, str]:
    created = json.loads((tmp_path / ".threats-merged.json").read_text())["threats"][-1]
    return created["component_id"], created["component_name"]


def test_promoted_component_resolves_against_the_registry_not_a_hardcoded_name(tmp_path: Path) -> None:
    """Regression (juice-shop 2026-07-27): a step promoted from evidence under
    `frontend/` emitted the literal `frontend` while the registered id was
    `frontend-spa`. That phantom dangles the §8 Component link, and since
    promotion runs after the curing reclassify_components pass, the pre-export
    gate aborted the run."""
    _sidecars(tmp_path, evidence_file="frontend/src/app/login/login.component.ts")
    _registry(
        tmp_path,
        [
            {"id": "backend-api", "name": "Express REST API Backend", "paths": ["server.ts", "routes/**"]},
            {"id": "frontend-spa", "name": "Angular SPA Frontend", "paths": ["frontend/src/**"]},
        ],
    )

    assert mod.promote(tmp_path)[0] == 1

    assert _promoted_component(tmp_path) == ("frontend-spa", "Angular SPA Frontend")


def test_promoted_component_is_always_a_registered_id_even_without_a_glob_match(tmp_path: Path) -> None:
    """An evidence file no component glob claims must still land on a registered
    component — falling back to an invented id is what created the phantom."""
    _sidecars(tmp_path, evidence_file="Dockerfile")
    registered = [
        {"id": "express-backend", "name": "Express Backend", "paths": ["server.ts", "routes/**"]},
        {"id": "sqlite-database", "name": "SQLite Database", "paths": ["models/**"]},
    ]
    _registry(tmp_path, registered)

    assert mod.promote(tmp_path)[0] == 1

    component_id, _ = _promoted_component(tmp_path)
    assert component_id in {c["id"] for c in registered}


def test_overlapping_globs_resolve_to_the_most_specific_owner(tmp_path: Path) -> None:
    """Same tie-break as reclassify_components: the exact-path owner wins, so
    promotion and the curing pass agree instead of fighting over the threat."""
    _sidecars(tmp_path, evidence_file="routes/memory.ts")
    _registry(
        tmp_path,
        [
            {"id": "express-backend", "name": "Express Backend", "paths": ["server.ts", "routes/**"]},
            {"id": "file-upload-service", "name": "File Upload Service", "paths": ["routes/memory.ts"]},
        ],
    )

    assert mod.promote(tmp_path)[0] == 1

    assert _promoted_component(tmp_path) == ("file-upload-service", "File Upload Service")


def test_missing_registry_keeps_the_default_and_says_so(tmp_path: Path) -> None:
    """No yaml on disk (unit-test / pre-compose paths): promotion still works,
    but the unbound component is surfaced rather than passed off as resolved."""
    _sidecars(tmp_path, evidence_file="frontend/src/app/login/login.component.ts")

    count, notes = mod.promote(tmp_path)

    assert count == 1
    assert any("component registry unavailable" in n for n in notes)
    component_id, _ = _promoted_component(tmp_path)
    assert component_id == "backend-api"


# ---------------------------------------------------------------------------
# Business (descriptive) cases
# ---------------------------------------------------------------------------


def _business(tmp_path: Path, step: dict, *, chain_verdict: str, finding: dict | None = None) -> None:
    case = {"id": "AC-B-001", "kind": "descriptive", "title": "Requester approves their own request", "check": "c"}
    if finding is not None:
        case["finding"] = finding
    _write(
        tmp_path / ".threats-merged.json",
        {"version": 1, "generated_at": "2026-10-10T00:00:00Z", "threats": [{"t_id": "T-001", "title": "Other"}]},
    )
    _write(
        tmp_path / ".abuse-case-matches.json",
        {
            "schema_version": 1,
            "matches": [
                {
                    "abuse_case_id": "AC-B-001",
                    "kind": "descriptive",
                    "case": case,
                    "step_matches": [
                        {"step": 1, "label": "Check self-approval.", "match_basis": "descriptive", "evidence": None}
                    ],
                }
            ],
        },
    )
    _write(
        tmp_path / ".abuse-case-verdicts.json",
        {"verdicts": [{"abuse_case_id": "AC-B-001", "chain_verdict": chain_verdict, "step_verdicts": [step]}]},
    )


def _step(verdict: str, **extra: object) -> dict:
    return {
        "step": 1,
        "verdict": verdict,
        "state": "decided",
        "reason": "approve() never compares approver and requester",
        "evidence": {"file": "app/approvals/approve.py", "line": 12, "excerpt": "request.approve(user)"},
        "controls_found": [],
        **extra,
    }


def _promoted(tmp_path: Path) -> dict:
    return json.loads((tmp_path / ".threats-merged.json").read_text())["threats"][-1]


@pytest.mark.parametrize(
    ("finding", "expected"),
    [
        (
            {"cwe": "CWE-284", "stride": "Tampering", "severity": "High", "mitigation_title": "Separate duties"},
            ("CWE-284", "Tampering", "High", "Separate duties"),
        ),
        (None, ("CWE-840", "Elevation of Privilege", "Medium", "Prevent: Requester approves their own request")),
    ],
    ids=["declared", "defaults"],
)
def test_confirmed_business_case_becomes_a_confirmed_finding(tmp_path: Path, finding, expected) -> None:
    _business(tmp_path, _step("confirmed"), chain_verdict="fully_viable", finding=finding)

    assert mod.promote(tmp_path)[0] == 1
    created = _promoted(tmp_path)
    assert (created["cwe"], created["stride"], created["risk"], created["mitigation_title"]) == expected
    assert created["evidence_tier"] == "confirmed-exploitable"
    assert created["evidence"] == {"file": "app/approvals/approve.py", "line": 12}
    assert created["title"] == "Requester approves their own request"
    merged_schema = yaml.safe_load((ROOT / "schemas" / "threats-merged.schema.yaml").read_text())
    jsonschema.Draft202012Validator(merged_schema).validate(
        {"version": 1, "generated_at": "2026-10-10T00:00:00Z", "threats": [created]}
    )
    match = json.loads((tmp_path / ".abuse-case-matches.json").read_text())["matches"][0]
    assert match["matched_finding_ids"] == [created["t_id"]]
    # A rerun binds to the same finding instead of promoting it again.
    assert mod.promote(tmp_path)[0] == 0


def test_indicated_business_case_becomes_an_unproven_finding_at_the_same_severity(tmp_path: Path) -> None:
    _business(tmp_path, _step("inconclusive"), chain_verdict="inconclusive", finding={"severity": "High"})

    assert mod.promote(tmp_path)[0] == 1
    created = _promoted(tmp_path)
    assert created["evidence_tier"] == "insecure-practice"
    assert (created["evidence_check"], created["evidence_basis"]) == ("ambiguous", "ambiguous")
    assert created["risk"] == "High"
    assert created["scenario"] == "approve() never compares approver and requester"
    sys.path.insert(0, str(ROOT / "scripts"))
    from shared._finding_state import is_confirmed  # type: ignore[import-not-found]

    assert not is_confirmed(created)


@pytest.mark.parametrize(
    ("step", "chain_verdict"),
    [
        (_step("inconclusive", evidence=None), "inconclusive"),
        (_step("inconclusive", controls_found=["approver != requester"]), "inconclusive"),
        (_step("inconclusive", state="pending"), "inconclusive"),
        (_step("refuted"), "inconclusive"),
        (_step("blocked"), "mitigated"),
        (_step("confirmed", controls_found=["role check"]), "partially_blocked"),
        (_step("confirmed", matched_finding_id="T-001"), "fully_viable"),
        (_step("inconclusive", matched_finding_id="T-001"), "inconclusive"),
    ],
    ids=[
        "no-citation",
        "control-found",
        "pending",
        "refuted",
        "blocked",
        "partially-blocked",
        "confirmed-bound-to-finding",
        "indication-bound-to-finding",
    ],
)
def test_business_case_without_confirmation_or_indication_is_not_promoted(
    tmp_path: Path, step: dict, chain_verdict: str
) -> None:
    _business(tmp_path, step, chain_verdict=chain_verdict)

    assert mod.promote(tmp_path)[0] == 0
    assert [t["t_id"] for t in json.loads((tmp_path / ".threats-merged.json").read_text())["threats"]] == ["T-001"]


def test_business_case_binds_to_the_finding_already_at_its_location(tmp_path: Path) -> None:
    _business(tmp_path, _step("confirmed"), chain_verdict="fully_viable", finding={"cwe": "CWE-639"})
    _with_existing_finding(tmp_path, cwe="CWE-639", evidence={"file": "app/approvals/approve.py", "line": 12})

    assert mod.promote(tmp_path)[0] == 0
    step = json.loads((tmp_path / ".abuse-case-matches.json").read_text())["matches"][0]["step_matches"][0]
    assert (step["matched_finding_id"], step["match_basis"]) == ("T-001", "finding")


@pytest.mark.parametrize("verdict", ["confirmed", "inconclusive"])
def test_a_finding_the_verifier_cites_is_bound_in_the_match_sidecar(tmp_path: Path, verdict: str) -> None:
    """Triage reads chain membership from the match sidecar; a business case
    the verifier bound to a finding must appear there, not only in its verdict."""
    chain = "fully_viable" if verdict == "confirmed" else "inconclusive"
    _business(tmp_path, _step(verdict, matched_finding_id="T-001"), chain_verdict=chain)

    assert mod.promote(tmp_path)[0] == 0
    match = json.loads((tmp_path / ".abuse-case-matches.json").read_text())["matches"][0]
    assert match["step_matches"][0]["matched_finding_id"] == "T-001"
    assert match["matched_finding_ids"] == ["T-001"]


def test_a_cited_finding_that_is_refuted_or_unknown_is_not_bound(tmp_path: Path) -> None:
    _business(tmp_path, _step("confirmed", matched_finding_id="T-404"), chain_verdict="fully_viable")
    _with_existing_finding(tmp_path, evidence_check="refuted")
    verdicts = json.loads((tmp_path / ".abuse-case-verdicts.json").read_text())
    verdicts["verdicts"][0]["step_verdicts"][0]["matched_finding_id"] = "T-001"
    _write(tmp_path / ".abuse-case-verdicts.json", verdicts)

    mod.promote(tmp_path)
    match = json.loads((tmp_path / ".abuse-case-matches.json").read_text())["matches"][0]
    assert "T-001" not in match["matched_finding_ids"]


def _repo_with_approval(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "app" / "approvals").mkdir(parents=True)
    (repo / "app" / "approvals" / "approve.py").write_text("\n" * 11 + "request.approve(user)\n")
    _write(tmp_path / ".skill-config.json", {"repo_root": str(repo)})


@pytest.mark.parametrize(
    ("existing", "evidence", "expected"),
    [
        ({"evidence_check": "ambiguous", "evidence_basis": "ambiguous"}, {}, "verified"),
        ({"evidence_check": "unchecked"}, {}, "verified"),
        ({"evidence_check": "ambiguous"}, {"excerpt": "request.reject(user)"}, "ambiguous"),
        ({"evidence_check": "ambiguous"}, {"file": "app/other.py"}, "ambiguous"),
        ({"evidence_check": "refuted", "evidence_basis": "refuted"}, {}, "refuted"),
    ],
    ids=["ambiguous", "unchecked", "excerpt-not-in-code", "other-file", "refuted"],
)
def test_a_confirmed_step_verifies_the_finding_it_cites(tmp_path: Path, existing, evidence, expected) -> None:
    _repo_with_approval(tmp_path)
    step = _step("confirmed", matched_finding_id="T-001")
    step["evidence"] = {**step["evidence"], **evidence}
    _business(tmp_path, step, chain_verdict="fully_viable")
    _with_existing_finding(
        tmp_path,
        cwe="CWE-639",
        evidence={"file": "app/approvals/approve.py", "line": 12},
        evidence_tier="insecure-practice",
        **existing,
    )

    mod.promote(tmp_path)
    finding = json.loads((tmp_path / ".threats-merged.json").read_text())["threats"][0]
    assert finding["evidence_check"] == expected
    if expected == "verified":
        assert finding["evidence_basis"] == "llm-verified"
    assert finding["evidence_tier"] == "insecure-practice"


def test_a_step_does_not_verify_a_finding_with_further_locations(tmp_path: Path) -> None:
    """One step reads one location, so it cannot settle what the review left open at the others (REQ-008)."""
    _repo_with_approval(tmp_path)
    _business(tmp_path, _step("confirmed", matched_finding_id="T-001"), chain_verdict="fully_viable")
    _with_existing_finding(
        tmp_path,
        evidence={"file": "app/approvals/approve.py", "line": 12},
        instances=[
            {"file": "app/approvals/approve.py", "line": 12},
            {"file": "app/approvals/other.py", "line": 3},
        ],
        evidence_check="ambiguous",
        evidence_basis="ambiguous",
        evidence_review_unproven={"reason": "The route registration is not in the supplied source."},
    )

    mod.promote(tmp_path)
    finding = json.loads((tmp_path / ".threats-merged.json").read_text())["threats"][0]
    assert finding["evidence_check"] == "ambiguous"
    assert finding["evidence_review_unproven"]["reason"].startswith("The route registration")


def test_a_step_that_verifies_a_finding_clears_the_open_review_reason(tmp_path: Path) -> None:
    _repo_with_approval(tmp_path)
    _business(tmp_path, _step("confirmed", matched_finding_id="T-001"), chain_verdict="fully_viable")
    _with_existing_finding(
        tmp_path,
        evidence={"file": "app/approvals/approve.py", "line": 12},
        evidence_check="ambiguous",
        evidence_review_unproven={"reason": "The route registration is not in the supplied source."},
    )

    document = json.loads((tmp_path / ".abuse-case-verdicts.json").read_text())
    original = json.loads((tmp_path / ".threats-merged.json").read_text())["threats"][0]
    path = tmp_path / "repo/app/approvals/approve.py"
    path.write_text(path.read_text() + "app.post('/approve', authorized, handle)\n")
    document["verdicts"][0]["step_verdicts"][0]["finding_review"] = {
        "finding_id": "T-001",
        "verdict": "verified",
        "reason": "The complete claimed path is present.",
        "condition_resolution": "The newly read registration establishes the caller's access.",
        "reviewed_claim": mod.claim_for_review(original),
        "evidence": [
            {"file": "app/approvals/approve.py", "line": 12, "excerpt": "request.approve(user)"},
            {"file": "app/approvals/approve.py", "line": 13, "excerpt": "app.post('/approve', authorized, handle)"},
        ],
    }
    _write(tmp_path / ".abuse-case-verdicts.json", document)

    mod.promote(tmp_path)
    finding = json.loads((tmp_path / ".threats-merged.json").read_text())["threats"][0]
    assert finding["evidence_check"] == "verified"
    assert "evidence_review_unproven" not in finding


@pytest.mark.parametrize("with_review", [False, True])
def test_confirmed_case_step_does_not_clear_an_unaddressed_review_condition(tmp_path, with_review):
    _repo_with_approval(tmp_path)
    _business(tmp_path, _step("confirmed", matched_finding_id="T-001"), chain_verdict="fully_viable")
    _with_existing_finding(
        tmp_path,
        evidence={"file": "app/approvals/approve.py", "line": 12},
        evidence_check="ambiguous",
        evidence_basis="ambiguous",
        evidence_review_unproven={"reason": "The caller's authorization is unknown."},
    )
    if with_review:
        finding = json.loads((tmp_path / ".threats-merged.json").read_text())["threats"][0]
        document = json.loads((tmp_path / ".abuse-case-verdicts.json").read_text())
        document["verdicts"][0]["step_verdicts"][0]["finding_review"] = {
            "finding_id": "T-001",
            "verdict": "verified",
            "reason": "The same sink still exists.",
            "condition_resolution": "The condition is said to be resolved without supporting source.",
            "reviewed_claim": mod.claim_for_review(finding),
            "evidence": [{"file": "app/approvals/approve.py", "line": 12, "excerpt": "request.approve(user)"}],
        }
        _write(tmp_path / ".abuse-case-verdicts.json", document)
    mod.promote(tmp_path)
    finding = json.loads((tmp_path / ".threats-merged.json").read_text())["threats"][0]
    assert finding["evidence_check"] == "ambiguous"
    assert finding["evidence_review_unproven"]["reason"] == "The caller's authorization is unknown."


@pytest.mark.parametrize("changed_claim", [False, True])
def test_explicit_case_review_propagates_a_contradiction_only_to_its_exact_claim(tmp_path, changed_claim):
    _repo_with_approval(tmp_path)
    _business(tmp_path, _step("refuted", matched_finding_id="T-001"), chain_verdict="inconclusive")
    _with_existing_finding(
        tmp_path,
        evidence={"file": "app/approvals/approve.py", "line": 12},
        evidence_check="verified",
        evidence_basis="llm-verified",
    )
    original = json.loads((tmp_path / ".threats-merged.json").read_text())["threats"][0]
    claim = mod.claim_for_review(original)
    if changed_claim:
        claim["scenario"] = "An unrelated operation"
    document = json.loads((tmp_path / ".abuse-case-verdicts.json").read_text())
    document["verdicts"][0]["step_verdicts"][0]["finding_review"] = {
        "finding_id": "T-001",
        "verdict": "refuted",
        "reason": "The claimed operation is protected.",
        "condition_resolution": None,
        "reviewed_claim": claim,
        "evidence": [{"file": "app/approvals/approve.py", "line": 12, "excerpt": "request.approve(user)"}],
    }
    _write(tmp_path / ".abuse-case-verdicts.json", document)
    mod.promote(tmp_path)
    finding = json.loads((tmp_path / ".threats-merged.json").read_text())["threats"][0]
    assert ("evidence_review_contradicted" in finding) is not changed_claim
    assert finding["evidence_check"] == ("verified" if changed_claim else "ambiguous")


@pytest.mark.parametrize(
    ("claimed", "evidence_file", "expected_check", "expected_tier"),
    [
        ("confirmed-exploitable", "app/approvals/approve.py", "verified", "confirmed-exploitable"),
        ("insecure-practice", "app/approvals/approve.py", "verified", "insecure-practice"),
        (None, "app/approvals/approve.py", "verified", "insecure-practice"),
        # The step cites another file, so the review stays open and so does the lowered tier.
        ("confirmed-exploitable", "app/other.py", "ambiguous", "insecure-practice"),
    ],
    ids=["claimed-exploitable", "claimed-practice", "no-claim", "review-stays-open"],
)
def test_a_step_that_settles_an_open_review_restores_the_tier_that_review_lowered(
    tmp_path: Path, claimed, evidence_file, expected_check, expected_tier
) -> None:
    """An open review lowers a claimed tier; the step that settles the review takes that back.
    A producer that never claimed exploitation gets no such claim from a step (REQ-008)."""
    _repo_with_approval(tmp_path)
    _business(tmp_path, _step("confirmed", matched_finding_id="T-001"), chain_verdict="fully_viable")
    _with_existing_finding(
        tmp_path,
        evidence={"file": evidence_file, "line": 12},
        evidence_check="ambiguous",
        evidence_tier="insecure-practice",
        **({"claimed_tier": claimed} if claimed else {}),
    )

    mod.promote(tmp_path)
    finding = json.loads((tmp_path / ".threats-merged.json").read_text())["threats"][0]
    assert finding["evidence_check"] == expected_check
    assert finding["evidence_tier"] == expected_tier


def test_a_confirmed_technical_step_verifies_its_matched_finding(tmp_path: Path) -> None:
    """The same rule holds when the matcher, not the verifier, made the binding."""
    _repo_with_approval(tmp_path)
    _business(tmp_path, _step("confirmed"), chain_verdict="fully_viable")
    matches = json.loads((tmp_path / ".abuse-case-matches.json").read_text())
    matches["matches"][0].pop("kind")
    matches["matches"][0]["step_matches"][0].update(match_basis="finding", matched_finding_id="T-001")
    _write(tmp_path / ".abuse-case-matches.json", matches)
    _with_existing_finding(
        tmp_path, evidence={"file": "app/approvals/approve.py", "line": 12}, evidence_check="ambiguous"
    )

    mod.promote(tmp_path)
    assert json.loads((tmp_path / ".threats-merged.json").read_text())["threats"][0]["evidence_check"] == "verified"


def test_a_confirmed_business_case_is_promoted_despite_an_insufficient_check_beside_it(tmp_path: Path) -> None:
    _business(tmp_path, _step("confirmed", controls_found=["role check only"]), chain_verdict="fully_viable")

    assert mod.promote(tmp_path)[0] == 1
    assert _promoted(tmp_path)["evidence_tier"] == "confirmed-exploitable"


def test_access_control_business_cases_rate_like_their_technical_counterpart() -> None:
    """An ownership or privilege business case promotes at the severity the
    technical catalog gives the same weakness, not at the Medium default."""
    business = yaml.safe_load((ROOT / "data" / "abuse-cases" / "business.yaml").read_text())["abuse_cases"]
    technical = yaml.safe_load((ROOT / "data" / "abuse-cases" / "technical.yaml").read_text())["abuse_cases"]
    technical_severity = {
        step["finding"]["cwe"]: step["finding"]["severity"] for case in technical for step in case["chain"]
    }
    by_id = {case["id"]: case for case in business}

    for case_id in ("AC-B-001", "AC-B-002", "AC-B-007"):
        assert mod._descriptive_metadata(by_id[case_id])["severity"] == "High", case_id
    assert technical_severity["CWE-639"] == mod._descriptive_metadata(by_id["AC-B-001"])["severity"]


@pytest.mark.parametrize("explicit", [False, True])
def test_case_confirmation_does_not_resolve_unknown_injection_source(tmp_path, explicit):
    _repo_with_approval(tmp_path)
    _business(tmp_path, _step("confirmed", matched_finding_id="T-001"), chain_verdict="fully_viable")
    _with_existing_finding(
        tmp_path,
        cwe="CWE-89",
        evidence={"file": "app/approvals/approve.py", "line": 12},
        evidence_check="ambiguous",
        evidence_tier="insecure-practice",
        claimed_tier="confirmed-exploitable",
        input_source={"kind": "unknown", "reason": "The caller was not served."},
    )
    if explicit:
        verdicts = json.loads((tmp_path / ".abuse-case-verdicts.json").read_text())
        original = json.loads((tmp_path / ".threats-merged.json").read_text())["threats"][0]
        verdicts["verdicts"][0]["step_verdicts"][0]["finding_review"] = {
            "finding_id": "T-001",
            "verdict": "verified",
            "reviewed_claim": mod.claim_for_review(original),
            "evidence": [{"file": "app/approvals/approve.py", "line": 12, "excerpt": "request.approve(user)"}],
        }
        _write(tmp_path / ".abuse-case-verdicts.json", verdicts)
    mod.promote(tmp_path)
    finding = json.loads((tmp_path / ".threats-merged.json").read_text())["threats"][0]
    assert finding["evidence_tier"] == "insecure-practice"
    assert finding["input_source"]["kind"] == "unknown"


def test_case_confirmation_respects_safeguards_on_the_same_path():
    finding = dict(
        claimed_tier="confirmed-exploitable",
        evidence_tier="insecure-practice",
        input_source=dict(
            kind="outside",
            values=[
                dict(kind="outside", safeguard="effective"),
                dict(kind="constant", safeguard="absent"),
            ],
        ),
    )
    mod._confirm_reviewed_finding(finding)
    assert finding["evidence_tier"] == "insecure-practice"
    finding["input_source"]["values"][0]["safeguard"] = "ineffective"
    mod._confirm_reviewed_finding(finding)
    assert finding["evidence_tier"] == "confirmed-exploitable"
