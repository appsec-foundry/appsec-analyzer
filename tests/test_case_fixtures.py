"""Fixtures with and without the weakness for each verified test case (REQ-040).

Every test case of an aspect that a depth verifies has `vulnerable/` and `safe/` code under its
`fixtures` path. The safe code builds the same feature without the weakness, so the test case
applies to both. Without a model, the vulnerable code must also give the test case candidates
where it names starting point facts. Whether the model tells the two apart is a recorded-response
evaluation, which these tests do not run.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest
import yaml
from analyzers.route_inventory import build_inventory
from model import case_candidates as cc
from model.case_outcomes import load_catalog

ROOT = Path(__file__).resolve().parents[1]
VARIANTS = ("vulnerable", "safe")


def _verified_cases() -> list[dict]:
    depths = yaml.safe_load((ROOT / "data" / "assessment-depths.yaml").read_text(encoding="utf-8"))["depths"]
    aspects = {aspect for depth in depths.values() for aspect in depth["verify"]}
    return [case for case in load_catalog()["test_cases"] if case["aspect"] in aspects and case["mode"] != "rules"]


VERIFIED = _verified_cases()


def _language_variants() -> list[tuple[dict, str]]:
    """Further languages of a pair, each a subdirectory of the item's fixtures with its own pair."""
    return [
        (case, language.name)
        for case in VERIFIED
        for language in sorted((ROOT / case["fixtures"]).iterdir())
        if language.is_dir() and language.name not in VARIANTS
    ]


def _facts(case: dict, variant: str, tmp_path: Path, language: str = "") -> dict:
    # The scanners skip directories named tests or fixtures, so each fixture is read from a copy.
    root = shutil.copytree(ROOT / case["fixtures"] / language / variant, tmp_path / language / variant)
    files = sorted(path.relative_to(root).as_posix() for path in root.rglob("*") if path.is_file())
    return cc.route_facts(root, build_inventory(root), [], components={"app": files})


def test_verified_aspects_have_test_cases():
    assert VERIFIED


@pytest.mark.parametrize("case", VERIFIED, ids=lambda case: case["id"])
def test_every_verified_test_case_has_code_with_and_without_the_weakness(case):
    for variant in VARIANTS:
        directory = ROOT / case["fixtures"] / variant
        assert directory.is_dir() and any(path.is_file() for path in directory.rglob("*")), f"{directory} is empty"


@pytest.mark.parametrize("variant", VARIANTS)
@pytest.mark.parametrize("case", VERIFIED, ids=lambda case: case["id"])
def test_the_test_case_applies_to_its_fixture_by_its_own_signal(case, variant, tmp_path):
    applies, reason = cc.applies(case, _facts(case, variant, tmp_path), "app")
    # A signal without an evaluator also applies; the fixture must show one of the case's own signals.
    assert applies and reason in {cc.APPLIES_REASONS[entry["signal"]] for entry in case["applies_when"]}, reason


@pytest.mark.parametrize("case", [c for c in VERIFIED if c["starting_points"].get("facts")], ids=lambda c: c["id"])
def test_the_vulnerable_fixture_gives_the_test_case_candidates(case, tmp_path):
    facts = _facts(case, "vulnerable", tmp_path)
    assert cc.starting_candidates(case, "app", facts, [])["candidates"]


LANGUAGES = _language_variants()


def test_java_pairs_exist_for_commands_and_deserialization():
    assert {(case["id"], language) for case, language in LANGUAGES} >= {
        ("TC-INPUT-03", "java"),
        ("TC-INPUT-06", "java"),
    }


@pytest.mark.parametrize("variant", VARIANTS)
@pytest.mark.parametrize(
    ("case", "language"), LANGUAGES, ids=lambda value: value["id"] if isinstance(value, dict) else value
)
def test_a_language_variant_applies_by_its_own_signal(case, language, variant, tmp_path):
    applies, reason = cc.applies(case, _facts(case, variant, tmp_path, language), "app")
    assert applies and reason in {cc.APPLIES_REASONS[entry["signal"]] for entry in case["applies_when"]}, reason


@pytest.mark.parametrize(
    ("case", "language"), LANGUAGES, ids=lambda value: value["id"] if isinstance(value, dict) else value
)
def test_a_vulnerable_language_variant_gives_the_test_case_candidates(case, language, tmp_path):
    facts = _facts(case, "vulnerable", tmp_path, language)
    assert cc.starting_candidates(case, "app", facts, [])["candidates"]


@pytest.mark.parametrize(
    ("case_id", "kind", "call"),
    [("TC-INPUT-03", "command", "parseExpression("), ("TC-INPUT-06", "parser", "activateDefaultTyping(")],
)
def test_java_evaluators_and_polymorphic_binding_are_starting_points(case_id, kind, call, tmp_path):
    """SpEL and Jackson default typing mark a site of their own, not only through a neighbouring call."""
    case = next(row for row in VERIFIED if row["id"] == case_id)
    facts = _facts(case, "vulnerable", tmp_path, "java")
    (source,) = (ROOT / case["fixtures"] / "java" / "vulnerable").glob("*.java")
    lines = source.read_text(encoding="utf-8").splitlines()
    expected = [source.name, next(number for number, line in enumerate(lines, 1) if call in line)]
    assert expected in facts["sites"][kind]


@pytest.mark.parametrize("case_id", ["TC-INPUT-01", "TC-DATA-01", "TC-AI-03"])
def test_location_alone_cannot_bypass_review(case_id, tmp_path):
    from model import case_outcomes, merge_threats

    case = next(row for row in VERIFIED if row["id"] == case_id)
    facts = _facts(case, "safe", tmp_path)
    (start,) = cc.starting_candidates(case, "app", facts, [])["candidates"]
    # Supply a deliberately incorrect classification on an actual safe site.
    claim = {
        "candidate_id": start["candidate_id"],
        "origin": "pre-check",
        "status": "weakness",
        "finding_ids": ["TCF-001"],
    }
    answer = {"test_case_id": case_id, "candidates": [claim], "proposed_outcome": "finding", "reason": "test"}
    finding = {"local_id": "TCF-001", "candidate_ids": [claim["candidate_id"]], "test_case_ids": [case_id]}
    result = case_outcomes.investigation_results(
        {"test_cases": [answer], "findings": [finding]}, "app", precheck={case_id: [start]}, facts=facts
    )
    row = result["results"][0]
    assert row["post_checks"][0]["result"] == "confirmed"
    assert row["evidence_basis"] == "model"
    pending = {
        **result["findings"]["TCF-001"],
        "local_id": "TCF-001",
        "evidence_tier": "confirmed-exploitable",
        "cvss_v4": {"score": 8.0},
        "component_id": "app",
        "found_by": ["verification"],
        "cwe": case["cwe"][0],
        "evidence": start["anchor"],
        "verification": {"finding_ids": ["TCF-001"], "test_case_ids": [case_id]},
    }
    calls = []

    def review(ids):
        calls.extend(ids)
        return {}

    (merged,) = merge_threats._join_verification([], [pending], review=review)
    assert calls == ["TCF-001"]
    assert merged["evidence_check"] == "ambiguous"
    assert merged["evidence_tier"] == "insecure-practice" and "cvss_v4" not in merged
