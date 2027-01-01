"""Checks the recorded full Juice Shop run (Analyzer plus Verifier) in tests/fixtures/full-run/."""

import hashlib
import json
from pathlib import Path

import yaml

from appsec_verifier.loader import plans_from, read_assessment

RUN = Path(__file__).parent / "fixtures" / "full-run" / "juice-shop-20261209"
REPORT = RUN / "assessment" / "appsec-assessment.yaml"


def _verification() -> dict:
    return yaml.safe_load((RUN / "verification" / "verification.yaml").read_text(encoding="utf-8"))


def _annotations() -> dict:
    return json.loads((RUN / "analyzer-verification.json").read_text(encoding="utf-8"))


def test_loader_reads_every_finding():
    doc = read_assessment(REPORT)
    plans = plans_from(doc)
    assert len(doc["threats"]) == len(plans) == 123
    assert [p.id for p in plans] == [t["id"] for t in doc["threats"]]


def test_verifier_files_refer_to_this_report():
    digest = hashlib.sha256(REPORT.read_bytes()).hexdigest()
    assert _verification()["meta"]["source_assessment_sha256"] == digest
    assert _annotations()["meta"]["source_assessment_sha256"] == digest


def test_recorded_verdicts_match_current_match_keys():
    plans = {p.id: p for p in plans_from(read_assessment(REPORT))}
    verification = _verification()
    annotations = _annotations()["annotations"]

    assert len(annotations) == len(verification["results"]) == verification["meta"]["summary"]["total"]
    for annotation in annotations:
        assert annotation["match_key"] == plans[annotation["finding_id"]].match_key, annotation["finding_id"]
    for result in verification["results"]:
        ref = result["finding_ref"]
        assert ref["match_key"] == plans[ref["id"]].match_key, ref["id"]


def test_fixture_holds_no_local_paths():
    for path in RUN.rglob("*"):
        if path.is_file():
            assert "/home/" not in path.read_text(encoding="utf-8"), path
