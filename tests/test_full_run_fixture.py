"""Checks the recorded full Juice Shop run (Analyzer plus Verifier)."""

import hashlib
import json
from pathlib import Path

import yaml
from validators.validate_intermediate import validate_threat_model_output

RUN = Path(__file__).parent / "fixtures" / "full-run" / "juice-shop-20261209"
REPORT = RUN / "assessment" / "appsec-assessment.yaml"


def _report() -> dict:
    return yaml.safe_load(REPORT.read_text(encoding="utf-8"))


def test_report_passes_final_output_validation():
    valid, errors = validate_threat_model_output(_report())
    assert valid, errors[:10]


def test_verifier_files_refer_to_this_report():
    digest = hashlib.sha256(REPORT.read_bytes()).hexdigest()
    verification = yaml.safe_load((RUN / "verification" / "verification.yaml").read_text(encoding="utf-8"))
    annotations = json.loads((RUN / "analyzer-verification.json").read_text(encoding="utf-8"))
    assert verification["meta"]["source_assessment_sha256"] == digest
    assert annotations["meta"]["source_assessment_sha256"] == digest


def test_every_verdict_names_an_existing_finding():
    threats = {threat["id"] for threat in _report()["threats"]}
    verification = yaml.safe_load((RUN / "verification" / "verification.yaml").read_text(encoding="utf-8"))
    annotations = json.loads((RUN / "analyzer-verification.json").read_text(encoding="utf-8"))["annotations"]

    assert annotations
    for annotation in annotations:
        assert annotation["finding_id"] in threats, annotation["finding_id"]
    for result in verification["results"]:
        assert result["finding_ref"]["id"] in threats, result["finding_ref"]["id"]
    assert len(annotations) == len(verification["results"]) == verification["meta"]["summary"]["total"]


def test_fixture_holds_no_local_paths():
    for path in RUN.rglob("*"):
        if path.is_file():
            assert "/home/" not in path.read_text(encoding="utf-8"), path
