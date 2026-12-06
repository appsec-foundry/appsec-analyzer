"""`assess` with several catalogs, end to end through the offline controller and the fake Claude CLI.

Each test is a full controller run of about 40 seconds; run them by name.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import yaml

from tests.test_controller_e2e import _assert_published, _calls, _headless, _system

ROOT = Path(__file__).resolve().parents[1]
OSCAL = ROOT / "examples" / "brennholt-appsec-catalog.oscal.json"

GUIDELINES = {
    "description": "Secure coding guidelines",
    "categories": [
        {
            "id": "scg-auth",
            "title": "Secure coding: authentication",
            "requirements": [
                {"id": "SCG-AUTH-1", "priority": "MUST", "text": "Hash stored passwords with a slow key derivation."},
                {"id": "SCG-AUTH-2", "priority": "SHOULD", "text": "Expire sessions after inactivity."},
            ],
        }
    ],
}
BLUEPRINTS = {
    "description": "Implementation blueprints",
    "categories": [],
    "blueprints": [
        {
            "id": "BP-LOGIN",
            "title": "Login blueprint",
            "sections": [
                {"title": "Password storage", "content": "Use Argon2id.", "references": [{"id": "SCG-AUTH-1"}]},
                {"title": "Sign-in", "content": "Use the central identity provider.", "references": ["iam-1.1"]},
                {"title": "Retired rule", "content": "Old guidance.", "references": ["GONE-9"]},
            ],
        }
    ],
}


def _catalogs(tmp_path: Path) -> tuple[Path, Path]:
    directory = tmp_path / "catalogs"
    directory.mkdir()
    guidelines = directory / "secure-coding.yaml"
    guidelines.write_text(yaml.safe_dump(GUIDELINES), encoding="utf-8")
    blueprints = directory / "blueprints.yaml"
    blueprints.write_text(yaml.safe_dump(BLUEPRINTS), encoding="utf-8")
    return guidelines, blueprints


def test_assess_maps_guidelines_blueprints_and_an_oscal_catalog_as_one_set(tmp_path):
    guidelines, blueprints = _catalogs(tmp_path)
    argv, env, out, _ = _system(tmp_path, ("solo",))
    sources = [arg for path in (guidelines, OSCAL, blueprints) for arg in ("--requirements", str(path))]
    result = _headless(argv, env, *sources)
    assert result.returncode == 0, result.stdout[-2000:] + result.stderr[-2000:]
    assert "Traceback" not in result.stderr
    _assert_published(out, 1)

    model = yaml.safe_load((out / "appsec-assessment.yaml").read_text())
    assert model["meta"]["check_requirements"] is True
    provenance = model["requirements_provenance"]
    assert provenance["count"] == 31
    assert "converted_from" not in provenance
    catalogs = provenance["catalogs"]
    assert [c["label"] for c in catalogs] == ["secure-coding.yaml", OSCAL.name, "blueprints.yaml"]
    assert [c["format"] for c in catalogs] == ["analyzer", "oscal-catalog", "analyzer"]
    assert [(c["requirements"], c["blueprints"]) for c in catalogs] == [(2, 0), (29, 0), (0, 1)]
    for entry, path in zip(catalogs, (guidelines, OSCAL, blueprints), strict=True):
        assert entry["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    assert provenance["unresolved_blueprint_references"] == {"count": 1, "ids": ["GONE-9"]}

    report = (out / "appsec-assessment.md").read_text()
    assert (
        "- Source: 3 combined catalogs; 31 requirements in 9 categories, plus 1 blueprint guidance entries." in report
    )
    assert (
        "  - `secure-coding.yaml` (Analyzer catalog “Secure coding guidelines”): 2 requirements, 0 blueprints" in report
    )
    assert f"  - `{OSCAL.name}` (OSCAL catalog" in report
    assert "1 reference(s) name no requirement in any supplied catalog (GONE-9)" in report
    for requirement in ("SCG-AUTH-1", "iam-1.1"):
        assert requirement in report
    # No directory of a supplied catalog reaches the published results.
    published = report + (out / "appsec-assessment.yaml").read_text()
    assert str(guidelines.parent) not in published


def test_assess_stops_before_any_model_call_when_one_catalog_fails(tmp_path):
    guidelines, _ = _catalogs(tmp_path)
    argv, env, out, state = _system(tmp_path, ("solo",))
    result = _headless(argv, env, "--requirements", str(guidelines), "--requirements", str(tmp_path / "missing.yaml"))
    assert result.returncode != 0
    assert "missing.yaml" in result.stderr and "Traceback" not in result.stderr
    assert not _calls(state)
    assert not (out / "appsec-assessment.md").exists()
