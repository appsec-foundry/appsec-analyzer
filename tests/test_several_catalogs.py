"""Several requirements catalogs: checked one by one, then combined into one set, never half-read."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path

import pytest
import requirements.catalog_formats as cf
import yaml
from model.build_threat_model_yaml import build_requirements_provenance
from orchestrator import assessment_context as context
from renderers import compose_threat_model as compose
from requirements.requirements_state import validate_catalog
from runtime import resolve_config
from test_requirements_audit_cli import FakeHost, _fixture, _oscal

from appsec_analyzer import cli
from appsec_analyzer.catalogs import read_catalogs
from appsec_analyzer.requirements_audit import audit_repository

REPO_ROOT = Path(__file__).parent.parent
FETCH = REPO_ROOT / "scripts" / "requirements" / "fetch_requirements.py"

GUIDELINES = {
    "description": "Secure coding guidelines",
    "categories": [
        {
            "id": "auth",
            "title": "Authentication",
            "requirements": [{"id": "SCG-AUTH-1", "priority": "MUST", "text": "Hash passwords with a slow KDF."}],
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
                {"title": "Access checks", "content": "Check ownership.", "references": ["ac-1", "GONE-9"]},
            ],
        }
    ],
}
OSCAL = {
    "catalog": {
        "metadata": {"title": "Web baseline", "version": "1.2", "oscal-version": "1.1.2"},
        "groups": [
            {
                "id": "auth",
                "title": "Access Control",
                "controls": [{"id": "ac-1", "parts": [{"name": "statement", "prose": "Protect account reads."}]}],
            }
        ],
    }
}


def _write(tmp_path: Path, name: str, document: dict) -> Path:
    path = tmp_path / name
    path.write_text(json.dumps(document) if name.endswith(".json") else yaml.safe_dump(document), encoding="utf-8")
    return path


def _parts(*documents: tuple[str, dict]) -> list[tuple[str, bytes, dict]]:
    parts = []
    for label, document in documents:
        raw = json.dumps(document).encode() if "catalog" in document else yaml.safe_dump(document).encode()
        body, info = cf.normalize(raw)
        parts.append((label, body, info))
    return parts


def test_catalogs_are_combined_and_a_blueprint_applies_to_requirements_from_another_file():
    body, info = cf.combine(
        _parts(("guidelines.yaml", GUIDELINES), ("web.json", OSCAL), ("blueprints.yaml", BLUEPRINTS))
    )
    assert validate_catalog(body)[0] == []
    combined = yaml.safe_load(body)
    assert [c["id"] for c in combined["categories"]] == ["auth", "auth-2"]
    assert [c["catalog"] for c in combined["categories"]] == ["guidelines.yaml", "web.json"]
    assert combined["blueprints"][0]["catalog"] == "blueprints.yaml"
    assert set(combined) == {"source", "description", "categories", "blueprints"}
    assert info["format"] == cf.FORMAT_COMBINED and info["requirements"] == 2 and info["blueprints"] == 1
    assert info["source_sha256"] == hashlib.sha256(body).hexdigest()
    oscal = info["catalogs"][1]
    assert oscal["format"] == cf.FORMAT_OSCAL and oscal["title"] == "Web baseline" and oscal["version"] == "1.2"
    assert info["catalogs"][0]["title"] == "Secure coding guidelines"
    assert info["unresolved_references"] == 1 and info["unresolved_reference_ids"] == ["GONE-9"]

    from requirements import requirements_trace

    sections = requirements_trace.sections_by_requirement(combined, limit=500)
    assert [s.blueprint_id for s in sections["SCG-AUTH-1"]] == ["BP-LOGIN"]
    assert [s.blueprint_id for s in sections["ac-1"]] == ["BP-LOGIN"]
    lines = cf.describe_combined(info)
    assert lines[1].startswith('web.json: OSCAL catalog "Web baseline" 1.2, 1 requirements')
    assert lines[-1] == "1 blueprint references name no requirement in any catalog: GONE-9"


@pytest.mark.parametrize(
    "second, message",
    [
        ({"categories": [{"id": "x", "requirements": [{"id": "SCG-AUTH-1", "text": "t"}]}]}, "requirement ID"),
        ({"categories": [], "blueprints": [{"id": "BP-LOGIN"}]}, "blueprint ID"),
    ],
)
def test_an_id_in_two_catalogs_is_refused_with_both_files(second, message):
    first = {**GUIDELINES, "blueprints": [{"id": "BP-LOGIN"}]}
    with pytest.raises(cf.CatalogFormatError, match=rf'{message} ".+" appears in both a.yaml and b.yaml'):
        cf.combine(_parts(("a.yaml", first), ("b.yaml", second)))


def test_the_number_of_catalogs_is_bounded():
    with pytest.raises(cf.CatalogFormatError, match="2 to 8"):
        cf.combine(_parts(("a.yaml", GUIDELINES)))
    many = [(f"c{n}.yaml", {"categories": [{"id": "c", "requirements": [{"id": f"R-{n}"}]}]}) for n in range(9)]
    with pytest.raises(cf.CatalogFormatError, match="2 to 8"):
        cf.combine(_parts(*many))


def test_a_label_names_the_file_without_directories_or_query():
    assert cf.catalog_label("/home/me/private/team/guidelines.yaml") == "guidelines.yaml"
    assert cf.catalog_label("https://host.example/a/b/web.json?token=secret") == "web.json"
    _, info = cf.combine(_parts(("same.yaml", GUIDELINES), ("same.yaml", BLUEPRINTS)))
    assert [c["label"] for c in info["catalogs"]] == ["same.yaml", "same.yaml-2"]


def test_read_catalogs_checks_each_file_and_names_the_one_that_fails(tmp_path):
    guidelines = _write(tmp_path, "guidelines.yaml", GUIDELINES)
    profile = _write(tmp_path, "profile.json", {"profile": {"metadata": {"oscal-version": "1.1.2"}}})
    with pytest.raises(ValueError, match="profile.json: .*OSCAL profile is not supported"):
        read_catalogs([guidelines, profile])
    with pytest.raises(ValueError, match="missing.yaml: requirements catalog cannot be opened"):
        read_catalogs([guidelines, tmp_path / "missing.yaml"])
    _, _, source = read_catalogs([guidelines, _write(tmp_path, "web.json", OSCAL)])
    assert source["format"] == "combined"
    assert source["catalogs"][0]["sha256"] == hashlib.sha256(guidelines.read_bytes()).hexdigest()


def _fetch(tmp_path: Path, *sources: Path | str) -> subprocess.CompletedProcess:
    args = [arg for source in sources for arg in ("--requirements", str(source))]
    return subprocess.run(
        [
            sys.executable,
            str(FETCH),
            "--output-dir",
            str(tmp_path),
            "--cache-path",
            str(tmp_path / "cache.yaml"),
            *args,
        ],
        capture_output=True,
        text=True,
    )


def test_the_fetch_gate_combines_catalogs_without_touching_the_cache(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    result = _fetch(
        out, _write(tmp_path, "guidelines.yaml", GUIDELINES), _write(tmp_path, "blueprints.yaml", BLUEPRINTS)
    )
    assert result.returncode == 0, result.stderr
    assert "2 catalogs combined (1 requirements, 1 blueprints)" in result.stdout
    assert not (out / "cache.yaml").exists()
    resolution = json.loads((out / ".requirements-resolution.json").read_text())
    assert [c["label"] for c in resolution["catalogs"]] == ["guidelines.yaml", "blueprints.yaml"]
    assert resolution["label"] == "2 combined catalogs: guidelines.yaml, blueprints.yaml"
    assert resolution["unresolved_references"] == 2 and resolution["cache_path"] is None
    assert yaml.safe_load((out / ".requirements.yaml").read_text())["source"] == "combined"


def test_the_fetch_gate_stops_when_one_catalog_does_not_load_or_ids_collide(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    guidelines = _write(tmp_path, "guidelines.yaml", GUIDELINES)
    missing = _fetch(out, guidelines, tmp_path / "missing.yaml")
    assert missing.returncode == 2 and "Catalog: missing.yaml" in missing.stderr
    clash = _fetch(out, guidelines, _write(tmp_path, "copy.yaml", GUIDELINES))
    assert clash.returncode == 2 and "appears in both guidelines.yaml and copy.yaml" in clash.stderr
    assert not (out / ".requirements.yaml").exists()


def test_a_catalog_cannot_claim_to_be_a_combination(tmp_path):
    fake = {**GUIDELINES, "catalogs": [{"label": "x", "sha256": "0" * 64}] * 2, "source": "combined"}
    out = tmp_path / "out"
    out.mkdir()
    assert _fetch(out, _write(tmp_path, "fake.yaml", fake)).returncode == 0
    assert "catalogs" not in json.loads((out / ".requirements-resolution.json").read_text())
    body, _ = cf.combine(_parts(("fake.yaml", fake), ("b.yaml", BLUEPRINTS)))
    assert "catalogs" not in yaml.safe_load(body)


def test_assess_passes_every_source_to_the_fetch_gate_and_applies_its_limits(tmp_path):
    directory = tmp_path / "work"
    directory.mkdir()
    sources = [str(_write(tmp_path, "guidelines.yaml", GUIDELINES)), str(_write(tmp_path, "web.json", OSCAL))]
    captured = context._requirements({"requirements_url_override": sources}, directory)
    assert captured["ids"] == ["SCG-AUTH-1", "ac-1"]
    assert len(captured["resolution"]["catalogs"]) == 2


def test_assess_options_accept_several_sources_but_not_a_bare_flag_among_them():
    assert cli.requirements_sources(None) == []
    assert cli.requirements_sources([""]) == [""]
    assert cli.requirements_sources(["a.yaml", "b.json"]) == ["a.yaml", "b.json"]
    with pytest.raises(ValueError, match="cannot be combined"):
        cli.requirements_sources(["", "a.yaml"])
    with pytest.raises(ValueError, match="at most 8"):
        cli.requirements_sources([f"{n}.yaml" for n in range(9)])
    assert resolve_config.requirements_sources(["a.yaml"]) == "a.yaml"
    assert resolve_config.requirements_sources([""]) == ""
    assert resolve_config.requirements_sources(["a.yaml", "b.yaml"]) == ["a.yaml", "b.yaml"]
    with pytest.raises(SystemExit, match="cannot be combined"):
        resolve_config.requirements_sources(["a.yaml", ""])
    parser = cli._parser()
    assert parser.parse_args(["assess", "--requirements", "a.yaml", "--requirements", "b.json"]).requirements == [
        "a.yaml",
        "b.json",
    ]
    assert parser.parse_args(["assess", "--requirements"]).requirements == [""]
    audit = ["audit-requirements", "--repo", ".", "--output", "o", "--host", "claude-cli"]
    assert parser.parse_args([*audit, "--requirements", "a", "--requirements", "b"]).requirements == ["a", "b"]
    engine = resolve_config.build_parser().parse_args(["--requirements", "a", "--requirements", "b"])
    assert engine.requirements == ["a", "b"]


def test_the_assessment_records_and_shows_every_catalog(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    result = _fetch(
        out,
        _write(tmp_path, "guide|lines.yaml", GUIDELINES),
        _write(tmp_path, "web.json", OSCAL),
        _write(tmp_path, "blueprints.yaml", BLUEPRINTS),
    )
    assert result.returncode == 0, result.stderr
    provenance = build_requirements_provenance(out, {"total": 2})
    assert provenance["catalog_sha256"] == hashlib.sha256((out / ".requirements.yaml").read_bytes()).hexdigest()
    assert [c["format"] for c in provenance["catalogs"]] == ["analyzer", "oscal-catalog", "analyzer"]
    assert provenance["catalogs"][1]["sha256"] == hashlib.sha256((tmp_path / "web.json").read_bytes()).hexdigest()
    assert provenance["unresolved_blueprint_references"] == {"count": 1, "ids": ["GONE-9"]}
    schema = yaml.safe_load((REPO_ROOT / "schemas/threat-model.output.schema.yaml").read_text())
    from jsonschema import Draft202012Validator

    Draft202012Validator(schema["properties"]["requirements_provenance"]).validate(provenance)

    class Ctx:
        output_dir = out
        yaml_data: dict = {}

    note = compose._render_requirements_scope_note(Ctx())
    assert "- Source: 3 combined catalogs; 2 requirements in 2 categories, plus 1 blueprint guidance entries." in note
    assert "  - `guide|lines.yaml` (Analyzer catalog" in note
    assert "  - `web.json` (OSCAL catalog “Web baseline” 1.2): 1 requirements, 0 blueprints" in note
    assert "Catalog checksums: `requirements_provenance.catalogs`" in note
    assert "1 reference(s) name no requirement in any supplied catalog (GONE-9)" in note


def test_audit_reads_several_catalogs_and_records_each_before_grading(tmp_path):
    repo, output, _ = _fixture(tmp_path)
    oscal = _oscal(tmp_path)
    blueprints = _write(tmp_path, "blueprints.yaml", {"categories": [], "blueprints": BLUEPRINTS["blueprints"]})
    host = FakeHost()
    code, public = audit_repository(
        repo=str(repo),
        output=str(output),
        catalog_path=[oscal, blueprints],
        model="offline-fake",
        hard_budget=1,
        write_md=True,
        host_factory=lambda ceiling: host,
    )
    assert code == 0 and public["summary"]["fail"] == 1
    verdict = json.loads((output / ".requirements-audit.json").read_text())
    form = verdict["provenance"]["catalog_format"]
    assert form["format"] == "combined"
    assert [c["sha256"] for c in form["catalogs"]] == [
        hashlib.sha256(oscal.read_bytes()).hexdigest(),
        hashlib.sha256(blueprints.read_bytes()).hexdigest(),
    ]
    markdown = (output / "appsec-requirements-report.md").read_text()
    assert "Combined catalog SHA-256:" in markdown
    assert 'Catalog: oscal.json: OSCAL catalog "Web baseline" 1.2, 1 requirements' in markdown


def test_audit_refuses_a_collision_before_any_model_call(tmp_path):
    repo, output, catalog = _fixture(tmp_path)
    host = FakeHost()
    copy = tmp_path / "copy.yaml"
    copy.write_bytes(catalog.read_bytes())
    with pytest.raises(ValueError, match="appears in both catalog.yaml and copy.yaml"):
        audit_repository(
            repo=str(repo),
            output=str(output),
            catalog_path=[catalog, copy],
            model="offline-fake",
            hard_budget=1,
            host_factory=lambda ceiling: host,
        )
    assert host.calls == 0


def test_a_content_warning_names_its_catalog(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    loose = {"categories": [{"id": "x", "requirements": [{"id": "LOOSE-1"}]}]}
    result = _fetch(out, _write(tmp_path, "loose.yaml", loose), _write(tmp_path, "guidelines.yaml", GUIDELINES))
    assert result.returncode == 0, result.stderr
    assert "↳ Requirements: ⚠ loose.yaml: " in result.stderr


@pytest.mark.parametrize("body", [b"<html>Not found</html>", b"categories: nope\n"])
def test_the_fetch_gate_names_a_catalog_that_is_not_a_catalog(tmp_path, body):
    out = tmp_path / "out"
    out.mkdir()
    broken = tmp_path / "broken.yaml"
    broken.write_bytes(body)
    result = _fetch(out, _write(tmp_path, "guidelines.yaml", GUIDELINES), broken)
    assert result.returncode == 2
    assert "not a valid requirements catalog (source: broken.yaml)" in result.stderr
    assert not (out / ".requirements.yaml").exists()


def test_an_unreachable_url_stops_the_combination(tmp_path, monkeypatch, capsys):
    import urllib.error

    import requirements.fetch_requirements as fr

    def refuse(url, timeout):
        raise urllib.error.URLError("blocked by SSRF guard: host not in allowlist")

    monkeypatch.setattr(fr, "_http_get", refuse)
    out = tmp_path / "out"
    out.mkdir()
    code = fr.main(
        [
            "--output-dir",
            str(out),
            "--cache-path",
            str(tmp_path / "cache.yaml"),
            "--requirements",
            str(_write(tmp_path, "guidelines.yaml", GUIDELINES)),
            "--requirements",
            "https://catalogs.example/web.json?token=secret",
        ]
    )
    err = capsys.readouterr().err
    assert code == 2
    assert "Catalog: web.json" in err and "blocked by SSRF guard" in err
    assert not (out / ".requirements.yaml").exists() and not (tmp_path / "cache.yaml").exists()


def test_the_cli_names_a_missing_catalog_before_the_run_starts(tmp_path, capsys):
    present = _write(tmp_path, "guidelines.yaml", GUIDELINES)
    cli.check_catalog_files([str(present), "https://catalogs.example/web.json"], urls=True)
    with pytest.raises(ValueError, match=r"missing.yaml: the catalog does not exist"):
        cli.check_catalog_files([str(present), str(tmp_path / "missing.yaml")], urls=True)
    with pytest.raises(ValueError, match="is not a file"):
        cli.check_catalog_files([str(tmp_path)], urls=True)
    with pytest.raises(ValueError, match="local catalog files only"):
        cli.check_catalog_files(["https://catalogs.example/web.json"], urls=False)
    repo, output, _ = _fixture(tmp_path)
    code = cli.main(
        [
            "audit-requirements",
            "--repo",
            str(repo),
            "--output",
            str(output),
            "--host",
            "claude-cli",
            "--requirements",
            str(present),
            "--requirements",
            str(tmp_path / "typo.yaml"),
        ]
    )
    assert code != 0 and "typo.yaml: the catalog does not exist" in capsys.readouterr().err


def test_the_audit_names_the_catalog_of_an_incomplete_requirement(tmp_path):
    repo, output, _ = _fixture(tmp_path)
    host = FakeHost()
    loose = _write(tmp_path, "loose.yaml", {"categories": [{"id": "x", "requirements": [{"id": "LOOSE-1"}]}]})
    with pytest.raises(ValueError, match="requirement LOOSE-1 in loose.yaml has no text"):
        audit_repository(
            repo=str(repo),
            output=str(output),
            catalog_path=[_oscal(tmp_path), loose],
            model="offline-fake",
            hard_budget=1,
            host_factory=lambda ceiling: host,
        )
    assert host.calls == 0
