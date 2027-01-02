"""A manifest of any shape in the scanned repository never stops an assessment.

The files belong to that repository, so a value may have any type. A reader may skip what it does not
understand, but an exception ends a run after its analysis is paid for (damn-vulnerable-mcp-server, 2026-12-31).
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from analyzers import detect_impl_strategy, php_routes, recon_patterns, serving_units, source_usage, tech_stack
from analyzers.scan_excludes import RepoInventory
from contexts import repository_links
from model import build_threat_model_yaml, emit_sca_practice
from orchestrator import build_stride_dispatch_manifest
from renderers import compose_threat_model
from shared import _lib_manifest, _manifest_readers, _supply_chain_config

from appsec_analyzer import lockfile_check

ROOT = Path(__file__).resolve().parents[1]
VALUES = (None, True, 7, "text", [], ["text"], [7, None, {}], {}, {"name": "text"}, {"text": {"version": 7}}, [[["x"]]])
PACKAGE_KEYS = (
    "name version description author license repository homepage keywords engines dependencies "
    "devDependencies peerDependencies optionalDependencies scripts main bin exports workspaces renovate"
).split()
COMPOSER_KEYS = "name require require-dev scripts autoload config".split()
PROJECT_KEYS = "name version description authors license urls requires-python dependencies keywords".split()
CARGO_KEYS = "name version description authors license repository homepage keywords rust-version".split()


def _toml(value) -> str | None:
    """The value as TOML; None where TOML has no such value."""
    if value is None:
        return None
    if isinstance(value, dict):
        return "{" + ", ".join(f"{key} = {_toml(row)}" for key, row in value.items()) + "}"
    if isinstance(value, list):
        return "[" + ", ".join(_toml(row) or '""' for row in value) + "]"
    return json.dumps(value)


def _documents():
    for file, keys in (("package.json", PACKAGE_KEYS), ("composer.json", COMPOSER_KEYS)):
        for value in VALUES:
            yield file, json.dumps(value).encode()
            yield file, json.dumps({key: value for key in keys}).encode()
        yield file, b'{"name": "caf\xe9"}'
        yield file, '{"name": "x"}'.encode("utf-16")
        yield file, b"[" * 100_000
    for file, tables, keys in (
        ("pyproject.toml", ("project", "tool.poetry"), PROJECT_KEYS),
        ("Cargo.toml", ("package",), CARGO_KEYS),
    ):
        for text in map(_toml, VALUES):
            if text is None:
                continue
            for table in tables:
                yield file, "\n".join([f"[{table}]", *(f"{key} = {text}" for key in keys)]).encode()
                yield file, f"{table} = {text}\n".encode()
            yield file, f"dependencies = {text}\ntool = {text}\n".encode()
        yield file, b'name = "caf\xe9"'


@pytest.mark.parametrize(("file", "content"), list(_documents()))
def test_no_reader_of_a_manifest_raises(tmp_path: Path, monkeypatch, file: str, content: bytes):
    # Below the root too, because some readers only take the packages of a workspace.
    (tmp_path / "app").mkdir()
    for path in (tmp_path / file, tmp_path / "app" / file):
        path.write_bytes(content)
    (tmp_path / "app" / "index.js").write_text("import express from 'express'\n")
    monkeypatch.chdir(tmp_path)
    text = content.decode("utf-8", "replace")
    names = [file, f"app/{file}"]

    context = SimpleNamespace(output_dir=tmp_path / "out", repo_root=tmp_path, yaml_data={})
    build_threat_model_yaml.build_meta(
        skill_cfg={}, org=None, recon_project=None, plugin_root=ROOT, repo_root=tmp_path, prior_yaml=None
    )
    pkg = _manifest_readers.read_project_manifest(context)
    _manifest_readers.derive_runtime(pkg)
    _manifest_readers.derive_homepage(None, pkg)
    compose_threat_model._figure1_display_data(context)
    build_stride_dispatch_manifest._package_deps(tmp_path)
    build_stride_dispatch_manifest._manifest_dependencies(tmp_path)
    detect_impl_strategy.collect_dependencies(tmp_path)
    recon_patterns.scan_postinstall(tmp_path)
    recon_patterns.scan_frontend_xss(tmp_path)
    serving_units._workspace_packages(tmp_path, names)
    source_usage.classify_paths(tmp_path, [tmp_path / "app" / "index.js"])
    repository_links._manifests([(name, text) for name in names])
    emit_sca_practice._package_json_renovate(tmp_path, RepoInventory(dict.fromkeys(names), "walk"))
    php_routes._packages({name: text for name in names})
    (tmp_path / "renovate.json").write_bytes(content)
    _supply_chain_config.renovate_configs(tmp_path)
    lockfile_check.compare({name: content for name in names})
    for name in names:
        tech_stack.read_manifest(tmp_path, name)
        _lib_manifest.parse_manifest(tmp_path / name, tmp_path)


def test_a_manifest_that_cannot_be_read_leaves_the_name_to_the_next(tmp_path: Path):
    (tmp_path / "package.json").write_text("[1]")
    (tmp_path / "pyproject.toml").write_text('tool = "text"\n')
    (tmp_path / "Cargo.toml").write_text('[package]\nname = "crate"\nversion.workspace = true\n')
    manifest = _manifest_readers.read_project_manifest(SimpleNamespace(repo_root=tmp_path))
    assert manifest["name"] == "crate"
    assert "version" not in manifest
