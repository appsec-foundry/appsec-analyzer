"""Technology overview of the security score (REQ-036): declared technologies and honest coverage."""

from __future__ import annotations

import json
import time

import pytest
import yaml

from appsec_analyzer import cli, resource_root

cli._engine_imports()
from analyzers import handler_span, source_route, tech_stack


def _write(root, files):
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content if isinstance(content, str) else json.dumps(content))
    return root


def _component(stack, side, directory="."):
    return next(c for c in stack["components"] if (c["side"], c["directory"]) == (side, directory))


def _names(component):
    return [t["name"] for t in component["technologies"]]


def _pom(dependencies="", extra=""):
    return f"<project>{extra}<dependencies>{dependencies}</dependencies></project>"


def _dependency(group, artifact, scope=""):
    scope = f"<scope>{scope}</scope>" if scope else ""
    return f"<dependency><groupId>{group}</groupId><artifactId>{artifact}</artifactId>{scope}</dependency>"


SPRING_WEB = _dependency("org.springframework.boot", "spring-boot-starter-web")


def test_names_frontend_and_backend_with_versions_runtime_and_routes(tmp_path):
    root = _write(
        tmp_path,
        {
            "package.json": {
                "engines": {"node": "20 - 24"},
                "dependencies": {"express": "^4.21.0", "sqlite3": "5", "helmet": "^4", "left-pad": "1"},
            },
            "server.ts": "",
            "frontend/package.json": {"dependencies": {"@angular/core": "^17.0.2"}},
            "frontend/src/main.ts": "",
            "frontend/src/assets/lib.min.js": "x" * 9000,
            ".github/workflows/ci.yml": "on: push",
            "Dockerfile": "FROM node:20",
        },
    )
    routes = [{"framework": "express", "handler_file": "server.ts"}] * 3
    stack = tech_stack.detect(root, routes)
    assert _component(stack, "frontend", "frontend") == {
        "side": "frontend",
        "directory": "frontend",
        "technologies": [{"name": "Angular", "version": "17"}],
        "language": "TypeScript",
    }
    assert _component(stack, "backend") == {
        "side": "backend",
        "directory": ".",
        "technologies": [{"name": "Express", "version": "4", "coverage": "covered", "routes": 3}],
        "language": "TypeScript",
        "runtime": "Node.js 20",
    }
    assert stack["databases"] == ["SQLite"] and stack["security_libraries"] == ["helmet"]
    assert stack["deployment"] == ["Dockerfile", "GitHub Actions"]
    assert stack["languages"] == [{"name": "TypeScript", "share": 100.0, "files": 2, "coverage": "covered"}]
    assert "left-pad" not in json.dumps(stack)


def test_spring_boot_version_comes_from_the_parent_module(tmp_path):
    parent = (
        "<parent><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-parent</artifactId>"
        "<version>3.2.1</version></parent><properties><java.version>17</java.version></properties>"
    )
    root = _write(
        tmp_path,
        {
            "pom.xml": _pom(extra=parent),
            "api/pom.xml": _pom(SPRING_WEB + _dependency("org.postgresql", "postgresql")),
            "api/src/main/java/App.java": "",
            "api/src/main/resources/static/a.js": "",
            "api/src/main/resources/static/b.js": "",
        },
    )
    stack = tech_stack.detect(root, [{"framework": "spring", "handler_file": "api/src/main/java/App.java"}])
    component = _component(stack, "backend", "api")
    assert component["technologies"] == [{"name": "Spring Boot", "version": "3", "coverage": "covered", "routes": 1}]
    # Scripts the application serves do not name the language of its backend.
    assert component["language"] == "Java"
    assert stack["databases"] == ["PostgreSQL"]


@pytest.mark.parametrize(
    "files, side, name, version",
    [
        ({"build.gradle": "id 'org.springframework.boot' version '3.4.0'\nimplementation 'org.springframework.boot:spring-boot-starter-web'"}, "backend", "Spring Boot", "3"),
        ({"pyproject.toml": '[project]\ndependencies = [\n  "Django>=4.2,<5",\n]'}, "backend", "Django", "4"),
        ({"pyproject.toml": '[tool.poetry.dependencies]\nfastapi = {version = "^0.110", extras = ["all"]}'}, "backend", "FastAPI", "0.110"),
        ({"requirements-prod.txt": "flask[async]==3.0.1  # web"}, "backend", "Flask", "3"),
        ({"Api.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"><TargetFramework>net8.0</TargetFramework></Project>'}, "backend", "ASP.NET Core", "8"),
        ({"go.mod": "module x\ngo 1.22\nrequire github.com/gin-gonic/gin v1.9.1"}, "backend", "Gin", "1"),
        ({"composer.json": {"require": {"php": "^8.2", "laravel/framework": "^11.0"}}}, "backend", "Laravel", "11"),
        ({"Gemfile": "gem 'rails', '~> 7.1'"}, "backend", "Rails", "7"),
        ({"Cargo.toml": '[dependencies]\naxum = "0.7"'}, "backend", "Axum", "0.7"),
        ({"package.json": {"devDependencies": {"svelte": "^5.0.0"}}}, "frontend", "Svelte", "5"),
    ],
)  # fmt: skip
def test_reads_each_ecosystem(tmp_path, files, side, name, version):
    component = _component(tech_stack.detect(_write(tmp_path, files)), side)
    assert [(t["name"], t["version"]) for t in component["technologies"]] == [(name, version)]


def test_server_side_rendering_framework_is_frontend_and_backend(tmp_path):
    root = _write(tmp_path, {"package.json": {"dependencies": {"next": "14.1.0", "react": "18.2.0"}}})
    stack = tech_stack.detect(root, [])
    assert _names(_component(stack, "frontend")) == ["React", "Next.js"]
    backend = _component(stack, "backend")["technologies"]
    assert [(t["name"], t["coverage"], t["limit"]) for t in backend] == [("Next.js", "partial", "no routes were found")]
    routes = [{"framework": "nextjs", "handler_file": "app/api/a/route.ts"}]
    row = _component(tech_stack.detect(root, routes), "backend")["technologies"][0]
    assert (row["coverage"], row["routes"]) == ("covered", 1)


def test_test_and_development_dependencies_do_not_name_a_backend_or_database(tmp_path):
    managed = f"<dependencyManagement><dependencies>{SPRING_WEB}</dependencies></dependencyManagement>"
    root = _write(
        tmp_path,
        {
            "web/package.json": {"devDependencies": {"express": "4", "sqlite3": "5", "helmet": "1"}},
            "requirements-dev.txt": "flask",
            "svc/pom.xml": _pom(
                _dependency("com.h2database", "h2", "test") + "<!-- " + SPRING_WEB + " -->", extra=managed
            ),
            "build.gradle": "testImplementation 'com.h2database:h2:2.2'",
            "tests/app/package.json": {"dependencies": {"express": "4"}},
            "node_modules/koa/package.json": {"dependencies": {"koa": "2"}},
        },
    )
    stack = tech_stack.detect(root, [])
    assert stack["components"] == [] and stack["databases"] == [] and stack["security_libraries"] == []


def test_framework_without_found_routes_is_not_shown_as_covered(tmp_path):
    root = _write(tmp_path, {"requirements.txt": "flask==2.2.2"})
    unknown = _component(tech_stack.detect(root, None), "backend")["technologies"][0]
    assert unknown["coverage"] == "covered" and "routes" not in unknown
    other = [{"framework": "express", "handler_file": "tool.js"}]
    row = _component(tech_stack.detect(root, other), "backend")["technologies"][0]
    assert (row["coverage"], row["limit"], row["routes"]) == ("partial", "no routes were found", 0)


def test_controllers_and_minimal_routes_count_for_the_same_technology(tmp_path):
    project = '<Project Sdk="Microsoft.NET.Sdk.Web"><TargetFramework>net8.0</TargetFramework></Project>'
    routes = [{"framework": name, "handler_file": "A.cs"} for name in ("aspnet-mvc", "aspnet-minimal", "aspnet-mvc")]
    root = _write(tmp_path, {"Api.csproj": project})
    for found, expected in ((routes, ("covered", 3)), (routes[1:2], ("covered", 1)), ([], ("partial", 0))):
        row = _component(tech_stack.detect(root, found), "backend")["technologies"][0]
        assert (row["coverage"], row["routes"]) == expected


def test_routes_belong_to_the_nearest_component(tmp_path):
    express = {"dependencies": {"express": "4"}}
    root = _write(tmp_path, {"a/package.json": express, "b/package.json": express})
    routes = [{"framework": "express", "handler_file": f} for f in ("a/src/x.js", "a/y.js", "b/z.js", "ab/no.js")]
    stack = tech_stack.detect(root, routes)
    assert [_component(stack, "backend", d)["technologies"][0]["routes"] for d in ("a", "b")] == [2, 1]


def test_hostile_manifests_are_bounded_and_never_fail(tmp_path):
    outside = tmp_path / "outside.json"
    outside.write_text(json.dumps({"dependencies": {"koa": "2"}}))
    root = _write(
        tmp_path / "repo",
        {
            "a/package.json": "{",
            "b/package.json": {"dependencies": ["express"], "engines": "20"},
            "c/package.json": "[" * 100_000,
            "d/pyproject.toml": "[project\n",
            "e/pom.xml": "--><!--" * 60_000,
            "f/pom.xml": "<dependency>" * 40_000,
            "g/composer.json": "[]",
            "h/package.json": " " * tech_stack.MAX_MANIFEST_BYTES + '{"dependencies": {"express": "4"}}',
            "i/pyproject.toml": "project = 1",
            "j/Cargo.toml": "dependencies = 3",
            "k/package.json": {"dependencies": {"express": {"nested": 1}}},
        },
    )
    (root / "link").mkdir()
    (root / "link/package.json").symlink_to(outside)
    started = time.monotonic()
    stack = tech_stack.detect(root, [])
    assert time.monotonic() - started < 10
    assert [(c["directory"], _names(c)) for c in stack["components"]] == [("k", ["Express"])]


@pytest.mark.parametrize(
    "declared, expected",
    [
        ("^17.0.2", "17"), (">=2,<3", "2"), (">=4", "4+"), ("v1.9.1", "1"), ("0.110.0", "0.110"), ("17.x", "17"),
        ("latest", None), ("workspace:*", None), ("npm:react@18", None), ("${react.version}", None), (None, None),
    ],
)  # fmt: skip
def test_major_version_is_only_what_is_declared(declared, expected):
    assert tech_stack.major_version(declared) == expected


def test_vocabulary_claims_match_the_scanners():
    """`covered` needs source checks and a route reader; a routes name must be one the route inventory reports."""
    data = resource_root() / "data"
    checks = yaml.safe_load((data / "source-auth-checks.yaml").read_text())
    text = json.dumps(checks)
    extensions = {"JavaScript": "js", "TypeScript": "ts", "Python": "py", "Java": "java", "Kotlin": "kt"}
    extensions["C#"] = "cs"
    languages = tech_stack.vocabulary()["languages"]
    assert {name for name, row in languages.items() if row["coverage"] == "covered"} == set(extensions)
    assert all(f"**/*.{extension}" in text for extension in extensions.values())
    known = {language for language, _ in tech_stack.repo_profile.EXTENSIONS.values()}
    assert set(languages) <= known
    assert all(("limit" in row) == (row["coverage"] == "partial") for row in languages.values())
    source = (resource_root() / "scripts/analyzers/route_inventory.py").read_text()
    for technology in tech_stack.vocabulary()["technologies"]:
        assert technology["side"] in {"frontend", "backend", "fullstack", "data"}
        assert set(technology["packages"]) <= set(tech_stack._ECOSYSTEM_LANGUAGES)
        if "routes" in technology:
            names = technology["routes"]
            for name in [names] if isinstance(names, str) else names:
                named = f'framework="{name}"' in source or f'framework = "{name}"' in source
                assert named or name in source_route.FRAMEWORKS | handler_span.FRAMEWORKS
