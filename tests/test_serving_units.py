"""Serving units must reach the component inventory, or the run stops."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from analyzers import serving_units
from analyzers.route_inventory import build_inventory as route_inventory
from contexts import multi_repo_analysis as analysis
from model.finalize_component_inventory import finalize_assessment
from model.reclassify_components import _primary_component_id
from runtime import multi_repo_discovery as discovery
from runtime.analyst_host import HostReply
from runtime.assessment_host import MARKER
from runtime.multi_repo_scope import admit

# An Express API whose handlers live in their own modules, beside a browser
# app in its own package, plus code that must never form or feed a unit.
NODE = {
    "package.json": json.dumps({"name": "shop", "dependencies": {"express": "4.18.0"}}),
    "server.js": "const express = require('express')\nconst orders = require('./handlers/orders')\n"
    "const app = express()\napp.get('/orders/:id', orders.show)\napp.listen(3000)\n",
    "handlers/orders.js": "function show(req, res) { res.json({ id: req.params.id }) }\nmodule.exports = { show }\n",
    "test/server.test.js": "const app = require('express')()\napp.get('/probe', (req, res) => res.end())\n",
    "web/package.json": json.dumps({"name": "web", "dependencies": {"@angular/core": "17.0.0"}}),
    "web/eslint.config.mjs": "export default []\n",
    "web/src/main.ts": "import { bootstrap } from './app/app'\nbootstrap()\n",
    "web/src/app/app.ts": "export function bootstrap() { document.title = 'shop' }\n",
    "web/src/app/app.spec.ts": "import { bootstrap } from './app'\n",
}
# The same mechanism with other names and another stack: a Flask service in a
# subpackage and a React client.
PYTHON = {
    "service/pyproject.toml": "[project]\nname = 'ledger'\n",
    "service/api.py": "from flask import Flask\nfrom service.views import entries\n"
    "app = Flask(__name__)\n\n@app.route('/entries')\ndef list_entries():\n    return entries()\n",
    "service/views.py": "def entries():\n    return []\n",
    "client/package.json": json.dumps({"name": "client", "dependencies": {"react-dom": "18.2.0"}}),
    "client/src/index.jsx": "import { render } from 'react-dom'\nrender(null, document.body)\n",
}
# A library: no route registration outside tests, no browser framework.
LIBRARY = {
    "package.json": json.dumps({"name": "lib", "dependencies": {"lodash": "4.17.21"}}),
    "src/index.js": "module.exports = (value) => value * 2\n",
    "examples/server.js": "const app = require('express')()\napp.get('/demo', (req, res) => res.end())\n",
}


def write(root: Path, files: dict[str, str]) -> Path:
    root.mkdir()
    for relative, content in files.items():
        (root / relative).parent.mkdir(parents=True, exist_ok=True)
        (root / relative).write_text(content)
    return root


def units_of(root: Path) -> list[dict]:
    return serving_units.scan(root, route_inventory(root)["routes"])


def test_api_and_client_app_are_named_without_test_or_tooling_files(tmp_path):
    units = units_of(write(tmp_path / "shop", NODE))
    assert [(u["id"], u["kind"]) for u in units] == [("http-api:.", "http-api"), ("client-app:web", "client-app")]
    assert units[0]["entry_files"] == ["server.js"]
    assert units[1]["entry_files"] == ["web/src/main.ts", "web/src/app/app.ts"]


def test_another_stack_in_subpackages_forms_the_same_units(tmp_path):
    units = units_of(write(tmp_path / "ledger", PYTHON))
    assert [(u["id"], u["entry_files"]) for u in units] == [
        ("http-api:service", ["service/api.py"]),
        ("client-app:client", ["client/src/index.jsx"]),
    ]


def test_a_library_has_no_serving_unit(tmp_path):
    assert units_of(write(tmp_path / "lib", LIBRARY)) == []


def test_only_an_eligible_tier_carries_a_unit_and_carriers_receive_their_code(tmp_path):
    root = write(tmp_path / "shop", NODE)
    routes = route_inventory(root)["routes"]
    units = serving_units.scan(root, routes)
    store = {"id": "store", "tier": "data", "paths": ["server.js", "web/src/main.ts"]}
    assert serving_units.uncovered(units, [store]) == units
    api = {"id": "api", "tier": "application", "paths": ["server.js"]}
    ui = {"id": "ui", "tier": "client", "paths": ["web/src/main.ts"]}
    components = [store, api, ui]
    assert serving_units.uncovered(units, components) == []
    assert serving_units.adopt(units, components, root, routes) == 2
    assert api["paths"] == ["server.js", "handlers/orders.js"]
    assert ui["paths"] == ["web/src/main.ts", "web/src/app/app.ts"]


def test_projection_is_bounded_and_drops_paths_it_cannot_carry(tmp_path):
    units = [
        {
            "id": f"http-api:svc{i}",
            "kind": "http-api",
            "root": f"svc{i}",
            "framework": "express",
            "entry_files": ["../escape.js", *[f"svc{i}/r{j}.js" for j in range(12)]],
        }
        for i in range(20)
    ]
    projected = serving_units.project(units)
    assert len(projected["units"]) == serving_units.MAX_UNITS
    assert projected["limits"]["omitted_units"] == 20 - serving_units.MAX_UNITS
    first = projected["units"][0]
    assert first["entry_files"] == [f"svc0/r{j}.js" for j in range(serving_units.MAX_ENTRY_FILES)]
    assert first["omitted_entry_files"] == 13 - serving_units.MAX_ENTRY_FILES


def test_a_data_store_is_never_the_primary_component():
    components = [
        {"id": "store", "tier": "data", "paths": ["models/index.ts"]},
        {"id": "api", "tier": "application", "paths": ["routes/orders.ts"]},
    ]
    assert _primary_component_id(components) == "api"
    assert _primary_component_id([{**components[1], "paths": ["server.ts"]}, components[0]]) == "api"


def admitted(tmp_path, files):
    root = write(tmp_path / "shop", files)
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    identity = ["-c", "user.name=Test", "-c", "user.email=test@example.invalid"]
    subprocess.run(["git", "-C", str(root), *identity, "commit", "-q", "--allow-empty", "-m", "initial"], check=True)
    return admit([str(root)], str(tmp_path / "out"), minimum=1)


def discovered(scope, components):
    return [
        {
            "schema_version": 1,
            "repository_id": scope.repositories[0].repository_id,
            "components": components,
            "interfaces": [],
        }
    ]


@pytest.mark.parametrize("left_out", ["ui", "api"])
def test_finalization_models_a_serving_unit_discovery_left_out(tmp_path, left_out):
    scope = admitted(tmp_path, NODE)
    modelled = {
        "api": {"id": "api", "name": "API", "description": "Requests", "tier": "application", "paths": ["server.js"]},
        "ui": {"id": "ui", "name": "Web", "description": "Browser app", "tier": "client", "paths": ["web/src/main.ts"]},
    }
    kept = [component for key, component in modelled.items() if key != left_out]
    result, receipt = finalize_assessment(scope, discovered(scope, kept))
    [added] = [c for c in result["components"] if c["local_id"] not in modelled]
    paths = {p["path"] for p in added["paths"]}
    if left_out == "ui":
        assert (added["tier"], added["local_id"]) == ("client", "web-client")
        assert {"web/src/main.ts", "web/src/app/app.ts"} <= paths and "web/src/app/app.spec.ts" not in paths
    else:
        assert (added["tier"], added["local_id"]) == ("application", "repository-api")
        assert {"server.js", "handlers/orders.js"} <= paths
    assert added["id"] in receipt["injected_component_ids"]


def test_finalization_gives_the_api_its_handler_modules(tmp_path):
    scope = admitted(tmp_path, NODE)
    components = [
        {"id": "api", "name": "API", "description": "Request handling", "tier": "application", "paths": ["server.js"]},
        {"id": "ui", "name": "Web", "description": "Browser app", "tier": "client", "paths": ["web/src/main.ts"]},
    ]
    result, _receipt = finalize_assessment(scope, discovered(scope, components))
    paths = {c["local_id"]: {p["path"] for p in c["paths"]} for c in result["components"]}
    assert {"server.js", "handlers/orders.js"} <= paths["api"]
    assert {"web/src/main.ts", "web/src/app/app.ts"} <= paths["ui"]
    assert not any("test/" in p or p.endswith(".spec.ts") for owned in paths.values() for p in owned)


class Host:
    """Reads one entry file, then answers with the scripted component lists in turn."""

    def __init__(self, answers):
        self.answers, self.reasons = list(answers), []

    def factory(self, ceiling):
        return self

    def invoke(self, system, prompt, schema, timeout_s, should_stop):
        packet = json.loads(prompt.split(f"<<<{MARKER}\n")[1].split(f"\n{MARKER}>>>")[0])
        rid = packet["context"]["repository_id"]
        if "rejected_result" in packet:
            self.reasons.append(packet["rejected_result"]["reason"])
        if not packet["source_slices"]:
            reads = [
                {"repository_id": rid, "path": path, "start_line": 1, "end_line": 2}
                for path in ("server.js", "web/src/main.ts")
            ]
            return HostReply({"action": "read", "artifact": None, "reads": reads}, 0.01)
        artifact = {"schema_version": 1, "repository_id": rid, "components": self.answers.pop(0), "interfaces": []}
        return HostReply({"action": "complete", "reads": [], "artifact": artifact}, 0.01)


API = {"id": "api", "name": "API", "description": "Request handling", "tier": "application", "paths": ["server.js"]}
UI = {"id": "ui", "name": "Web", "description": "Browser app", "tier": "client", "paths": ["web/src/main.ts"]}


def run_discovery(scope, host):
    root = scope.repositories[0].root
    inventory = {"serving_units": serving_units.project(units_of(root))}
    return discovery.discover(
        scope,
        host_factory=host.factory,
        budget=discovery.DiscoveryBudget(max_usd=1.0, call_usd=0.1, max_calls=12, timeout_s=60),
        should_stop=lambda: False,
        inventories={scope.repositories[0].repository_id: inventory},
    )


def test_discovery_gets_one_correction_naming_the_missing_unit(tmp_path):
    scope = admitted(tmp_path, NODE)
    host = Host([[API], [API, UI]])
    result = run_discovery(scope, host)
    assert [c["id"] for c in result.observations[0]["components"]] == ["api", "ui"]
    assert len(host.reasons) == 1 and "client-app at web" in host.reasons[0]


def test_discovery_corrects_a_missing_unit_once_and_leaves_the_rest_to_finalization(tmp_path):
    scope = admitted(tmp_path, NODE)
    host = Host([[API], [API], [API]])
    result = run_discovery(scope, host)
    assert [c["id"] for c in result.observations[0]["components"]] == ["api"]
    assert len(host.reasons) == 1 and "client-app at web" in host.reasons[0]


def local_artifact(roles):
    entities = [
        {"id": role, "name": role, "kind": "legitimate-role", "description": "User", "evidence": []} for role in roles
    ]
    flows = [{"id": "df-001", "from": "external", "from_entity": roles[0], "to": "api"}] if roles else []
    return {"external_entities": entities, "data_flows": flows}


ENTRY = {"file": "web/src/main.ts", "line": 2, "repository_id": "repo-0123456789abcdef", "sha256": "0" * 64}


def test_the_sole_regular_role_uses_each_client_once():
    artifact = analysis.add_client_use(local_artifact(["ext-customer"]), {"ui": ENTRY})
    [use] = [f for f in artifact["data_flows"] if f.get("interaction")]
    assert (use["id"], use["from_entity"], use["to"], use["evidence"]) == ("df-002", "ext-customer", "ui", [ENTRY])
    assert analysis.add_client_use(artifact, {"ui": ENTRY})["data_flows"] == artifact["data_flows"]


def test_a_privileged_role_does_not_make_the_user_ambiguous():
    artifact = local_artifact(["ext-customer"])
    artifact["external_entities"].append(
        {"id": "ext-admin", "name": "Admin", "kind": "legitimate-role", "access": "internet-priv-user"}
    )
    uses = [f for f in analysis.add_client_use(artifact, {"ui": ENTRY})["data_flows"] if f.get("interaction")]
    assert [u["from_entity"] for u in uses] == ["ext-customer"]


def test_several_regular_roles_leave_the_client_use_with_the_model():
    artifact = local_artifact(["ext-buyer", "ext-seller"])
    assert not any(f.get("interaction") for f in analysis.add_client_use(artifact, {"ui": ENTRY})["data_flows"])


def _sso_artifact(idp_id, client, api):
    """Sign-in delegated to an identity provider: the model names the provider but no person."""
    idp = {"id": idp_id, "name": "SSO", "kind": "identity-provider", "description": "SSO server", "evidence": []}
    flows = [
        {"id": "df-001", "from": client, "to": api, "authentication": {"scheme": "cookie"}},
        {"id": "df-002", "from": client, "to": "external", "to_entity": idp_id},
    ]
    return {"external_entities": [idp], "data_flows": flows}


@pytest.mark.parametrize(
    "idp_id,client,api,entry",
    [
        ("ext-sso", "ui", "api", ENTRY),
        ("ext-user", "portal-web", "orders-api", {**ENTRY, "file": "apps/portal/index.html", "line": 7}),
    ],
    ids=["sso", "renamed"],
)
def test_a_client_without_any_role_gets_an_authenticated_user(idp_id, client, api, entry):
    from model.reconcile_role_access import classify

    artifact = analysis.add_client_use(_sso_artifact(idp_id, client, api), {client: entry})
    [role] = [e for e in artifact["external_entities"] if e["kind"] == "legitimate-role"]
    assert role["id"] not in {idp_id} and role["evidence"] == [entry] and "access" not in role
    [use] = [f for f in artifact["data_flows"] if f.get("interaction")]
    assert (use["from_entity"], use["to"], use["evidence"]) == (role["id"], client, [entry])
    assert analysis.add_client_use(artifact, {client: entry}) == artifact
    components = [{"id": client, "tier": "client"}, {"id": api, "tier": "application"}]
    classified, _changes = classify(artifact, components)
    assert {e["id"]: e.get("access") for e in classified["external_entities"]}[role["id"]] == "internet-user"


def test_no_user_is_added_without_client_entry_evidence_or_beside_a_modelled_role():
    assert analysis.add_client_use(_sso_artifact("ext-sso", "ui", "api"), {}) == _sso_artifact("ext-sso", "ui", "api")
    artifact = _sso_artifact("ext-sso", "ui", "api")
    artifact["external_entities"].append(
        {"id": "ext-admin", "name": "Admin", "kind": "legitimate-role", "access": "internet-priv-user"}
    )
    roles = [e["id"] for e in analysis.add_client_use(artifact, {"ui": ENTRY})["external_entities"]]
    assert roles == ["ext-sso", "ext-admin"]


def test_client_entry_evidence_cites_the_ui_mount_in_the_carrier(tmp_path):
    scope = admitted(tmp_path, NODE)
    rid = scope.repositories[0].repository_id
    root = scope.repositories[0].root

    def qualified(cid, tier, paths):
        return {"id": cid, "tier": tier, "paths": [{"repository_id": rid, "path": p} for p in paths]}

    local = [qualified("api", "application", ["server.js"]), qualified("ui", "client", ["web/src/main.ts"])]
    evidence = analysis.client_entry_evidence(scope, rid, local, units_of(root))
    assert set(evidence) == {"ui"}
    assert (evidence["ui"]["file"], evidence["ui"]["line"]) == ("web/src/main.ts", 2)


@pytest.mark.parametrize(
    "paths,cited",
    [(["web/src/**"], "web/src/main.ts"), (["web/src"], "web/src/main.ts"), (["web/src/app.ts"], None)],
    ids=["glob", "folder", "below-root-without-entry"],
)
def test_client_entry_evidence_takes_an_entry_file_the_carrier_owns_by_folder_or_glob(tmp_path, paths, cited):
    """2026-12-07 ghost: a carrier that owned its entry file through a pattern stopped the run with
    StopIteration, because only a literally listed entry file was looked for."""
    scope = admitted(tmp_path, NODE)
    rid = scope.repositories[0].repository_id
    root = scope.repositories[0].root
    local = [{"id": "ui", "tier": "client", "paths": [{"repository_id": rid, "path": p} for p in paths]}]
    evidence = analysis.client_entry_evidence(scope, rid, local, units_of(root))
    assert (evidence["ui"]["file"] if evidence else None) == cited


def _unit(kind="client-app", root="apps/web", entry=("apps/web/src/main.ts", "apps/web/src/index.html")):
    return {"id": "unit-1", "kind": kind, "root": root, "framework": "angular", "entry_files": list(entry)}


@pytest.mark.parametrize(
    "unit,component",
    [
        (_unit(), {"id": "web", "tier": "client", "paths": ["apps/web/src/app/app.ts"]}),
        (
            _unit(root="frontend", entry=("frontend/src/index.tsx",)),
            {"id": "spa", "tier": "client", "paths": ["frontend/src/App.tsx"]},
        ),
    ],
    ids=["angular", "react"],
)
def test_a_client_modelled_without_its_entry_file_is_carried_and_adopts_it(tmp_path, unit, component):
    components = [{"id": "api", "tier": "application", "paths": ["apps/api/src/app.ts"]}, component]
    assert serving_units.uncovered([unit], components) == []
    assert serving_units.adopt([unit], components, tmp_path, []) == len(unit["entry_files"])
    assert set(unit["entry_files"]) <= set(component["paths"])


@pytest.mark.parametrize(
    "unit,components",
    [
        (
            _unit(),
            [
                {"id": "web", "tier": "client", "paths": ["apps/web/src/app/app.ts"]},
                {"id": "admin", "tier": "client", "paths": ["apps/web/src/admin/admin.ts"]},
            ],
        ),
        (
            _unit(kind="http-api", root="apps/api", entry=("apps/api/src/server.ts",)),
            [{"id": "orm", "tier": "application", "paths": ["apps/api/src/db/schema.ts"]}],
        ),
        (_unit(root="", entry=("src/main.ts",)), [{"id": "web", "tier": "client", "paths": ["src/app.ts"]}]),
        (_unit(), [{"id": "web", "tier": "client", "paths": ["apps/web/src/app/app.spec.ts"]}]),
        (_unit(), [{"id": "store", "tier": "data", "paths": ["apps/web/src/db.ts"]}]),
        (_unit(), [{"id": "bff", "tier": "application", "paths": ["apps/web/server/index.ts"]}]),
    ],
    ids=["ambiguous", "http-api", "repository-root", "test-only", "data-tier", "server-beside-app"],
)
def test_no_near_carrier_without_one_unambiguous_client_owner(unit, components):
    assert serving_units.uncovered([unit], components) == [unit]


def _api_repo(root, api_dir):
    prefix = f"{api_dir}/" if api_dir else ""
    files = {
        "package.json": '{"name": "root"}',
        f"{prefix}package.json" if api_dir else "package.json": '{"name": "api", "dependencies": {"express": "^5"}}',
        f"{prefix}src/app.ts": "import express from 'express';\nimport usersRouter from './routes/users.js';\n"
        "const app = express();\napp.get('/health', (req, res) => res.send('ok'));\napp.use('/api/users', usersRouter);\n",
        f"{prefix}src/routes/users.ts": "import { Router } from 'express';\nimport { profile } from '../services/profile.js';\n"
        "const router = Router();\nrouter.get('/me', (req, res) => res.json(profile(req)));\nexport default router;\n",
        f"{prefix}src/services/profile.ts": "export function profile(req) { return req.session.user; }\n",
        f"{prefix}src/db/schema.ts": "import mongoose from 'mongoose';\nexport const S = new mongoose.Schema({});\n",
        f"{prefix}test/app.spec.ts": "test('x', () => {});\n",
        "packages/shared/package.json": '{"name": "shared"}',
        "packages/shared/src/index.ts": "export const x = 1;\n",
    }
    for rel, text in files.items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    return prefix


@pytest.mark.parametrize("api_dir", ["apps/api", "services/backend"])
def test_an_api_carrier_receives_its_whole_package_except_other_owners(tmp_path, api_dir):
    prefix = _api_repo(tmp_path, api_dir)
    routes = route_inventory(tmp_path)["routes"]
    units = serving_units.scan(tmp_path, routes)
    api = {"id": "api", "tier": "application", "paths": [f"{prefix}src/app.ts"]}
    orm = {"id": "orm", "tier": "application", "paths": [f"{prefix}src/db/schema.ts"]}
    serving_units.adopt(units, [api, orm], tmp_path, routes)
    assert sorted(api["paths"]) == [
        f"{prefix}src/app.ts",
        f"{prefix}src/routes/users.ts",
        f"{prefix}src/services/profile.ts",
    ]
    assert orm["paths"] == [f"{prefix}src/db/schema.ts"]


def test_an_api_at_the_repository_root_receives_only_its_registration_files(tmp_path):
    _api_repo(tmp_path, "")
    routes = route_inventory(tmp_path)["routes"]
    units = serving_units.scan(tmp_path, routes)
    api = {"id": "api", "tier": "application", "paths": ["src/app.ts"]}
    serving_units.adopt(units, [api], tmp_path, routes)
    assert "src/routes/users.ts" in api["paths"] and "packages/shared/src/index.ts" not in api["paths"]
    assert "src/db/schema.ts" not in api["paths"]


def test_an_api_adopts_the_workspace_packages_it_imports_transitively(tmp_path):
    files = {
        "package.json": '{"name": "root", "private": true}',
        "apps/api/package.json": '{"name": "api", "dependencies": {"express": "^5"}}',
        "apps/api/src/app.ts": "import express from 'express';\nimport { score } from '@acme/rules/score';\n"
        "const app = express();\napp.get('/score', (req, res) => res.json(score()));\n",
        "packages/rules/package.json": '{"name": "@acme/rules"}',
        "packages/rules/src/score.ts": "import { weights } from '@acme/weights';\nexport const score = () => weights;\n",
        "packages/weights/package.json": '{"name": "@acme/weights"}',
        "packages/weights/src/index.ts": "export const weights = 1;\n",
        "packages/theme/package.json": '{"name": "@acme/theme"}',
        "packages/theme/src/index.ts": "export const theme = 1;\n",
        "packages/weights/src/index.spec.ts": "test('w', () => {});\n",
    }
    for rel, text in files.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text)
    routes = route_inventory(tmp_path)["routes"]
    api = {"id": "api", "tier": "application", "paths": ["apps/api/src/app.ts"]}
    serving_units.adopt(serving_units.scan(tmp_path, routes), [api], tmp_path, routes)
    assert sorted(p for p in api["paths"] if p.startswith("packages/")) == [
        "packages/rules/src/score.ts",
        "packages/weights/src/index.ts",
    ]


def test_example_folders_exclude_code_only_at_the_repository_root(tmp_path):
    """Java's default package `com.example` is application code; a top-level examples tree is not."""
    assert serving_units.is_runtime_path("src/main/java/com/example/demo/UserController.java")
    assert serving_units.is_runtime_path("app/samples/handler.py")
    assert not serving_units.is_runtime_path("examples/server.js")
    assert not serving_units.is_runtime_path("sample/app.py")
    assert not serving_units.is_runtime_path("src/docs/build.py")
    files = {
        "pom.xml": "<project></project>\n",
        "src/main/java/com/example/demo/UserController.java": "@RestController\nclass UserController {\n"
        '  @GetMapping("/users/{id}")\n  User get(String id) { return dao.find(id); }\n}\n',
        "src/main/java/com/example/demo/UserDao.java": "class UserDao { User find(String id) { return null; } }\n",
    }
    root = write(tmp_path / "spring", files)
    [unit] = units_of(root)
    assert unit["entry_files"] == ["src/main/java/com/example/demo/UserController.java"]


# Code of stacks without a route extractor, next to files that stay out: tests,
# documentation, a top-level example tree, vendored code and configuration.
UNROUTED = {
    "index.php": "<?php require 'dvwa/includes/page.php';\n",
    "login.php": "<?php $user = $_POST['username'];\n",
    "dvwa/includes/page.php": "<?php function page() {}\n",
    "vulnerabilities/exec/source/low.php": "<?php shell_exec($_REQUEST['ip']);\n",
    "vulnerabilities/exec/source/high.php": "<?php shell_exec($ip);\n",
    "vulnerabilities/sqli/source/low.php": "<?php mysqli_query($db, \"SELECT * FROM users WHERE id = '$id'\");\n",
    "vulnerabilities/api/index.php": "<?php $route = $_SERVER['REQUEST_URI'];\n",
    "vulnerabilities/api/src/UserController.php": "<?php class UserController {}\n",
    "views/page.html": "<p>{{ name | safe }}</p>\n",
    "app/views/users/show.html.erb": "<%= raw @user.name %>\n",
    "Views/Home/Index.cshtml": "@Html.Raw(Model.Name)\n",
    "handlers/user.go": "package handlers\n",
    "tests/login_test.php": "<?php assert(true);\n",
    "docs/example.php": "<?php echo 1;\n",
    "examples/demo.php": "<?php echo 1;\n",
    "vendor/lib/parser.php": "<?php function parse() {}\n",
    "compose.yml": "services: {}\n",
    "Dockerfile": "FROM php:8\n",
}


def _unrouted(order):
    web = {
        "id": "web",
        "tier": "application",
        "paths": ["index.php", "vulnerabilities/exec/source/low.php", "vulnerabilities/exec/source/high.php"],
    }
    api = {"id": "api", "tier": "application", "paths": ["vulnerabilities/api/index.php"]}
    db = {"id": "db", "tier": "data", "paths": ["compose.yml"]}
    ci = {"id": "ci", "tier": "infrastructure", "paths": ["Dockerfile", "compose.yml"]}
    named = {"web": web, "api": api, "db": db, "ci": ci}
    return [named[key] for key in order]


@pytest.mark.parametrize("order", [("web", "api", "db", "ci"), ("ci", "db", "api", "web")])
def test_every_remaining_program_file_joins_the_closest_component_with_code(tmp_path, order):
    """REQ-004: code no route extractor names joins a component, whatever the order of the components."""
    root = write(tmp_path / "app", UNROUTED)
    components = _unrouted(order)
    assert serving_units.adopt_remaining(components, root, limit=100) == 8
    paths = {c["id"]: set(c["paths"]) for c in components}
    # The API's own folder is closer than the shared one; elsewhere the component with more code there wins.
    assert paths["api"] == {"vulnerabilities/api/index.php", "vulnerabilities/api/src/UserController.php"}
    assert {
        "login.php",
        "dvwa/includes/page.php",
        "vulnerabilities/sqli/source/low.php",
        "views/page.html",
        "app/views/users/show.html.erb",
        "Views/Home/Index.cshtml",
        "handlers/user.go",
    } <= paths["web"]
    # A component without program code takes none, and tests, documentation, examples and vendored code stay out.
    assert paths["db"] == {"compose.yml"} and paths["ci"] == {"Dockerfile", "compose.yml"}
    left = {"tests/login_test.php", "docs/example.php", "examples/demo.php", "vendor/lib/parser.php"}
    assert not left & set().union(*paths.values())


def test_remaining_files_stop_at_the_limit_and_need_a_component_with_code(tmp_path):
    root = write(tmp_path / "app", UNROUTED)
    components = _unrouted(("web", "api", "db", "ci"))
    assert serving_units.adopt_remaining(components, root, limit=2) == 2
    assert sum(len(c["paths"]) for c in components) == 7 + 2
    # Without a component that holds program code, every file stays unassigned and the run names it.
    stores = _unrouted(("db", "ci"))
    assert serving_units.adopt_remaining(stores, root, limit=100) == 0
    assert stores[0]["paths"] == ["compose.yml"]


def test_finalization_assigns_the_code_discovery_did_not_read(tmp_path):
    scope = admitted(tmp_path, UNROUTED)
    web = {"id": "web", "name": "Web", "description": "Pages", "tier": "application", "paths": ["index.php"]}
    result, _receipt = finalize_assessment(scope, discovered(scope, [web]))
    [component] = [c for c in result["components"] if c["local_id"] == "web"]
    assert {"login.php", "vulnerabilities/sqli/source/low.php", "Views/Home/Index.cshtml"} <= {
        p["path"] for p in component["paths"]
    }
    # Existing policy exclusions are not unassigned application code.
    assert not analysis.unowned_sources(scope, result["components"])


def test_a_library_named_as_vendored_stays_out_wherever_a_build_places_it(tmp_path):
    """REQ-004: vendored code stays out; a client's assets folder names no vendor directory."""
    files = {
        **{key: value for key, value in NODE.items() if key.startswith(("package.json", "web/"))},
        "web/src/assets/three.js": "export const REVISION = '1'\n",
        "web/src/assets/stats.min.js": "var s=1\n",
        "web/src/assets/scene.js": "export const scene = {}\n",
    }
    root = write(tmp_path / "shop", files)
    [unit] = [row for row in units_of(root) if row["kind"] == "client-app"]
    component = {"id": "web", "tier": "client", "paths": ["web/src/main.ts"]}
    serving_units.adopt([unit], [component], root, [])
    assert "web/src/assets/scene.js" in component["paths"]
    assert not {"web/src/assets/three.js", "web/src/assets/stats.min.js"} & set(component["paths"])
    serving_units.adopt_remaining([component], root, limit=100)
    assert not {"web/src/assets/three.js", "web/src/assets/stats.min.js"} & set(component["paths"])


def test_an_api_keeps_its_own_files_that_are_named_like_a_library(tmp_path):
    """An API needs its entry file or the run stops, and `bootstrap.js` is a common name for one."""
    files = {
        "package.json": NODE["package.json"],
        "bootstrap.js": "const app = require('express')()\napp.get('/orders', (req, res) => res.end())\n",
        "lib/moment.js": "module.exports = () => new Date()\n",
    }
    root = write(tmp_path / "api", files)
    unit = {
        "id": "http-api:.",
        "kind": "http-api",
        "root": "",
        "entry_files": ["bootstrap.js"],
        "source_files": ["bootstrap.js", "lib/moment.js"],
    }
    component = {"id": "api", "tier": "application", "paths": ["bootstrap.js"]}
    serving_units.adopt([unit], [component], root, [])
    assert serving_units.carriers(unit, [component]) == [component]
    assert component["paths"] == ["bootstrap.js", "lib/moment.js"]


def test_a_component_index_follows_the_files_adoption_gives_and_leaves_the_callers_list_alone():
    listed = ["app/main.ts", "lib"]
    component = {"id": "api", "tier": "application", "paths": listed}
    owners = serving_units._Owners()
    assert owners.owns(component, "lib/util.ts") and not owners.owns(component, "pkg/a.ts")
    for index in range(3000):
        owners.give(component, f"pkg/m{index}.ts")
    assert owners.owns(component, "pkg/m2999.ts") and not owners.owns(component, "pkg/other.ts")
    assert listed == ["app/main.ts", "lib"]
    assert component["paths"][:2] == listed and len(component["paths"]) == 3002
    component["paths"] = ["elsewhere/x.ts"]  # replaced outside adoption: the index follows
    assert owners.owns(component, "elsewhere/x.ts") and not owners.owns(component, "pkg/m0.ts")
