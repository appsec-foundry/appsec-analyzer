"""Routes that Connexion registers from an OpenAPI file, and the gap when routes stay unread."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import jsonschema
import pytest

REPO_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))
import analyzers.openapi_spec as openapi_spec  # noqa: E402
import analyzers.route_inventory as ri  # noqa: E402

SCHEMA = json.loads((REPO_ROOT / "schemas" / "route-inventory.schema.json").read_text())

LOGIN_SPEC = """\
openapi: 3.0.1
servers:
  - url: http://localhost:5000
components: {}
paths:
  /users/v1/login:
    post:
      operationId: api_views.users.login_user
  /users/v1/{username}:
    parameters: []
    delete:
      security:
        - bearerAuth: []
      operationId: api_views.users.delete_user
"""
HANDLERS = """\
from flask import request


def login_user():
    return {}


def delete_user(username):
    return {}
"""
#: The layout of VAmPI: the application is created in one file and loads its description from a folder.
SEPARATE_FOLDER = {
    "config.py": "import connexion\n"
    "vuln_app = connexion.App(__name__, specification_dir='./openapi_specs')\n"
    "vuln_app.add_api('openapi3.yml')\n",
    "openapi_specs/openapi3.yml": LOGIN_SPEC,
    "api_views/users.py": HANDLERS,
}


def _inventory(root: Path, files: dict[str, str]) -> dict:
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    inventory = ri.build_inventory(root)
    jsonschema.validate(inventory, SCHEMA)
    return inventory


def _rows(inventory: dict) -> list[tuple]:
    return [(r["method"], r["path"], r["handler_file"], r["handler_line"]) for r in inventory["routes"]]


def _gaps(inventory: dict) -> list[str]:
    return inventory["coverage"]["unsupported_route_files"]


def test_operations_of_a_loaded_openapi_file_are_routes_at_their_handler(tmp_path):
    inventory = _inventory(tmp_path, SEPARATE_FOLDER)
    assert _rows(inventory) == [
        ("POST", "/users/v1/login", "api_views/users.py", 4),
        ("DELETE", "/users/v1/{username}", "api_views/users.py", 8),
    ]
    assert {r["framework"] for r in inventory["routes"]} == {"connexion"}
    assert inventory["routes"][0]["handler_module_line"] == 4
    assert inventory["routes"][0]["relevance_tags"] == ["authentication"]
    assert _gaps(inventory) == [] and "frameworks_without_routes" not in inventory["coverage"]


def test_declared_security_is_no_proof_of_authentication(tmp_path):
    login, delete = _inventory(tmp_path, SEPARATE_FOLDER)["routes"]
    assert not any("security declared" in note for note in login["notes"])
    assert "openapi: security declared, enforcement not shown" in delete["notes"]
    assert delete["authn_signal"] == "unknown" and delete["missing_auth_suspect"] is True


def test_a_missing_check_is_not_reported_as_absent(tmp_path):
    """Connexion runs security handlers before the function, so a function without a check proves nothing."""
    route = _inventory(tmp_path, SEPARATE_FOLDER)["routes"][1]
    assert (route["authn_signal"], route["authn_handler_signal"]) == ("unknown", "unresolved")


def test_a_check_in_the_handler_counts_and_a_decorator_stays_open(tmp_path):
    files = SEPARATE_FOLDER | {
        "api_views/users.py": "import jwt\n\n\n@audit\ndef login_user():\n    return {}\n\n\n"
        "def delete_user(username):\n"
        "    token = request.headers.get('Authorization')\n"
        "    claims = jwt.decode(token, KEY, algorithms=['HS256'])\n"
        "    if not claims:\n"
        "        abort(401)\n"
        "    return {}\n"
    }
    login, delete = _inventory(tmp_path, files)["routes"]
    assert login["authn_handler_signal"] == "unresolved" and login["handler_line"] == 5
    assert (delete["authn_signal"], delete["authn_handler_signal"]) == ("present", "verified")


@pytest.mark.parametrize(
    ("call", "head", "expected"),
    [
        ("app.add_api('api.yaml', base_path='/v2')", "openapi: 3.0.0\nservers: [{url: /v1}]", "/v2/items"),
        ("app.add_api('api.yaml', '/v2/')", "openapi: 3.0.0", "/v2/items"),
        ("app.add_api('api.yaml')", "openapi: 3.0.0\nservers: [{url: 'https://x.test/v1/'}]", "/v1/items"),
        (
            "app.add_api('api.yaml')",
            "openapi: 3.0.0\nservers: [{url: 'https://x.test/{stage}', variables: {stage: {default: live}}}]",
            "/live/items",
        ),
        ("app.add_api('api.yaml')", "swagger: '2.0'\nbasePath: /v3", "/v3/items"),
        ("app.add_api('api.yaml', arguments={'root': '/v4'})", "swagger: '2.0'\nbasePath: '{{ root }}'", "/v4/items"),
    ],
)
def test_the_base_path_precedes_every_path(tmp_path, call, head, expected):
    """A second application: a package with a Path-based folder and a relative handler module."""
    inventory = _inventory(
        tmp_path,
        {
            "shop/server.py": "from pathlib import Path\nfrom connexion import FlaskApp\n"
            "SPECS = Path(__file__).resolve().parent.parent / 'specs'\n\n\n"
            f"def create():\n    app = FlaskApp(__name__, specification_dir=SPECS)\n    {call}\n    return app\n",
            "shop/items.py": "async def search():\n    return []\n",
            "specs/api.yaml": f"{head}\npaths:\n  /items:\n    get: {{operationId: shop.items.search}}\n",
        },
    )
    assert _rows(inventory) == [("GET", expected, "shop/items.py", 1)]
    assert inventory["routes"][0]["confidence"] == "medium"


def test_an_unknown_base_path_is_named_instead_of_guessed(tmp_path):
    files = SEPARATE_FOLDER | {
        "config.py": "import os, connexion\napp = connexion.App(__name__, specification_dir='openapi_specs')\n"
        "app.add_api('openapi3.yml', base_path=os.environ['PREFIX'])\n"
    }
    route = _inventory(tmp_path, files)["routes"][0]
    assert route["confidence"] == "low" and "connexion: base path unresolved" in route["notes"]


def test_an_openapi_file_no_code_loads_creates_no_route(tmp_path):
    files = SEPARATE_FOLDER | {
        "docs_api/openapi.yml": LOGIN_SPEC.replace("/users", "/outdated"),
        "openapi.yaml": LOGIN_SPEC.replace("/users", "/planned"),
    }
    assert {r["path"] for r in _inventory(tmp_path, files)["routes"]} == {"/users/v1/login", "/users/v1/{username}"}


def test_an_openapi_file_of_another_framework_creates_no_route_and_no_gap(tmp_path):
    files = {
        "app.py": "from flask_appbuilder import AppBuilder\nappbuilder = AppBuilder()\nappbuilder.add_api(ItemApi)\n",
        "openapi.yml": LOGIN_SPEC,
    }
    inventory = _inventory(tmp_path, files)
    assert inventory["routes"] == [] and _gaps(inventory) == []


def test_the_application_may_be_created_in_another_file(tmp_path):
    files = SEPARATE_FOLDER | {
        "config.py": "import connexion\nvuln_app = connexion.App(__name__, specification_dir='openapi_specs')\n",
        "main.py": "from config import vuln_app as server\nserver.add_api('openapi3.yml')\n",
    }
    assert len(_inventory(tmp_path, files)["routes"]) == 2


@pytest.mark.parametrize(
    ("resolver", "operation", "handler", "line"),
    [
        ("RestyResolver('api')", "get: {}", "api/items.py", 1),
        ("RelativeResolver('api.items')", "get: {operationId: search}", "api/items.py", 1),
        ("MethodViewResolver('api')", "post: {}", "api/__init__.py", 2),
        ("None", "get: {operationId: search, x-openapi-router-controller: api.items}", "api/items.py", 1),
        ("None", "get: {operationId: api.exported}", "api/items.py", 1),
    ],
)
def test_handlers_follow_the_resolver_of_the_application(tmp_path, resolver, operation, handler, line):
    inventory = _inventory(
        tmp_path,
        {
            "app.py": "import connexion\nfrom connexion.resolver import *\napp = connexion.FlaskApp(__name__)\n"
            f"app.add_api('api.yml', resolver={resolver})\n",
            "api.yml": f"openapi: 3.0.0\npaths:\n  /items:\n    {operation}\n",
            "api/__init__.py": "class ItemsView:\n    def post(self):\n        pass\n\n\n"
            "from .items import search as exported\n",
            "api/items.py": "def search():\n    return []\n",
        },
    )
    assert [(r["handler_file"], r["handler_line"]) for r in inventory["routes"]] == [(handler, line)]


def test_a_route_without_a_known_function_stays_at_its_operation(tmp_path):
    files = SEPARATE_FOLDER | {"api_views/users.py": "from generated import *\n"}
    inventory = _inventory(tmp_path, files)
    assert _rows(inventory)[0] == ("POST", "/users/v1/login", "openapi_specs/openapi3.yml", 7)
    route = inventory["routes"][0]
    assert route["confidence"] == "low" and "connexion: handler function unresolved" in route["notes"]
    assert route["authn_signal"] == "unknown" and "handler_module" not in route


def test_path_items_in_other_repository_files_are_read(tmp_path):
    files = SEPARATE_FOLDER | {
        "openapi_specs/openapi3.yml": "openapi: 3.0.0\npaths:\n  /login:\n    $ref: 'paths/login.yml#/item'\n",
        "openapi_specs/paths/login.yml": "item:\n  post:\n    operationId: api_views.users.login_user\n",
    }
    inventory = _inventory(tmp_path, files)
    assert _rows(inventory) == [("POST", "/login", "api_views/users.py", 4)] and _gaps(inventory) == []


@pytest.mark.parametrize(
    ("files", "gap"),
    [
        ({"openapi_specs/openapi3.yml": "openapi: [\n"}, "openapi_specs/openapi3.yml"),
        ({"openapi_specs/openapi3.yml": "title: no description\n"}, "openapi_specs/openapi3.yml"),
        (
            {"openapi_specs/openapi3.yml": "openapi: 3.0.0\npaths:\n  /x: {$ref: '../../outside.yml'}\n"},
            "openapi_specs/openapi3.yml",
        ),
        (
            {"openapi_specs/openapi3.yml": "openapi: 3.0.0\npaths:\n  /x: {$ref: 'https://x.test/a.yml'}\n"},
            "openapi_specs/openapi3.yml",
        ),
        ({"config.py": "import connexion\napp = connexion.App(__name__)\napp.add_api(load())\n"}, "config.py"),
        ({"config.py": "import connexion\napp = connexion.App(__name__)\napp.add_api('gone.yml')\n"}, "config.py"),
        ({"config.py": "import connexion\napp = connexion.App(__name__)\napp.add_api('/etc/api.yml')\n"}, "config.py"),
    ],
)
def test_a_loaded_file_that_cannot_be_read_is_a_gap(tmp_path, files, gap):
    root = tmp_path / "repo"
    (tmp_path / "outside.yml").write_text("get: {operationId: a.b}\n", encoding="utf-8")
    inventory = _inventory(root, SEPARATE_FOLDER | files)
    assert inventory["routes"] == [] and _gaps(inventory) == [gap]


def test_an_oversized_or_partly_read_description_is_a_gap(tmp_path, monkeypatch):
    part = LOGIN_SPEC + "  /more:\n    $ref: missing.yml\n"
    inventory = _inventory(tmp_path, SEPARATE_FOLDER | {"openapi_specs/openapi3.yml": part})
    assert len(inventory["routes"]) == 2 and _gaps(inventory) == ["openapi_specs/openapi3.yml"]
    monkeypatch.setattr(openapi_spec, "MAX_SPEC_BYTES", 10)
    inventory = ri.build_inventory(tmp_path)
    assert inventory["routes"] == [] and _gaps(inventory) == ["openapi_specs/openapi3.yml"]


def test_reference_loops_and_aliases_stay_bounded(tmp_path):
    aliases = "a0: &a0 [x]\n" + "".join(f"a{i}: &a{i} [{', '.join([f'*a{i - 1}'] * 9)}]\n" for i in range(1, 30))
    spec = f"openapi: 3.0.0\n{aliases}paths:\n  /loop:\n    $ref: '#/paths/~1loop'\n"
    inventory = _inventory(tmp_path, SEPARATE_FOLDER | {"openapi_specs/openapi3.yml": spec})
    assert inventory["routes"] == [] and _gaps(inventory) == ["openapi_specs/openapi3.yml"]


# -- web applications without any found route ----------------------------------


@pytest.mark.parametrize(
    ("manifest", "text", "name"),
    [("requirements.txt", "sanic==23.6\n", "Sanic"), ("requirements.txt", "Flask==3.0\n", "Flask")],
)
def test_a_web_application_without_routes_names_its_framework(tmp_path, manifest, text, name):
    inventory = _inventory(tmp_path, {manifest: text, "main.py": "print('hello')\n"})
    assert inventory["coverage"]["frameworks_without_routes"] == [name]


def test_no_gap_without_a_web_framework_or_with_a_route_or_a_listed_file(tmp_path):
    for case, files in {
        "library": {"requirements.txt": "pyyaml\n", "main.py": "print('hello')\n"},
        "routes": {"requirements.txt": "flask\n", "app.py": "@app.get('/x')\ndef x():\n    pass\n"},
        "listed": {"go.mod": "module x\nrequire github.com/gin-gonic/gin v1.9.0\n", "main.go": 'r.GET("/x", h)\n'},
    }.items():
        assert "frameworks_without_routes" not in _inventory(tmp_path / case, files)["coverage"], case
