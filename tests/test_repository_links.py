"""Links between selected repositories before a combined run (REQ-002): offline, no model call."""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from contexts.repository_links import find_links
from runtime.multi_repo_scope import AssessmentScope, RepositoryView

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "multi_repo_system"
API = {"app.py": "from flask import Flask\napp = Flask(__name__)\n"}


def scope_of(tmp_path, repos):
    views = tuple(
        RepositoryView(
            f"repo-{number:016x}",
            tmp_path / name,
            "a" * 40,
            "b" * 64,
            {path: text.encode() for path, text in files.items()},
        )
        for number, (name, files) in enumerate(repos.items(), 1)
    )
    return AssessmentScope(views, tmp_path / "out")


def outcome(tmp_path, repos, routes=None):
    scope = scope_of(tmp_path, repos)
    names = {view.repository_id: view.root.name for view in scope.repositories}
    ids = {name: rid for rid, name in names.items()}
    inventories = {ids[name]: {"route_rows": rows} for name, rows in (routes or {}).items()}
    result = find_links(scope, inventories)
    links = {(names[row["from"]], names[row["to"]], row["signal"]) for row in result["links"]}
    return links, sorted(names[rid] for rid in result["unlinked"])


@pytest.mark.parametrize(
    "client",
    [
        {"web/config.js": 'export const API = "http://ledger:8080/api";\n'},
        {"src/client.py": 'TARGET = "ledger:8080"\n'},
        {"docker-compose.yml": "services:\n  web:\n    environment:\n      - LEDGER_HOST=ledger\n"},
    ],
)
def test_a_host_that_names_another_repository_links_it(tmp_path, client):
    links, unlinked = outcome(tmp_path, {"web": client, "ledger": API})
    assert ("web", "ledger", "host") in links and unlinked == []


def test_a_cluster_service_name_links_the_repository_that_declares_it(tmp_path):
    service = "apiVersion: v1\nkind: Service\nmetadata:\n  name: orders-api\n"
    client = {"config.js": 'const API = "http://orders-api.shop.svc.cluster.local:8080";\n'}
    links, unlinked = outcome(tmp_path, {"web": client, "backend": {"deploy/service.yaml": service, **API}})
    assert ("web", "backend", "host") in links and unlinked == []


def test_a_requested_route_links_the_repository_that_serves_it(tmp_path):
    routes = {"ledger": [{"method": "GET", "path": "/api/ledger/entries"}]}
    links, unlinked = outcome(tmp_path, {"web": {"app.js": "fetch('/api/ledger/entries')\n"}, "ledger": API}, routes)
    assert ("web", "ledger", "route") in links and unlinked == []


@pytest.mark.parametrize(
    "client, library",
    [
        (
            {"package.json": '{"name": "web", "dependencies": {"@shop/ledger-client": "^1.0.0"}}'},
            {"package.json": '{"name": "@shop/ledger-client"}'},
        ),
        ({"requirements.txt": "ledger-sdk==1.2\n"}, {"pyproject.toml": '[project]\nname = "ledger_sdk"\n'}),
    ],
)
def test_a_dependency_on_another_repositorys_package_links_it(tmp_path, client, library):
    links, unlinked = outcome(tmp_path, {"web": client, "shared-code": library})
    assert ("web", "shared-code", "package") in links and unlinked == []


def test_a_shared_queue_name_links_publisher_and_consumer(tmp_path):
    publisher = {"app.py": 'channel.basic_publish(exchange="", routing_key="order-created", body=payload)\n'}
    consumer = {"worker.py": 'channel.basic_consume(queue="order-created", on_message_callback=handle)\n'}
    links, unlinked = outcome(tmp_path, {"orders": publisher, "worker": consumer})
    assert {signal for _, _, signal in links} == {"queue"} and unlinked == []


def test_repositories_linked_through_another_repository_are_linked(tmp_path):
    repos = {
        "web": {"config.js": 'const API = "http://orders:8080";\n'},
        "orders": {"app.py": 'channel.basic_publish(exchange="", routing_key="order-created", body=b"")\n'},
        "worker": {"worker.py": 'channel.basic_consume(queue="order-created", on_message_callback=handle)\n'},
    }
    links, unlinked = outcome(tmp_path, repos)
    assert unlinked == [] and not any({source, target} == {"web", "worker"} for source, target, _ in links)


def test_a_repository_without_a_link_is_named(tmp_path):
    repos = {
        "web": {"config.js": 'const API = "http://ledger:8080";\n'},
        "ledger": API,
        "docs-site": {"build.py": 'URL = "https://docs.example.org"\n'},
    }
    assert outcome(tmp_path, repos)[1] == ["docs-site"]


def test_two_unrelated_repositories_are_both_named(tmp_path):
    assert outcome(tmp_path, {"shop": API, "blog": {"index.js": "console.log('blog')\n"}})[1] == ["blog", "shop"]


@pytest.mark.parametrize(
    "client, routes",
    [
        ({"app.js": "fetch('/health')\n"}, [{"method": "GET", "path": "/health"}]),
        ({"app.js": 'const API = "https://ledger.example.com/api";\n'}, []),
        ({"app.js": 'server.listen("0.0.0.0:8080")\n'}, []),
        ({"README.md": "Call http://ledger:8080 for entries.\n"}, []),
        ({"app.js": "channel.assertQueue('events')\n"}, []),
    ],
)
def test_generic_public_or_prose_names_link_nothing(tmp_path, client, routes):
    ledger = {"app.js": "channel.assertQueue('events')\n"}
    assert outcome(tmp_path, {"web": client, "ledger": ledger}, {"ledger": routes})[1] == ["ledger", "web"]


def test_the_multi_repository_fixture_is_one_linked_system(tmp_path):
    from orchestrator import orchestration_controller as controller

    views = []
    for number, root in enumerate(sorted(path for path in FIXTURE.iterdir() if path.is_dir()), 1):
        files = {str(path.relative_to(root)): path.read_bytes() for path in root.rglob("*") if path.is_file()}
        views.append(RepositoryView(f"repo-{number:016x}", root, "a" * 40, "b" * 64, files))
    scope = AssessmentScope(tuple(views), tmp_path / "out")
    result = find_links(scope, controller._assessment_inventories(scope))
    names = {view.repository_id: view.root.name for view in views}
    links = {(names[row["from"]], names[row["to"]], row["signal"]) for row in result["links"]}
    assert result["unlinked"] == []
    assert {("storefront", "orders-api", "host"), ("storefront", "orders-api", "route")} <= links
    assert any("fulfillment-worker" in (source, target) and signal == "queue" for source, target, signal in links)
