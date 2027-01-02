"""REQ-070: which addresses and entry points count as the application's own, and what the report says about them."""

import subprocess
from types import SimpleNamespace

import pytest
import yaml
from renderers.compose_services import _parse_port
from renderers.declared_addresses import base_address, name_address

from appsec_analyzer import declared_addresses as addresses
from tests.test_controller_fixture import _seed
from tests.test_https_check_controller import Recording
from tests.test_multi_repo_assessment import _assess


def named(path, text):
    return [(address, line) for address, _, line in addresses.settings(path, text)]


@pytest.mark.parametrize(
    "path, text, expected",
    [
        ("shop/settings.py", 'ALLOWED_HOSTS = ["shop.acorn.io", "localhost"]\n', [("shop.acorn.io", 1)]),
        (
            "shop/settings.py",
            'SITE_URL = os.environ.get("SITE_URL", "https://shop.acorn.io")\n',
            "https://shop.acorn.io",
        ),
        ("config/sitemap.rb", 'Generator.default_host = "https://acorn.rs"\n', "https://acorn.rs"),
        ("config/production.rb", 'config.hosts << "shop.acorn.io"\n', "shop.acorn.io"),
        ("lib/config.ts", "const u = process.env.NEXT_PUBLIC_APP_URL || 'https://acorn.app'\n", "https://acorn.app"),
        (
            "application.yml",
            "app:\n  public-url: ${PUBLIC_URL:https://shop.acorn.io}\n",
            [("https://shop.acorn.io", 2)],
        ),
        ("application.properties", "server.external-url=https://shop.acorn.io:8443/x\n", "https://shop.acorn.io:8443"),
        (".env", "APP_URL=https://intern.acorn.corp\n", "https://intern.acorn.corp"),
        ("k8s.yaml", "env:\n  - name: SITE_URL\n    value: https://shop.acorn.io\n", [("https://shop.acorn.io", 3)]),
        (
            "nginx.conf",
            "server {\n  server_name shop.acorn.io www.acorn.io;\n}\n",
            [("shop.acorn.io", 2), ("www.acorn.io", 2)],
        ),
        ("compose.yml", "labels:\n  r.rule: 'Host(`shop.acorn.io`)'\n", [("shop.acorn.io", 2)]),
        (
            "config/default.yml",
            "authorizedRedirects:\n  - { uri: 'https://shop.acorn.io/cb' }\n"
            "  - { uri: 'http://localhost:3000', proxy: 'https://dev.acorn.io' }\nother: https://x.acorn.io\n",
            [("https://shop.acorn.io", 2)],
        ),
    ],
)
def test_a_setting_names_an_own_address(path, text, expected):
    expected = [(expected, 1)] if isinstance(expected, str) else expected
    assert named(path, text) == expected


@pytest.mark.parametrize(
    "path, text",
    [
        ("a.py", 'OLLAMA_BASE_URL = "https://llm.vendor.io"\n'),
        ("a.ts", "const baseUrl = 'https://api.vendor.io'\n"),
        (".env", "SLACK_APP_URL=https://slack.com/x\nDATABASE_HOST=db.acorn.io\nDOCS_SITE_URL=https://docs.acorn.io\n"),
        (".env", "APP_URL=http://localhost:3000\nSITE_URL=https://example.com\nPUBLIC_URL=https://your-domain.com\n"),
        (".env", "APP_URL=http://192.168.1.4\nSITE_URL=http://lvh.me:8000\nPUBLIC_HOST=shop.test\n"),
        ("a.yml", "app_url: ${APP_URL}\nsite_url: https://${HOST}.acorn.io\nallowed_hosts: ['*']\n"),
        ("a.py", "# SITE_URL = 'https://old.acorn.io'\n"),
        ("a.js", "if (app_url === 'https://old.acorn.io') stop()\n"),
        ("a.ts", "join(redirects, 'redirects.id')\nconst appUrl = get('server.url')\n"),
    ],
)
def test_foreign_local_and_placeholder_addresses_are_left_out(path, text):
    assert named(path, text) == []


def test_only_scheme_host_and_port_are_kept():
    text = "APP_URL=https://admin:geheim@shop.acorn.io:8443/login?token=abc#x\n"
    assert named(".env", text) == [("https://shop.acorn.io:8443", 1)]


def test_an_api_description_names_its_absolute_servers():
    text = "openapi: 3.0.0\nservers:\n  - url: https://api.acorn.io/v2\n  - url: /v1\n  - url: https://{t}.acorn.io\n"
    assert list(addresses.api_servers("docs/openapi.yaml", text)) == [("https://api.acorn.io", "api-description", 3)]
    assert list(addresses.api_servers("docs/openapi.yaml", "openapi: [\n")) == []


INGRESS = (
    "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata: {name: web}\nspec:\n  rules:\n  - host: shop.acorn.io\n"
)
SERVICE = (
    "apiVersion: v1\nkind: Service\nmetadata: {name: web, annotations: {%s}}\n"
    "spec: {type: LoadBalancer, ports: [{port: 443}]}\n"
)


def _deployed(tmp_path, files):
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    return [(row["form"], row["address"], row["detail"]) for row in addresses.deployment(tmp_path)]


@pytest.mark.parametrize(
    "name, text, expected",
    [
        (
            "compose.yml",
            'services:\n  web:\n    ports: ["${PORT:-8080}:80", "${X}:81"]\n',
            ("published-port", None, "ports 8080, set at deployment, service web"),
        ),
        ("k8s/ingress.yaml", INGRESS, ("ingress", "shop.acorn.io", "Ingress web")),
        ("k8s/service.yaml", SERVICE % "", ("load-balancer", None, "port 443, service web")),
        (
            "infra/main.tf",
            'resource "aws_lb" "web" {\n  internal = false\n}\n',
            ("load-balancer", None, "Terraform aws_lb.web"),
        ),
        (
            "infra/dns.tf",
            'resource "aws_route53_record" "web" {\n  name = "shop.acorn.io"\n  type = "A"\n}\n',
            ("dns-record", "shop.acorn.io", "Terraform aws_route53_record.web"),
        ),
    ],
)
def test_deployment_files_declare_entry_points(tmp_path, name, text, expected):
    assert _deployed(tmp_path, {name: text}) == [expected]


def test_helm_values_declare_an_enabled_ingress(tmp_path):
    values = "ingress:\n  enabled: %s\n  hosts:\n    - host: shop.acorn.io\n"
    chart = {"chart/Chart.yaml": "name: shop\n"}
    assert _deployed(tmp_path, chart | {"chart/values.yaml": values % "true"}) == [
        ("ingress", "shop.acorn.io", "Helm chart chart")
    ]
    assert _deployed(tmp_path, chart | {"chart/values.yaml": values % "false"}) == []


@pytest.mark.parametrize(
    "name, text",
    [
        ("compose.yml", 'services:\n  db:\n    ports: ["127.0.0.1:5432:5432", "10.0.0.4:80:80", "81"]\n'),
        ("k8s/service.yaml", SERVICE % '"networking.gke.io/load-balancer-type": "Internal"'),
        ("k8s/service.yaml", (SERVICE % "").replace("LoadBalancer", "ClusterIP")),
        ("infra/main.tf", 'resource "aws_lb" "web" {\n  internal = true\n}\n'),
        ("infra/main.tf", 'resource "aws_lb" "web" {\n  internal = var.internal\n}\n'),
        ("infra/main.tf", 'resource "aws_db_instance" "db" {\n  publicly_accessible = false\n}\n'),
    ],
)
def test_internal_and_local_entry_points_are_left_out(tmp_path, name, text):
    assert _deployed(tmp_path, {name: text}) == []


@pytest.mark.parametrize(
    "name, text",
    [
        ("compose.yml", "services: [\n"),
        ("compose.yml", "services:\n  web:\n    ports: {a: 1}\n"),
        (
            "k8s/a.yaml",
            "apiVersion: v1\nkind: Gateway\nmetadata: {name: g}\nspec: {servers: 3, listeners: [1], hosts: {a: 1}}\n",
        ),
        ("chart/values.yaml", "ingress: {enabled: true, hosts: {a: [1]}}\nservice: 3\n"),
        ("infra/main.tf", 'resource "aws_lb" "web" {\n'),
    ],
)
def test_malformed_files_are_skipped(tmp_path, name, text):
    rows = _deployed(tmp_path, {"chart/Chart.yaml": "name: x\n", name: text})
    assert all(address is None for _, address, _ in rows)


@pytest.mark.parametrize(
    "entry, host, container, ip",
    [
        ("${PORT:-8080}:80", "8080", "80", ""),
        ("${PORT-8080}:80/tcp", "8080", "80", ""),
        ("127.0.0.1:${PORT:-8080}:80", "8080", "80", "127.0.0.1"),
        ("${PORT:?set it}:80", "${PORT}", "80", ""),
        ("8080:80", "8080", "80", ""),
        ({"published": "${PORT:-8080}", "target": 80}, "8080", "80", ""),
    ],
)
def test_a_published_port_with_a_variable_is_read(entry, host, container, ip):
    port = _parse_port(entry)
    assert (port.host, port.container, port.host_ip) == (host, container, ip)


def _check(tmp_path, files):
    _deployed(tmp_path, files)
    repo = SimpleNamespace(
        repository_id="r", root=tmp_path, files={k: v.encode() for k, v in files.items()}, exclusions=()
    )

    class Scope:
        repositories = (repo,)

        def scanner_snapshot(self, _):
            import contextlib

            return contextlib.nullcontext(tmp_path)

    return addresses.check(Scope(), SimpleNamespace(qualify=lambda rid, path: path))


def test_equal_addresses_of_one_kind_are_joined(tmp_path):
    files = {
        "k8s/ingress.yaml": INGRESS,
        "settings.py": 'ALLOWED_HOSTS = ["shop.acorn.io"]\n',
        "site.py": 'SITE_URL = "https://shop.acorn.io"\n',
        "tests/settings.py": 'ALLOWED_HOSTS = ["ci.acorn.io"]\n',
    }
    found = _check(tmp_path, files)
    # The plain host joins the full address of the same kind.
    assert [(r["kind"], r["address"], r["sources_total"]) for r in found["entries"]] == [
        ("deployment", "shop.acorn.io", 1),
        ("setting", "https://shop.acorn.io", 2),
    ]


def test_an_older_result_keeps_its_paths(tmp_path):
    found = _check(tmp_path, {"a.py": "x = 1\n"})
    assert found == {"files": 1, "entries_total": 0, "entries": []}
    model = {"meta": {}, "attack_surface": [{"entry_point": "GET /a"}]}
    assert name_address(model, "**Check:** Open `/a`.") == "**Check:** Open `/a`."
    model["meta"]["declared_addresses"] = found
    assert name_address(model, "**Check:** Open `/a`.") == "**Check:** Open `https://<application-host>/a`."


@pytest.mark.parametrize(
    "named, hosts, expected",
    [
        ("https://staging.acorn.io:8443/login", ["https://a.acorn.io"], "https://staging.acorn.io:8443"),
        (None, ["shop.acorn.io", "http://shop.acorn.io", None], "http://shop.acorn.io"),
        (None, ["shop.acorn.io"], "https://shop.acorn.io"),
        (None, ["wss://shop.acorn.io"], "https://shop.acorn.io"),
        (None, ["https://a.acorn.io", "https://b.acorn.io"], "https://<application-host>"),
        (None, ["*.acorn.io", None], "https://<application-host>"),
    ],
)
def test_examples_use_one_address_or_a_placeholder(named, hosts, expected):
    meta = {"declared_addresses": {"entries": [{"address": host} for host in hosts]}}
    if named:
        meta["deployment"] = {"base_url": named, "expected_exposure": "unknown"}
    assert base_address({"meta": meta}) == expected


@pytest.mark.parametrize(
    "path, known",
    [
        ("/orders/7", True),
        ("POST /orders/7?full=1", True),
        ("/orders/", True),
        ("/wp-json/shop/v1/items/3", True),
        ("/etc/passwd", False),
        ("/orders/7/lines", False),
        ("/ord", False),
        ("//cdn.acorn.io/x", False),
    ],
)
def test_only_routes_in_attack_steps_and_checks_become_urls(path, known):
    points = ["GET /orders/{id}", "GET /wp-json/shop/v1/items/<int:id>", "GET /:lang/:page", "OPTIONS *", "queue jobs"]
    meta = {"deployment": {"base_url": "https://staging.acorn.io/"}}
    model = {"meta": meta, "attack_surface": [{"entry_point": point} for point in points]}
    method, _, rest = path.rpartition(" ")
    url = f"{method} https://staging.acorn.io{rest}".strip() if known else path
    other = f"Entry: `{path}`\n\n1. Step outside `{path}`\n\n```\n**Check:** `{path}`\n```\n"
    text = "{other}\n**Attack Steps**\n\n1. Call `{path}`.\n\n**Key takeaway:** `{same}`\n\n_Check:_ Open `{path}`.\n"
    expected = text.format(other=other, path=url, same=path)
    assert name_address(model, text.format(other=other, path=path, same=path)) == expected


class NamingRoute(Recording):
    """Names a route in the check of every proposed fix."""

    def invoke(self, role, *args):
        reply = super().invoke(role, *args)
        if role == "fix_proposer":
            for fix in reply.payload["artifact"]["fixes"]:
                fix["check"] = "Send POST `/rest/login` without a name."
        return reply


def test_a_run_saves_addresses_and_keeps_them_from_models(tmp_path, monkeypatch):
    def seed(repos):
        _seed(repos)
        repo = repos[0]
        (repo / ".env").write_text("APP_URL=https://intern.acorn.corp/login?key=abc\n")
        (repo / "compose.yml").write_text('services:\n  web:\n    build: .\n    ports: ["${PORT:-8080}:80"]\n')
        subprocess.run(["git", "-C", str(repo), "add", "-A", "-f"], check=True)
        identity = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"]
        subprocess.run(["git", "-C", str(repo), *identity, "commit", "-qm", "files"], check=True)

    host = NamingRoute()
    outcome, _, out = _assess(tmp_path, monkeypatch, ("shop",), ("--no-pdf",), seed=seed, host=host)
    assert outcome["status"] == "complete"
    model = yaml.safe_load((out / "appsec-assessment.yaml").read_text())
    rows = model["meta"]["declared_addresses"]["entries"]
    assert [(r["kind"], r["address"], r["detail"]) for r in rows] == [
        ("deployment", None, "port 8080, service web"),
        ("setting", "https://intern.acorn.corp", ""),
    ]
    text = (out / "appsec-assessment.md").read_text()
    assert "**Check:** Send POST `https://intern.acorn.corp/rest/login` without a name." in text
    prompts = [prompt for group in host.prompts.values() for prompt in group]
    assert prompts and not any("intern.acorn.corp" in prompt for prompt in prompts)
