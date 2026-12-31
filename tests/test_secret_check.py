"""REQ-062: which values count as credentials, which are left out, and what the report says about them."""

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml
from model import secret_finding

from appsec_analyzer import secret_check
from tests.test_controller_fixture import _seed
from tests.test_https_check_controller import Recording
from tests.test_multi_repo_assessment import _assess

# Invented values, joined here so that no scanner takes this file for a leak.
PLAIN = "Sup3rS3cret" + "!42"
HEX = "8f7a6b5c4d3e2f1a" + "0b9c8d7e6f5a4b3c"
AWS = "AKIA" + "Q3EGR7T2PLMN5WXY"
KEY = "-----BEGIN RSA PRIVATE " + "KEY-----"
KEY_BODY = "MIIEpAIBAAKCAQEA1c7+9z5Pad7OejecsQ0buzB2wYQnL8"


def found(path, text):
    return [(hit.line, hit.kind) for hit in secret_check.find(path, text)[0]]


@pytest.mark.parametrize(
    "path, text, kind",
    [
        (".env", f"DB_PASSWORD={PLAIN}\n", "password"),
        ("application.properties", f"spring.datasource.password={PLAIN}\n", "password"),
        ("appsettings.json", f'{{"Db": "Server=db;User Id=sa;Password={PLAIN};"}}', "connection-password"),
        ("appsettings.json", f'{{"Jwt": {{"Issuer": "x", "Key": "{HEX}"}}}}', "secret"),
        ("k8s/secret.yaml", "kind: Secret\ndata:\n  vault: U3VwM3JTM2NyZXQhNDI=\n", "secret"),
        ("deploy.yaml", f"env:\n  - name: DB_PASSWORD\n    value: {PLAIN}\n", "password"),
        ("docker-compose.yml", f"environment:\n  - MYSQL_ROOT_PASSWORD={PLAIN}\n", "password"),
        ("Dockerfile", f"FROM x\nENV DB_PASSWORD={PLAIN}\n", "password"),
        ("web.config", f'<add key="DbPassword" value="{PLAIN}" />', "password"),
        ("application.yml", f"jwt:\n  secret: ${{JWT_SECRET:{HEX}}}\n", "secret"),
        ("a.js", "const s = process.env.JWT_SECRET || 'geheim'\n", "secret"),
        ("a.py", "KEY = os.environ.get('SECRET_KEY', 'geheim')\n", "secret"),
        ("a.php", "$k = env('APP_SECRET', 'geheim');\n", "secret"),
        ("server.ts", "app.use(cookieParser('kekse'))\n", "secret"),
        ("a.js", "jwt.sign({ id: f(1, 2), role: 'a, b' }, 'kekse')\n", "secret"),
        ("a.js", "app.use(session({\n  resave: false,\n  secret: 'keyboard cat',\n}))\n", "secret"),
        ("a.py", "h = hmac.new(b'kekse', data, 'sha256')\n", "secret"),
        ("m.go", f'var jwtSecret = []byte("{HEX}")\n', "secret"),
        ("K.java", f'static final String DB_PASSWORD = "{PLAIN}";\n', "password"),
        ("a.ts", f"const apiKey: string = '{HEX}'\n", "api-key"),
        ("db.js", f"connect('mongodb://admin:{PLAIN}@db.internal/shop')\n", "connection-password"),
        ("cfg.py", f'x = "{AWS}"\n', "provider-token"),
        ("server.key", f"{KEY}\n{KEY_BODY}\n", "private-key"),
        ("a.ts", f"const k = '{KEY}\\r\\n{KEY_BODY}\\r\\n'\n", "private-key"),
    ],
)
def test_each_form_is_found_with_its_kind(path, text, kind):
    assert kind in [k for _, k in found(path, text)]


@pytest.mark.parametrize(
    "path, text",
    [
        # Filled in at run time, or the name of something else.
        ("a.js", "const password = req.body.password\nconst token = config.get('jwt_secret')\n"),
        ("a.js", "jwt.sign(user, config.get('jwt.secret'))\napp.use(cookieParser(settings.get('cookie secret')))\n"),
        ("a.py", "SECRET = os.environ['APP_SECRET']\nCONF_CLIENT_SECRET = 'client_secret'\n"),
        ("a.py", "password = password.encode('utf-8')\nraise E('The password is wrong')\n"),
        ("application.yml", "password: ${DB_PASSWORD}\nsecret: ENC(abcDEF123456)\npasswordFile: /run/secrets/db\n"),
        ("d.yml", "env:\n  TOKEN: ${{ secrets.TOKEN }}\n"),
        ("deploy.yaml", "secretKeyRef:\n  name: db\n  key: password\nsecret: db-credentials\n"),
        ("a.tsx", "const labels = { password: 'Passwort', token: 'Bearer', apiKey: 'X-Api-Key' }\n"),
        ("a.js", f"const csrfToken = '{HEX}'\nconst publicKey = '{HEX}'\n"),
        ("a.py", "user.password = '$2b$12$abcdefghijklmnopqrstuv'\n"),
        ("firebase.js", 'const c = { apiKey: "AIza' + "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q" + '", authDomain: "x" }\n'),
        ("README.md", f"Set DB_PASSWORD={PLAIN}\n"),
        ("mail.svg", f"password={PLAIN}\n"),
    ],
)
def test_references_labels_and_public_values_are_neither_found_nor_counted(path, text):
    assert secret_check.find(path, text) == ([], 0)


@pytest.mark.parametrize(
    "path, text",
    [
        (".env", "DB_PASSWORD=changeme\n"),
        (".env", "API_SECRET=your-secret-here\n"),
        ("docker-compose.yml", "POSTGRES_PASSWORD: postgres\n"),
        ("a.js", "const s = process.env.JWT_SECRET || '<your secret>'\n"),
        ("a.py", "db = 'postgres://shop:shop@localhost/shop'\n"),
        ("a.py", f"# password = '{PLAIN}'\n"),
        ("a.py", f'def f():\n    """Call it.\n\n    password="{PLAIN}"\n    """\n'),
        ("lib.rs", f'fn a() {{}}\n#[cfg(test)]\nmod t {{ const PASSWORD: &str = "{PLAIN}"; }}\n'),
        (".github/workflows/ci.yml", f"env:\n  POSTGRES_PASSWORD: {PLAIN}\n"),
        ("pay.py", "STRIPE_SECRET = 'sk_test_" + "4eC39HqLyjWDarjtT1zdp7dc'\n"),
    ],
)
def test_test_and_placeholder_values_are_left_out_and_counted(path, text):
    assert secret_check.find(path, text) == ([], 1)


def _repo(files, exclusions=(), root=Path()):
    data = {path: text.encode() for path, text in files.items()}
    return SimpleNamespace(files=data, exclusions=exclusions, root=root, repository_id="r")


def test_credentials_of_test_and_example_files_are_only_counted():
    line = f"password = '{PLAIN}'\n"
    paths = ("tests/a.py", "src/a.spec.ts", "examples/a.py", "src/test/resources/a.properties", ".env.example")
    result = secret_check.check_repository(_repo(dict.fromkeys(paths, line) | {"node_modules/x/a.js": line}))
    assert (result["rows"], result["left_out"]) == ([], len(paths))


def test_files_the_capture_leaves_out_are_read_and_unreadable_ones_named(tmp_path):
    (tmp_path / ".env").write_text(f"DB_PASSWORD={PLAIN}\n")
    (tmp_path / "store.p12").write_bytes(b"\x30\x82\x00\xff")
    rows = tuple({"path": name, "reason": "sensitive-name"} for name in (".env", "store.p12"))
    result = secret_check.check_repository(_repo({}, rows, tmp_path))
    assert [(r["path"], r["line"], r["captured"]) for r in result["rows"]] == [(".env", 1, False)]
    assert result["unread"] == ["store.p12"]


def _model(*threats):
    return {"meta": {}, "threats": list(threats), "mitigations": []}


def _threat(cwe, file, line, **more):
    return {"id": "T-001", "source": "stride", "cwe": cwe, "evidence": [{"file": file, "line": line}], **more}


def _check(files):
    from orchestrator.assessment_workspace import Namespaces  # noqa: F401  (the shape `names` has in a run)

    names = SimpleNamespace(qualify=lambda rid, path: path)
    return secret_check.check(SimpleNamespace(repositories=[_repo(files)]), names)


KEYS = {
    "lib/keys.js": f"const signingSecret = '{HEX}'\n\n\n\nsign(data, signingSecret)\n",
    "lib/copy.js": f"\nconst otherSecret = '{HEX}'\n",
}


@pytest.mark.parametrize(
    "threat, reported",
    [
        (_threat("CWE-798", "lib/keys.js", 1), 2),  # and the same value in the second file
        (_threat("CWE-321", "lib/keys.js", 5), 2),  # anchored where the key is used
        (_threat("CWE-522", "lib/keys.js", 5), 0),  # another weakness that only uses the key
        (_threat("CWE-89", "lib/keys.js", 1), 0),
        (_threat("CWE-798", "lib/other.js", 1), 0),
        (_threat("CWE-798", "lib/keys.js", 1, evidence_review_contradicted={"reason": "x"}), 0),
    ],
)
def test_a_credential_another_finding_reports_is_not_reported_again(threat, reported):
    from model import secret_finding

    model = _model(threat)
    added = secret_finding.add(model, _check(KEYS))
    block = model["meta"]["secret_check"]
    assert (block["locations_total"], block["reported_elsewhere"]) == (2, reported)
    assert (added is None) == (reported == 2)
    assert HEX not in json.dumps(model)


def test_the_rating_follows_the_kind():
    from model import secret_finding

    for text, rating in ((f"password = '{PLAIN}'\n", "Medium"), (f'x = "{AWS}"\n', "High")):
        model = _model()
        secret_finding.add(model, _check({"a.py": text}))
        assert model["threats"][0]["risk"] == rating


def test_a_long_generated_line_is_skipped_and_large_files_stay_fast():
    text = "a" * 3000 + f"password='{PLAIN}'\n" + "const token = next(token)\n" * 20_000
    assert secret_check.find("a.js", text) == ([], 0)


def _run(tmp_path, monkeypatch, files):
    def seed(repos):
        _seed(repos)
        repo = repos[0]
        for name, text in files.items():
            (repo / name).parent.mkdir(parents=True, exist_ok=True)
            (repo / name).write_text(text)
        subprocess.run(["git", "-C", str(repo), "add", "-A", "-f"], check=True)
        identity = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"]
        subprocess.run(["git", "-C", str(repo), *identity, "commit", "-qm", "files"], check=True)

    host = Recording()
    outcome, _, out = _assess(tmp_path, monkeypatch, ("shop",), ("--no-pdf", "--sarif"), seed=seed, host=host)
    assert outcome["status"] == "complete"
    prompts = [prompt for group in host.prompts.values() for prompt in group]
    return yaml.safe_load((out / "appsec-assessment.yaml").read_text()), out, prompts


def test_a_run_reports_the_credentials_without_their_values(tmp_path, monkeypatch, capsys):
    files = {
        ".env": f"DB_PASSWORD={PLAIN}\n",
        "lib/session.js": f"const secret = process.env.SESSION_SECRET || '{HEX}'\n",
        ".env.example": "DB_PASSWORD=changeme\n",
    }
    model, out, prompts = _run(tmp_path, monkeypatch, files)
    (finding,) = [t for t in model["threats"] if t["source"] == "secret-check"]
    shown = finding["id"].replace("T-", "F-")
    assert (finding["cwe"], [row["file"] for row in finding["evidence"]]) == ("CWE-798", ["lib/session.js"])
    assert shown not in json.dumps(model["verdict"])
    text = (out / "appsec-assessment.md").read_text()
    start = text.index(f"#### {shown} ·")
    card = text[start : text.find("\n#### ", start + 5)]
    assert "`.env:1`: password" in card and "`lib/session.js:1`: secret or signing key" in card
    lines = [line for line in text.splitlines() if line.startswith("**Credentials in the source:**")]
    scope = next(line for line in lines if "searched with fixed rules" in line)
    assert "Left out as likely test or placeholder values: 1 location." in scope
    result = json.loads((out / "appsec-assessment.sarif.json").read_text())["runs"][0]["results"]
    (row,) = [r for r in result if r["ruleId"] == finding["id"]]
    places = {place["physicalLocation"]["artifactLocation"]["uri"] for place in row["locations"]}
    assert places == {".env", "lib/session.js"}
    # No value in a model request, on the console or in any result file.
    assert prompts and not any(value in prompt for prompt in prompts for value in (PLAIN, HEX))
    console = capsys.readouterr()
    assert not any(value in console.out + console.err for value in (PLAIN, HEX))
    for path in out.rglob("*"):
        if path.is_file():
            data = path.read_bytes()
            assert PLAIN.encode() not in data and HEX.encode() not in data, path.name


def test_without_a_hit_the_report_gives_no_all_clear(tmp_path, monkeypatch):
    model, out, _ = _run(tmp_path, monkeypatch, {})
    assert model["meta"]["secret_check"]["locations"] == []
    assert not [t for t in model["threats"] if t["source"] == "secret-check"]
    assert "does not show that the source is free of credentials" in (out / "appsec-assessment.md").read_text()


def test_a_file_name_cannot_break_out_of_the_report():
    from renderers.secret_check import scope_line

    block = {"files": 1, "locations_total": 0, "reported_elsewhere": 0, "locations": [], "left_out": 0}
    block |= {"unchecked_total": 1, "unchecked": ["a`\n# x/store.p12"]}
    line = scope_line({"meta": {"secret_check": block}})
    assert "\n" not in line and "`a??# x/store.p12`" in line


def test_credentials_the_general_masking_misses_stay_out_of_model_input():
    text = f"app.use(cookieParser('kekse'))\nconst a = env.SESSION_SECRET || '{HEX}'\nlog('{HEX}', 'kekse', 1)\n"
    masked, everywhere = secret_check.hide("server.js", text)
    assert masked.splitlines()[0] == "app.use(cookieParser('**** (5 chars)'))"
    # A short word is masked only where it is the key; elsewhere it is ordinary text.
    assert HEX not in masked and "'kekse'" in masked.splitlines()[2] and everywhere == [HEX]
    assert secret_check.hide("server.js", masked) == (masked, [])


def test_one_value_in_two_files_is_named_as_shared():
    row = {"line": 3, "kind": "password", "captured": True, "near": {3}, "uses": set()}
    rows = [{**row, "path": "deploy/test.yaml", "credential": 0}, {**row, "path": "deploy/prod.yaml", "credential": 0}]

    def scenario(rows):
        model = {"meta": {}, "threats": [], "mitigations": []}
        secret_finding.add(model, {"files": 2, "rows": rows, "left_out": 0, "unread": []})
        return model["threats"][0]["scenario"]

    assert "1 value is stored in more than one file" in scenario(rows)
    assert "more than one file" not in scenario([rows[0], {**rows[1], "credential": 1}])
