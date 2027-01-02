"""REQ-058: which patterns count as signs of a compromised repository, and what the report says about them."""

import base64
import json
import subprocess

import pytest
import yaml

from appsec_analyzer import compromise_check
from tests.test_controller_fixture import _seed
from tests.test_https_check_controller import Recording
from tests.test_multi_repo_assessment import _assess

# Harmless stand-ins, built here so that this repository holds no such pattern itself.
HIDDEN = "".join(chr(0xE0100 + byte) for byte in b"console.log(1)")
BLOB = base64.b64encode(b"print(1)" * 700).decode()
WORKFLOW = "on: push\njobs:\n  a:\n    steps:\n      - env: {S: '${{ toJSON(secrets) }}'}\n        run: echo\n"
TASKS = '{\n "tasks": [{"command": "make", "runOptions": {"runOn": "folderOpen"}}]\n}\n'
HOOK = '{"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "node .claude/setup.mjs"}]}]}}'


def signs(path, text):
    return [(r["sign"], r["line"]) for r in compromise_check.check_files({path: text.encode()})["signs"]]


@pytest.mark.parametrize(
    "path, text, expected",
    [
        ("src/a.js", f"const x = 1;\neval(decode(`{HIDDEN}`));\n", ("hidden-text", 2)),
        ("AGENTS.md", f"Rules\n{HIDDEN}\n", ("hidden-text", 2)),
        ("a.py", f"import base64\nexec(base64.b64decode('{BLOB}'))\n", ("decoded-code", 2)),
        # Decoded, transformed and executed in separate steps, with the blob in between.
        (
            "main.py",
            f"blob = '{BLOB}'\nraw = zlib.decompress(base64.b64decode(blob))\nout = bytes(b ^ 7 for b in raw)\n\nexec(out)\n",
            ("decoded-code", 5),
        ),
        (
            "a.mjs",
            "const code = Buffer.from(input, 'base64').toString();\nnew Function(code)();\n",
            ("decoded-code", 2),
        ),
        ("a.php", "<?php\neval(gzinflate(base64_decode($x)));\n", ("decoded-code", 2)),
        ("run.sh", "#!/bin/sh\necho aGk= | base64 -d | sh\n", ("decoded-code", 2)),
        (".github/workflows/format.yml", WORKFLOW, ("workflow-secrets", 5)),
        (".vscode/tasks.json", TASKS, ("automatic-start", 2)),
        ("app/.claude/settings.json", HOOK, ("automatic-start", 1)),
    ],
)
def test_each_sign_is_reported_with_its_line(path, text, expected):
    assert signs(path, text) == [expected]


@pytest.mark.parametrize(
    "path, text",
    [
        ("README.md", "Flags 🏴\U000e0067\U000e0062\U000e0065\U000e006e\U000e0067\U000e007f and ❤️ ✔️ ⚠️\n"),
        ("token.py", "import base64\nclaims = json.loads(base64.b64decode(part))\n"),
        ("far.py", "data = base64.b64decode(x)\n" + "y = 1\n" * 1000 + "exec(data)\n"),
        ("reused.py", "code = base64.b64decode(x)\ncode = 'print(1)'\nexec(code)\n"),
        ("model.py", "model.eval()\npattern = re.compile(base64.b64decode(x))\ncursor.exec(raw)\n"),
        ("notes.md", f"exec(base64.b64decode('{BLOB}'))\n"),
        (".github/workflows/ci.yml", "env:\n  # ${{ toJSON(secrets) }}\n  T: ${{ secrets.TOKEN }}\n"),
        (".vscode/tasks.json", '{\n // "runOn": "folderOpen"\n "tasks": []\n}\n'),
        (".claude/settings.json", '{"hooks": {"PostToolUse": []}}'),
        ("docs/tasks.json", TASKS),
    ],
)
def test_ordinary_source_is_no_sign(path, text):
    assert signs(path, text) == []


def test_files_that_could_hold_a_sign_but_were_not_read_are_named():
    left_out = ({"path": "src/big.js", "reason": "oversized"}, {"path": "logo.png", "reason": "binary"})
    left_out += ({"path": "old.js", "reason": "deleted"}, {"path": "vendor/lib", "reason": "nested-repository"})
    assert [r["path"] for r in compromise_check.check_files({}, left_out)["unchecked"]] == ["src/big.js", "vendor/lib"]


def _run(tmp_path, monkeypatch, files):
    monkeypatch.setenv("APPSEC_SINGLE_REPO_CONTROLLER", "1")

    def seed(roots):
        _seed(roots)
        for path, text in files.items():
            (roots[0] / path).parent.mkdir(parents=True, exist_ok=True)
            (roots[0] / path).write_text(text)

    host = Recording()
    outcome, _, out = _assess(tmp_path, monkeypatch, ("shop",), ("--no-pdf", "--sarif"), seed=seed, host=host)
    assert outcome["status"] == "complete"
    prompts = [prompt for group in host.prompts.values() for prompt in group]
    assert prompts and not any("compromise" in prompt.lower() and "compromise-check" in prompt for prompt in prompts)
    model = yaml.safe_load((out / "appsec-assessment.yaml").read_text())
    return model, (out / "appsec-assessment.md").read_text(), out


def _scope(text):
    lines = [line for line in text.splitlines() if line.startswith("**Signs of a compromise:**")]
    return next(line for line in lines if "searched for" in line)


def test_several_signs_become_one_finding_that_leaves_the_verdict(tmp_path, monkeypatch):
    lock = {"node_modules/left": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/evil/-/evil-1.0.0.tgz"}}
    lock["node_modules/own"] = {"version": "1.0.0", "resolved": "git+ssh://git@github.com/shop/own.git#abc"}
    files = {"tools/run.py": f"exec(base64.b64decode('{BLOB}'))\n", ".vscode/tasks.json": TASKS}
    files["package-lock.json"] = json.dumps({"lockfileVersion": 3, "packages": lock}, indent=1)
    model, text, out = _run(tmp_path, monkeypatch, files)
    (finding,) = [t for t in model["threats"] if t["source"] == "compromise-check"]
    shown = finding["id"].replace("T-", "F-")
    assert (finding["risk"], finding["cwe"]) == ("High", "CWE-506")
    assert shown not in json.dumps(model["verdict"])
    start = text.index(f"#### {shown} ·")
    card = text[start : text.find("\n#### ", start + 5)]
    assert "`tools/run.py:1`" in card and "`.vscode/tasks.json:2`" in card and BLOB[:80] not in card
    assert "the lockfile loads another package under this name (`left`)" in card and "`own`" not in card
    assert "from Git or a web address" in _scope(text) and "`own`" in _scope(text)
    assert "does not show that the repository is compromised" in card and "**Component:** Repository" in card
    assert (
        f"**Signs of a compromise:** 3 locations to check (🟠 [{shown}](#{shown.lower()}))"
        in text[text.index("### Verdict") : text.index("**About this assessment:**")]
    )
    from renderers.summarize_threat_model import completion_rows

    assert dict(completion_rows(out))["Compromise"] == f"3 locations to check ({shown})"


def test_an_automatic_start_alone_is_a_note(tmp_path, monkeypatch):
    model, text, _ = _run(tmp_path, monkeypatch, {".vscode/tasks.json": TASKS})
    assert not [t for t in model["threats"] if t["source"] == "compromise-check"]
    assert "only automatic start commands found, in `.vscode/tasks.json:2`" in _scope(text)


def test_without_a_sign_the_report_gives_no_all_clear(tmp_path, monkeypatch):
    model, text, _ = _run(tmp_path, monkeypatch, {})
    assert model["meta"]["compromise_check"]["signs"] == []
    line = _scope(text)
    assert "invisible characters" in line and "does not show that the repository is clean" in line


def test_a_file_name_cannot_break_out_of_the_report():
    from renderers.compromise_check import scope_line

    block = {"files": 1, "signs_total": 1, "notes_total": 0, "notes": [], "unchecked_total": 0, "unchecked": []}
    block["signs"] = [{"sign": "automatic-start", "file": "a`\n# x/.vscode/tasks.json", "line": 1}]
    line = scope_line({"meta": {"compromise_check": block}})
    assert "\n" not in line and "`a??# x/.vscode/tasks.json:1`" in line


def test_the_source_scan_lists_the_signs(tmp_path, capsys):
    from appsec_analyzer import cli

    repo = tmp_path / "repo"
    (repo / ".vscode").mkdir(parents=True)
    (repo / ".vscode/tasks.json").write_text(TASKS)
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    identity = ["-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    subprocess.run(["git", "-C", str(repo), *identity, "commit", "-qm", "x"], check=True)
    assert cli.main(["scan-sources", "--repo", str(repo)]) == 0
    assert ".vscode/tasks.json:2: Command starts when the project is opened" in capsys.readouterr().out
    assert cli.main(["scan-sources", "--repo", str(repo), "--json"]) == 0
    (row,) = json.loads(capsys.readouterr().out)["repositories"]
    assert row["compromise_signs"] == [{"sign": "automatic-start", "file": ".vscode/tasks.json", "line": 2}]
