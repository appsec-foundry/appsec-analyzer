"""Analyzer and Verifier share a repository, not code: neither imports the other.

They meet only in `appsec-assessment.yaml` and in the command `appsec-analyzer verify`,
which starts the separately installed Verifier as a process of its own.
"""

from __future__ import annotations

import ast
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VERIFIER = "verifier/"
# The engine modules are imported by their directory under scripts/, such as `renderers`.
ENGINE = {path.name for path in (ROOT / "scripts").iterdir() if path.is_dir() and any(path.glob("*.py"))}
# Checks the Verifier's output with the Analyzer's own report code, in a job that has both.
INTERPLAY_TESTS = {"verifier/tests/test_annotation_context.py"}


def _imports(source: str) -> set[str]:
    """Top-level names a module imports, by statement or by name through importlib."""
    names = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            names.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and not node.level:
            names.add(node.module or "")
        elif isinstance(node, ast.Call) and node.args and isinstance(node.args[0], ast.Constant):
            called = node.func.attr if isinstance(node.func, ast.Attribute) else getattr(node.func, "id", "")
            if called in {"import_module", "find_spec", "__import__"} and isinstance(node.args[0].value, str):
                names.add(node.args[0].value)
    return {name.partition(".")[0] for name in names}


def _sources() -> list[str]:
    listed = subprocess.run(["git", "-C", str(ROOT), "ls-files", "*.py"], capture_output=True, text=True, check=True)
    return [name for name in listed.stdout.splitlines() if "/fixtures/" not in name and (ROOT / name).is_file()]


def test_imports_are_found_in_every_form():
    source = "import a.b\nfrom c.d import e\nfrom . import f\ndef g():\n    import h\n    import_module('i.j')\n"
    assert _imports(source) == {"a", "c", "h", "i"}


def test_neither_program_imports_the_other():
    sources = _sources()
    assert any(name.startswith(VERIFIER) for name in sources) and "renderers" in ENGINE
    crossing = {}
    for name in sources:
        foreign = {"appsec_analyzer", *ENGINE} if name.startswith(VERIFIER) else {"appsec_verifier", "verifier"}
        found = _imports((ROOT / name).read_text(encoding="utf-8")) & foreign
        if found and name not in INTERPLAY_TESTS:
            crossing[name] = sorted(found)
    assert crossing == {}
