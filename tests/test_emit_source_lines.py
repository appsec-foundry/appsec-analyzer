"""REQ-014: the assessment records the cited code and its function for the exported data flow diagrams."""

from __future__ import annotations

import yaml
from model import emit_source_lines as esl

JS = """\
import { x } from 'y'

export function searchProducts () {
  return (req, res, next) => {
    let criteria = req.query.q
    if (criteria) {
      criteria = criteria.substring(0, 200)
    }
    models.sequelize.query(`SELECT ${criteria}`)
  }
}

export function other () {
  return 1
}
top.level(call)
"""

PY = """\
class Service:
    def lookup(self, name):
        query = f"SELECT {name}"
        return run(query)


value = compute()
"""

JAVA = """\
public class UserController {
    @GetMapping("/users")
    public ResponseEntity<List<User>> findUsers(@RequestParam String q) {
        return repo.find(q);
    }
}
"""


def _finding(*sites, cwe="CWE-89"):
    rows = [dict(file=file, line=line) for file, line in sites]
    return {
        "id": "T-001",
        "cwe": cwe,
        "mechanism_trace": {
            "input": rows[0],
            "sink": rows[-1],
            "connection": "x" * 20,
            "control": {"status": "absent-at-sink", "location": rows[-1], "explanation": "y" * 20},
        },
        "input_source": {"basis": "review", "values": [{"evidence": rows}]},
    }


def test_enclosing_function_skips_siblings_and_statements():
    lines = JS.splitlines()
    assert esl.enclosing_function(lines, 5) == "searchProducts"
    assert esl.enclosing_function(lines, 7) == "searchProducts"
    assert esl.enclosing_function(lines, 14) == "other"
    # A top-level statement after a function belongs to no function.
    assert esl.enclosing_function(lines, 16) is None
    assert esl.enclosing_function(PY.splitlines(), 3) == "lookup"
    assert esl.enclosing_function(PY.splitlines(), 7) is None
    assert esl.enclosing_function(JAVA.splitlines(), 4) == "findUsers"


def test_source_lines_reads_only_cited_lines_inside_the_repository(tmp_path):
    repo = tmp_path / "repo"
    (repo / "routes").mkdir(parents=True)
    (repo / "routes" / "search.ts").write_text(JS)
    (tmp_path / "outside.ts").write_text("secret()\n")
    sources = esl._Sources(repo)
    finding = _finding(("routes/search.ts", 5), ("routes/search.ts", 9))
    finding["input_source"]["values"][0]["evidence"] += [
        dict(file="../outside.ts", line=1),
        dict(file="/etc/passwd", line=1),
        dict(file="routes/search.ts", line=999),
        dict(file="routes/search.ts", line=5, repository_id="repo-" + "1" * 16, sha256="a" * 64),
    ]
    assert esl.source_lines(finding, sources) == [
        {"file": "routes/search.ts", "line": 5, "code": "let criteria = req.query.q", "function": "searchProducts"},
        {
            "file": "routes/search.ts",
            "line": 9,
            "code": "models.sequelize.query(`SELECT ${criteria}`)",
            "function": "searchProducts",
        },
    ]


def test_source_lines_record_the_evidence_of_an_injection_finding(tmp_path):
    """The affected code of an injection finding without a trace is shown in its data flow (REQ-014)."""
    repo = tmp_path / "repo"
    (repo / "routes").mkdir(parents=True)
    (repo / "routes" / "search.ts").write_text(JS)
    sources = esl._Sources(repo)
    untraced = {"id": "T-002", "cwe": "CWE-89", "evidence": [dict(file="routes/search.ts", line=9)]}
    assert esl.source_lines(untraced, sources) == [
        {
            "file": "routes/search.ts",
            "line": 9,
            "code": "models.sequelize.query(`SELECT ${criteria}`)",
            "function": "searchProducts",
        }
    ]
    # Other classes draw no data flow without a trace, so their evidence is not read.
    assert esl.source_lines(dict(untraced, cwe="CWE-862"), sources) == []
    qualified = dict(untraced, evidence=[dict(file="routes/search.ts", line=9, repository_id="repo-" + "1" * 16)])
    assert esl.source_lines(qualified, sources) == []


def test_source_lines_never_record_secrets(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "config.js").write_text(
        'function connect () {\n  const password = "Sup3rS3cretPassw0rd!"\n  return db(password)\n}\n'
    )
    sources = esl._Sources(repo)
    lines = esl.source_lines(_finding(("config.js", 2), ("config.js", 3)), sources)
    assert lines[0]["code"] is None and lines[0]["function"] == "connect"
    assert lines[1]["code"] == "return db(password)"
    # A finding about a stored secret keeps no code at all.
    assert all(row["code"] is None for row in esl.source_lines(_finding(("config.js", 3), cwe="CWE-798"), sources))


def test_apply_writes_valid_lines_and_recomputes(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(PY + "x = '" + "a " * 400 + "'\n")
    out = tmp_path / "out"
    out.mkdir()
    stale = {"id": "T-002", "source_lines": [{"file": "gone.py", "line": 1, "code": "old", "function": None}]}
    model = {"threats": [_finding(("app.py", 3), ("app.py", 8)), stale]}
    (out / "threat-model.yaml").write_text(yaml.safe_dump(model))
    assert esl.apply(out, repo) == 0
    threats = yaml.safe_load((out / "threat-model.yaml").read_text())["threats"]
    first, second = threats[0]["source_lines"]
    assert first["code"] == 'query = f"SELECT {name}"'
    assert len(second["code"]) <= 300 and second["code"].endswith(" …")
    assert "source_lines" not in threats[1]
