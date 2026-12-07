"""REQ-012: proposed code changes are checked against the examined source before a report shows them."""

from copy import deepcopy

import pytest
from model import fix_proposals

REPO = "repo-0123456789abcdef"
SEARCH = "routes/search.ts"
DB = "lib/db.ts"
SOURCES = {
    (REPO, SEARCH): [
        "import { db } from '../lib/db'",
        "",
        "export function search (req, res) {",
        "  const term = req.query.q",
        "  const rows = db.query(`SELECT * FROM products WHERE name LIKE '%${term}%'`)",
        "  res.json(rows)",
        "}",
    ],
    (REPO, DB): ["export const db = { query: (sql, params) => pool.execute(sql, params) }"],
    (REPO, "server.ts"): ["app.use('/search', security.isAuthorized())"],
}
ALLOWED = frozenset({(REPO, SEARCH), (REPO, DB)})


class Scope:
    """Serves admitted lines like AssessmentScope.read: bounded ranges, an error outside the scope."""

    def __init__(self, sources=SOURCES):
        self.sources = sources
        self.reads = []

    def read(self, repository_id, path, start=1, end=200):
        self.reads.append((repository_id, path, start, end))
        lines = self.sources.get((repository_id, path))
        if lines is None or start > len(lines):
            raise ValueError("outside the admitted scope")
        return {"lines": lines[start - 1 : end]}


def _finding(**changes):
    return {
        "key": "T-001",
        "locations": [{"repository_id": REPO, "file": SEARCH, "line": 5}],
        "requirements": [{"id": "SEC-INJ-1", "text": "Bind query values."}],
        **changes,
    }


def _change(start=4, lines=None, file=SEARCH):
    return {
        "repository_id": REPO,
        "file": file,
        "start_line": start,
        "lines": lines
        or [
            {"op": "context", "text": SOURCES[(REPO, SEARCH)][3]},
            {"op": "remove", "text": SOURCES[(REPO, SEARCH)][4]},
            {"op": "add", "text": "  const rows = db.query('SELECT * FROM products WHERE name LIKE ?', [term])"},
        ],
    }


def _entry(**changes):
    entry = {
        "key": "T-001",
        "outcome": "change",
        "reason": "The term is bound as a parameter, so it cannot change the query.",
        "check": "Search for ' OR 1=1 -- and expect no additional products.",
        "changes": [_change()],
        "built_on": [{"name": "db.query", "repository_id": REPO, "file": DB, "line": 1}],
        "requirement_ids": ["SEC-INJ-1"],
    }
    entry.update(changes)
    return {k: v for k, v in entry.items() if v is not None}


def _errors(entry, finding=None, allowed=ALLOWED):
    return fix_proposals.entry_errors(Scope(), finding or _finding(), entry, allowed)


def test_a_change_that_matches_the_source_and_covers_the_location_is_accepted():
    assert _errors(_entry()) == []
    # Trailing blanks are not part of the comparison; the indentation is.
    lines = deepcopy(_change()["lines"])
    lines[1]["text"] += "   "
    assert _errors(_entry(changes=[_change(lines=lines)])) == []


@pytest.mark.parametrize(
    "entry, expected",
    [
        (_entry(changes=[_change(start=3)]), "differs from the source line"),
        (
            _entry(changes=[_change(lines=[{"op": "remove", "text": SOURCES[(REPO, SEARCH)][4].strip()}])]),
            "differs from the source line",
        ),
        (
            _entry(changes=[_change(start=7, lines=[{"op": "context", "text": "}"}, {"op": "remove", "text": "x"}])]),
            "line 8 does not exist",
        ),
        (
            _entry(changes=[_change(lines=[{"op": "context", "text": l} for l in SOURCES[(REPO, SEARCH)][3:5]])]),
            "removes and adds nothing",
        ),
        (
            _entry(
                changes=[
                    _change(lines=[{"op": "context", "text": SOURCES[(REPO, SEARCH)][3]}, {"op": "add", "text": "x"}])
                ]
            ),
            "marks no vulnerable or removed line",
        ),
        (
            _entry(
                changes=[
                    _change(
                        start=1,
                        lines=[{"op": "remove", "text": SOURCES[(REPO, SEARCH)][0]}, {"op": "add", "text": "x"}],
                    )
                ]
            ),
            "no change covers a supplied location",
        ),
        (_entry(changes=[_change(file="server.ts", start=1)]), "not in a readable source of this job"),
        (_entry(changes=[_change(), _change()]), "changes overlap"),
        (_entry(changes=[]), "outcome change needs changes"),
    ],
)
def test_a_change_that_does_not_match_the_examined_source_is_rejected(entry, expected):
    assert any(expected in error for error in _errors(entry)), _errors(entry)


def test_a_file_the_scope_does_not_serve_is_outside_the_examined_source():
    allowed = ALLOWED | {(REPO, "gone.ts")}
    errors = _errors(_entry(changes=[_change(file="gone.ts")]), allowed=allowed)
    assert any("outside the examined source" in error for error in errors)


@pytest.mark.parametrize(
    "built_on, expected",
    [
        ([{"name": "escapeHtml", "repository_id": REPO, "file": DB, "line": 1}], "is not written at"),
        ([{"name": "db.query", "repository_id": REPO, "file": DB, "line": 9}], "does not exist"),
        ([{"name": "isAuthorized", "repository_id": REPO, "file": "server.ts", "line": 1}], "not a readable source"),
    ],
)
def test_a_project_part_must_stand_at_its_cited_line_in_a_readable_file(built_on, expected):
    assert any(expected in error for error in _errors(_entry(built_on=built_on)))


def test_a_requirement_counts_only_when_it_was_supplied_for_the_finding():
    assert any("SEC-OTHER-1 was not supplied" in e for e in _errors(_entry(requirement_ids=["SEC-OTHER-1"])))
    # Without a configured catalog no requirement is supplied, so none can be claimed.
    errors = _errors(_entry(), finding=_finding(requirements=[]))
    assert errors == ["requirement SEC-INJ-1 was not supplied for this finding"]


def test_steps_name_where_the_change_belongs_and_propose_no_code():
    steps = _entry(
        outcome="steps", changes=None, built_on=None, location={"repository_id": REPO, "file": DB, "line": 1}
    )
    assert _errors(steps) == []
    assert any("needs the location" in e for e in _errors({**steps, "location": None}))
    assert any("proposes no changes" in e for e in _errors({**steps, "changes": [_change()]}))
    outside = {**steps, "location": {"repository_id": REPO, "file": "server.ts", "line": 1}}
    assert any("not a readable source" in e for e in _errors(outside))


def test_an_existing_control_names_the_line_that_applies_it():
    control = {"name": "security.isAuthorized", "repository_id": REPO, "file": "server.ts", "line": 1}
    entry = _entry(outcome="existing_control", changes=None, built_on=None, control=control)
    allowed = ALLOWED | {(REPO, "server.ts")}
    assert _errors(entry, allowed=allowed) == []
    assert any("needs the control" in e for e in _errors({**entry, "control": None}, allowed=allowed))
    wrong = {**entry, "control": {**control, "name": "security.denyAll"}}
    assert any("is not written at server.ts:1" in e for e in _errors(wrong, allowed=allowed))


def test_a_reply_names_each_supplied_finding_at_most_once():
    findings = [_finding()]
    reply = {"fixes": [_entry(), _entry(), _entry(key="T-099")]}
    errors = fix_proposals.check(Scope(), findings, reply, ALLOWED)
    assert errors == ["T-001: appears more than once", "T-099: names no supplied finding"]
    assert fix_proposals.check(Scope(), findings, {"fixes": [_entry()]}, ALLOWED) == []


def test_salvage_keeps_the_valid_proposals_and_drops_the_rest():
    findings = [_finding(), _finding(key="T-002")]
    reply = {
        "fixes": [_entry(changes=[_change(start=3)]), _entry(key="T-002"), _entry(key="T-002"), _entry(key="T-099")]
    }
    kept = fix_proposals.keep_valid(Scope(), findings, reply, ALLOWED)
    assert [row["key"] for row in kept["fixes"]] == ["T-002"]


def test_each_file_is_read_once_per_reply_in_bounded_ranges():
    scope = Scope({**SOURCES, (REPO, SEARCH): SOURCES[(REPO, SEARCH)] * 120})
    finding = _finding()
    reply = {"fixes": [_entry()]}
    assert fix_proposals.check(scope, [finding], reply, ALLOWED) == []
    search_reads = [row for row in scope.reads if row[1] == SEARCH]
    assert [row[2:] for row in search_reads] == [(1, 399), (400, 798), (799, 1197)]
    assert all(end - start < 400 for _, _, start, end in scope.reads)


def _threat(identifier="T-001", **changes):
    return {
        "id": identifier,
        "component": "api",
        "title": "SQL injection in product search",
        "risk": "High",
        "cwe": "CWE-89",
        "scenario": "An attacker sends a crafted search term.",
        "evidence": [{"file": "api/" + SEARCH, "line": 5}],
        "remediation": {"steps": ["Bind the term.", "  ", "Add a test."]},
        **changes,
    }


def _split(path):
    if not path.startswith("api/"):
        raise ValueError("not a workspace path")
    return REPO, path[len("api/") :]


def test_findings_to_fix_sends_each_located_finding_with_up_to_three_locations():
    instances = [{"file": f"api/{name}.ts", "line": n} for n, name in enumerate("abcd", 1)]
    model = {
        "threats": [
            _threat(),
            _threat("T-002", instances=[{"file": "vendor/x.js", "line": 1}, *instances]),
            _threat("T-003", evidence=[{"file": "vendor/x.js", "line": 2}]),
            _threat("T-004", evidence=[]),
            _threat("AC-001"),
            _threat("T-005", component="web"),
        ]
    }
    groups = fix_proposals.findings_to_fix(model, _split)
    assert list(groups) == ["api", "web"]
    first, second = groups["api"]
    assert [first["key"], second["key"], groups["web"][0]["key"]] == ["T-001", "T-002", "T-005"]
    assert first["locations"] == [{"repository_id": REPO, "file": SEARCH, "line": 5}]
    assert first["steps"] == ["Bind the term.", "Add a test."] and first["cwe"] == "CWE-89"
    assert "requirements" not in first
    # A location outside the workspace is left out; the remaining ones are capped at three.
    assert [row["file"] for row in second["locations"]] == ["a.ts", "b.ts", "c.ts"]


def test_findings_to_fix_adds_the_violated_catalog_requirements_with_their_blueprint():
    catalog = {
        "rows": [
            {
                "requirements": [
                    {
                        "id": "SEC-INJ-1",
                        "text": "Bind query values.",
                        "blueprint_guidance": [
                            {"blueprint": "db", "section": "Queries", "guidance": "Use db.query with ?"}
                        ],
                    },
                    {"id": "SEC-LOG-1", "text": "Log access."},
                ]
            }
        ]
    }
    model = {"threats": [_threat(violated_requirements=["SEC-INJ-1", "SEC-GONE"], requirement_id="SEC-INJ-1")]}
    (request,) = fix_proposals.findings_to_fix(model, _split, catalog)["api"]
    assert request["requirements"] == [
        {
            "id": "SEC-INJ-1",
            "text": "Bind query values.",
            "blueprint_guidance": [{"blueprint": "db", "section": "Queries", "guidance": "Use db.query with ?"}],
        }
    ]


def test_attach_gives_each_finding_its_proposal_in_workspace_paths_and_drops_stale_ones():
    merged = {"threats": [{"t_id": "T-001"}, {"t_id": "T-002", "proposed_fix": {"outcome": "steps"}}]}
    control = {"name": "db.query", "repository_id": REPO, "file": DB, "line": 1}
    accepted = {"T-001": _entry(control=control)}
    fix_proposals.attach(merged, accepted, lambda rid, path: f"{rid[:4]}/{path}")
    fix = merged["threats"][0]["proposed_fix"]
    assert fix["changes"] == [{"file": f"repo/{SEARCH}", "line": 4, "lines": _change()["lines"]}]
    assert fix["built_on"] == [{"name": "db.query", "file": f"repo/{DB}", "line": 1}]
    assert fix["control"] == {"name": "db.query", "file": f"repo/{DB}", "line": 1}
    assert fix["requirement_ids"] == ["SEC-INJ-1"] and fix["outcome"] == "change"
    assert "proposed_fix" not in merged["threats"][1]


def test_a_change_copied_from_the_prompt_with_a_scope_wide_masked_value_is_accepted():
    """The prompt masks values learned in any file; the stored line still has them in clear text."""
    from runtime.model_secrets import ModelSecrets

    scope = Scope()
    scope.model_secrets = ModelSecrets(["products"])
    shown = scope.model_secrets.text(SOURCES[(REPO, SEARCH)][4])
    assert shown != SOURCES[(REPO, SEARCH)][4]
    lines = deepcopy(_change()["lines"])
    lines[1]["text"] = shown
    entry = _entry(changes=[_change(lines=lines)])
    assert fix_proposals.entry_errors(scope, _finding(), entry, ALLOWED) == []
    assert fix_proposals.entry_errors(Scope(), _finding(), entry, ALLOWED)
