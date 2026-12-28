"""REQ-012/013: each fix stands once on its finding card with its steps and check;
§10 indexes the fixes by priority and invents no guidance."""

import re
import shutil
from copy import deepcopy
from pathlib import Path

import pytest
from renderers import compose_threat_model as compose

from tests.test_compose_threat_model_cov import _mk_ctx

GOLDEN = Path(__file__).parent / "fixtures" / "golden"


def _finding(identifier="T-001", **changes):
    return {
        "id": identifier,
        "title": "SQL injection in product search",
        "risk": "Critical",
        "cwe": "CWE-89",
        "evidence": [{"file": "routes/search.ts", "line": 23}],
        **changes,
    }


def _mitigation(identifier="M-001", **changes):
    return {
        "id": identifier,
        "title": "Parameterize product search",
        "kind": "fix",
        "priority": "P1",
        "effort": "Low",
        "threat_ids": ["T-001"],
        "steps": ["Bind the search term as a query parameter."],
        "verification": "Confirm injection input returns no account records.",
        "file": "routes/search.ts:23",
        **changes,
    }


def _model(mitigations, findings):
    return {"mitigations": mitigations, "threats": [_finding()] if findings is None else findings}


def _register(tmp_path, mitigations, findings=None):
    model = _model(mitigations, findings)
    before = deepcopy(model)
    ctx = _mk_ctx(tmp_path, yaml_data=model)
    text = compose._render_mitigation_register(ctx, None, {"heading": "## 10. Mitigation Register"})
    assert model == before
    return text


def _cards(tmp_path, mitigations, findings=None):
    ctx = _mk_ctx(tmp_path, yaml_data=_model(mitigations, findings))
    text = compose._render_threat_register(ctx, None, {"heading": "## 8. Findings Register"})
    cards = {}
    for chunk in re.split(r"(?m)^(?=#### |### )", text):
        match = re.match(r"#### (F-\d+) ", chunk)
        if match:
            cards[match.group(1)] = chunk.split("\n_**Reliability** says", 1)[0].rstrip()
    return cards


def _fix(tmp_path, mitigations, findings=None):
    """The fix part of the F-001 card, from its **Fix:** label to the classification."""
    card = _cards(tmp_path, mitigations, findings)["F-001"]
    return card.split("**Fix:**", 1)[1].split("**Classification:**", 1)[0]


def test_each_fix_stands_once_on_its_card_and_the_register_links_to_it(tmp_path):
    mitigations = [
        _mitigation("M-003", priority="P3", title="Review the query layer"),
        _mitigation("M-001"),
        _mitigation("M-002", priority="P2", title="Add input boundary checks"),
    ]
    register = _register(tmp_path, mitigations)
    card = _cards(tmp_path, mitigations)["F-001"]
    for m in mitigations:
        anchor = f'<a id="{m["id"].lower()}"></a>'
        assert card.count(anchor) == 1 and anchor not in register
        assert register.count(f"[{m['id']}](#{m['id'].lower()}) — {m['title']}") == 1
    assert register.index("M-001") < register.index("M-002") < register.index("M-003")
    assert register.count("[F-001](#f-001)") == 3
    assert "Bind the search term" not in register and "#### M-" not in register
    # The most urgent fix leads with its priority and effort; the others follow with italic labels.
    assert card.count("**Fix:**") == 1 and card.count("_Also fix:_") == 2
    assert card.index("M-001)") < card.index("M-002)") < card.index("M-003)")
    assert '**Fix:** <a id="m-001"></a>Parameterize product search (P1 Immediate · effort Low · M-001)' in card
    assert card.count("**Check:**") == 1 and card.count("_Check:_") == 2


def test_a_fix_shared_by_findings_stands_on_the_first_card(tmp_path):
    findings = [
        _finding(remediation={"steps": ["Bind every request value.", "Check the product route."]}),
        _finding(
            "T-002",
            title="SQL injection in account lookup",
            remediation={"steps": ["Bind every request value", "Check the account route."]},
        ),
    ]
    cards = _cards(tmp_path, [_mitigation(steps=[], threat_ids=["T-001", "T-002"])], findings)
    first, second = cards["F-001"], cards["F-002"]
    assert first.count("Bind every request value") == 1
    assert "Check the product route." in first and "Check the account route." in first
    assert '<a id="m-001"></a>' in first and '<a id="m-001">' not in second
    assert "**Fix:** same fix as [F-001](#f-001): Parameterize product search (M-001)" in second
    assert "Bind every request value" not in second and "Confirm injection input" not in second
    register = _register(tmp_path, [_mitigation(steps=[], threat_ids=["T-001", "T-002"])], findings)
    row = next(line for line in register.splitlines() if "(#m-001)" in line)
    assert "[F-001](#f-001) — " in row and "<br/>[F-002](#f-002) — " in row


def _rows(register, heading):
    """The table rows of one priority group, header and separator left out."""
    part = register.split(f"### {heading}\n", 1)[1].split("\n### ", 1)[0]
    return [line for line in part.splitlines() if re.match(r"\| .*\(#m-", line)]


def test_the_register_lists_fixes_worst_finding_first_and_reviews_apart(tmp_path):
    findings = [
        _finding("T-001", risk="Medium", title="Missing limit"),
        _finding("T-002", risk="High", title="Missing owner check | orders"),
    ]
    mitigations = [
        _mitigation("M-001", priority="P2", title="Add a limit", effort=None),
        _mitigation("M-002", priority="P2", title="Check the owner (F-002)", threat_ids=["T-002"], effort="High"),
        _mitigation("M-003", priority="P2", kind="review", title="Manual review: verify Missing limit"),
    ]
    register = _register(tmp_path, mitigations, findings)
    owner, limit, review = _rows(register, "P2 — This Sprint")
    # The finding stands in its own cell, so the title does not repeat its ID, and its pipe stays text.
    assert owner == "| ◕ [M-002](#m-002) — Check the owner | [F-002](#f-002) — Missing owner check \\| orders | High |"
    assert limit.endswith("| – |")
    assert review == "| ◕ [M-003](#m-003) — Manual review | [F-001](#f-001) — Missing limit |"
    assert register.index("**Reviews and decisions**") > register.index("(#m-001)")
    assert (
        "[P2](#measures-p2) this sprint: 3" in register
        and '<a id="measures-p2"></a>' in register
        and "_No P1 mitigations._" in register
    )


def test_a_card_without_a_proposed_change_shows_its_steps_and_one_check(tmp_path):
    card = _cards(tmp_path, [_mitigation()])["F-001"]
    fix = card.split("**Fix:**", 1)[1]
    assert "<details>" not in fix and "**Proposed change:**" not in fix
    assert fix.index("1. Bind the search term") < fix.index("**Check:** Confirm injection input")
    assert card.count("**Check:**") == 1


def test_an_undecided_evidence_review_asks_to_read_the_cited_code_first(tmp_path):
    review = _mitigation(
        "M-002",
        kind="review",
        priority="P3",
        auto_source="evidence-check-ambiguous",
        title="Manual review: verify the finding",
        steps=["Verify it by hand."],
    )
    card = _cards(tmp_path, [_mitigation(), review])["F-001"]
    assert (
        '**Check first:** <a id="m-002"></a>the evidence review could not decide from the cited code. '
        "Read the code around `routes/search.ts:23` and keep, downgrade or remove this finding (M-002)."
    ) in card
    assert "Verify it by hand." not in card
    assert card.index("**Reliability:**") < card.index("**Check first:**") < card.index("**Fix:**")


def test_a_fix_reference_joins_the_classification_once(tmp_path):
    guide = "https://cheatsheetseries.owasp.org/cheatsheets/Query_Parameterization_Cheat_Sheet.html"
    card = _cards(tmp_path, [_mitigation(reference=guide)])["F-001"]
    assert "**Reference:**" not in card and card.count(guide) == 1
    assert guide in card.split("**Classification:**", 1)[1]
    # A reference the classification already links is not repeated.
    cwe = "https://cwe.mitre.org/data/definitions/89.html"
    card = _cards(tmp_path, [_mitigation(reference=cwe)])["F-001"]
    assert card.count(cwe) == 1


def test_a_mitigation_no_card_names_keeps_its_full_block_in_the_register(tmp_path):
    orphan = _mitigation("M-009", threat_ids=[], title="Rotate the signing key", steps=["Rotate the key."])
    register = _register(tmp_path, [_mitigation(), orphan])
    assert register.count('<a id="m-009"></a>') == 1 and '<a id="m-001"></a>' not in register
    block = register.split("#### M-009 — Rotate the signing key", 1)[1]
    assert "1. Rotate the key." in block
    assert "**Verification:** Confirm injection input returns no account records." in block


def test_a_finding_without_a_mitigation_shows_its_own_steps(tmp_path):
    findings = [
        _finding(
            mitigation_title="Bind the search term",
            remediation={"steps": ["Use a bound parameter."], "verification": "Search for a quote."},
        )
    ]
    fix = _fix(tmp_path, [], findings)
    assert "Bind the search term" in fix and "1. Use a bound parameter." in fix
    assert "**Check:** Search for a quote." in fix
    bare = _fix(tmp_path, [], [_finding()])
    assert "No mitigation was recorded for this finding." in bare


@pytest.mark.parametrize("cwe", ["CWE-89", "CWE-79", "CWE-639", "CWE-922"])
def test_a_weakness_category_never_invents_code_or_a_verification(tmp_path, cwe):
    card = _cards(tmp_path, [_mitigation(verification="")], [_finding(cwe=cwe)])["F-001"]
    assert "Bind the search term" in card
    assert "```" not in card and "Generic CWE-" not in card
    assert "**Check:**" not in card


@pytest.mark.parametrize(
    "example",
    ["return findProducts(term);", "```typescript\nreturn findProducts(term);\n```"],
)
def test_authored_examples_and_verification_remain_available(tmp_path, example):
    fix = _fix(tmp_path, [_mitigation(code_example=example, how_code_lang="typescript")])
    assert "return findProducts(term);" in fix
    assert fix.count("```typescript") == 1 and fix.count("```") == 2
    assert "Example implementation in `routes/search.ts:23`" in fix
    assert "**Check:** Confirm injection input returns no account records." in fix


def test_a_finding_can_supply_the_concrete_example_and_check(tmp_path):
    findings = [
        _finding(
            remediation={
                "code_example": "```typescript\nreturn findProducts(term);\n```",
                "verification": "Check both ordinary search and injection attempts.",
            }
        )
    ]
    fix = _fix(tmp_path, [_mitigation(verification="")], findings)
    assert "return findProducts(term);" in fix
    assert "Check both ordinary search and injection attempts." in fix


@pytest.mark.parametrize("marker", ["-", "*", "1.", "1)"])
def test_how_lists_and_steps_form_one_ordered_sequence(tmp_path, marker):
    fix = _fix(
        tmp_path,
        [
            _mitigation(
                how=f"{marker} Bind the search term.\n{marker} Validate the input type.",
                steps=["Bind the search term", "Validate the input type.", "Check ordinary search still works."],
            )
        ],
    )
    assert "**How:**" not in fix
    assert fix.count("Bind the search term") == 1 and fix.count("Validate the input type") == 1
    assert "1. Bind the search term." in fix
    assert "2. Validate the input type." in fix
    assert "3. Check ordinary search still works." in fix


def test_how_prose_does_not_repeat_as_an_extra_step(tmp_path):
    fix = _fix(
        tmp_path, [_mitigation(how="Bind the search term.", steps=["Bind the search term", "Reject object input."])]
    )
    assert fix.count("Bind the search term") == 1
    assert "1. Reject object input." in fix and "2. " not in fix


def test_a_deliberately_repeated_step_keeps_its_place_in_the_procedure(tmp_path):
    actions = ["Run the search regression test.", "Change the query binding.", "Run the search regression test."]
    fix = _fix(tmp_path, [_mitigation(steps=actions)])
    assert "1. Run the search regression test." in fix
    assert "2. Change the query binding." in fix
    assert "3. Run the search regression test." in fix


def test_a_shared_fix_preserves_repeated_checks_from_its_findings(tmp_path):
    actions = ["Run the search regression test.", "Change the query binding.", "Run the search regression test."]
    fix = _fix(tmp_path, [_mitigation(steps=[])], [_finding(remediation={"steps": actions})])
    assert "1. Run the search regression test." in fix
    assert "2. Change the query binding." in fix
    assert "3. Run the search regression test." in fix


@pytest.mark.parametrize(
    "actions",
    [
        ["Set `UserId` from the session.", "Set `userId` from the session."],
        ["Update `routes/search.ts`.", "Update `routes/Search.ts`."],
        ["Set `LABEL='a b'`.", "Set `LABEL='a  b'`."],
        ["Allow `GET /api/items`.", "Allow `DELETE /api/items`."],
    ],
)
def test_similar_instructions_with_distinct_identifiers_or_values_are_preserved(tmp_path, actions):
    fix = _fix(tmp_path, [_mitigation(steps=actions)])
    for action in actions:
        assert action in fix
    assert "1. " in fix and "2. " in fix


def test_mixed_prose_and_fenced_code_remain_intact(tmp_path):
    how = "Keep this operation scoped.\n\n```typescript\n// The numbers are data.\n1.1;\n```"
    fix = _fix(tmp_path, [_mitigation(how=how, steps=["Reject object input."])])
    assert how in fix and "1. Reject object input." in fix


@pytest.mark.parametrize("kind", ["review", "investigate", "accept_risk"])
def test_non_fix_tasks_keep_uncertainty_without_inheriting_finding_fixes(tmp_path, kind):
    task = _mitigation(
        kind=kind,
        priority="P3",
        title="Check whether the query is reachable",
        how="The route guard was not available; confirm the caller requirements.",
        steps=[],
        verification="",
    )
    findings = [
        _finding(
            scenario="An attacker closes the quote in the search term.",
            remediation={
                "steps": ["Bind every request value."],
                "code_example": "return findProducts(term);",
                "verification": "Check both ordinary search and injection attempts.",
            },
        )
    ]
    card = _cards(tmp_path, [task], findings)["F-001"]
    label = "**Risk decision:**" if kind == "accept_risk" else "**Check first:**"
    task_part = card.split(label, 1)[1].split("**Fix:**", 1)[0]
    assert '<a id="m-001"></a>' in task_part
    assert "The route guard was not available" in task_part
    assert "```" not in task_part and "Check:" not in task_part
    assert "Bind every request value" not in task_part and "findProducts" not in task_part
    assert "Check both ordinary search" not in task_part
    # The task precedes the issue; the finding's own steps stay its fix.
    assert card.index(label) < card.index("**Issue:**")
    assert "Bind every request value" in card.split("**Fix:**", 1)[1]
    register = _register(tmp_path, [task], findings)
    assert "[M-001](#m-001)" in register.split("### P3 — Next Quarter", 1)[1]


def test_a_review_keeps_its_own_steps_and_check(tmp_path):
    task = _mitigation(
        kind="review",
        priority="P3",
        steps=["Read the route and trace its guard."],
        verification="Record whether the caller can reach the query.",
    )
    card = _cards(tmp_path, [task])["F-001"]
    task_part = card.split("**Check first:**", 1)[1].split("**Fix:**", 1)[0]
    assert "Read the route and trace its guard." in task_part
    assert "_Check:_ Record whether the caller can reach the query." in task_part


def _golden_model():
    return [
        _mitigation(
            how="1. Bind the search term as a query parameter.",
            code_example="return findProducts(term);",
            how_code_lang="typescript",
        ),
        _mitigation(
            "M-002",
            title="Review the remaining query paths",
            kind="review",
            priority="P3",
            how="The remaining route guards were not examined.",
            steps=[],
            verification="",
        ),
        _mitigation("M-003", title="Rotate the signing key", priority="P2", threat_ids=[], steps=["Rotate the key."]),
    ]


def test_mitigation_register_matches_its_focused_golden(tmp_path):
    assert _register(tmp_path, _golden_model()) == (GOLDEN / "mitigation-register.md").read_text()


def test_finding_card_fix_matches_its_focused_golden(tmp_path):
    card = _cards(tmp_path, _golden_model())["F-001"]
    assert card + "\n" == (GOLDEN / "finding-card-fix.md").read_text()


def test_frozen_report_fix_chapters_match_their_golden(tmp_path):
    root = Path(__file__).resolve().parents[1]
    fixture = root / "tests" / "fixtures" / "e2e"
    run = tmp_path / "run"
    shutil.copytree(fixture / "frozen-run", run)
    rendered, warnings = compose.render(root / "data" / "sections-contract.yaml", run)
    assert warnings == []
    golden = (fixture / "golden" / "threat-model.md").read_text()

    def chapter(text, start, end):
        return text.split(start, 1)[1].split(end, 1)[0]

    for start, end in (
        ("## 8. Findings Register", "## 9. Abuse Cases"),
        ("## 10. Mitigation Register", "## 11. Out of Scope"),
    ):
        assert chapter(rendered, start, end) == chapter(golden, start, end)
    # Every mitigation anchor the report links to exists exactly once.
    for mid in set(re.findall(r"\]\(#(m-\d+)\)", rendered)):
        assert rendered.count(f'<a id="{mid}"></a>') == 1, mid


# REQ-012: a proposed change on the finding card -------------------------------------------------


def _proposal(**changes):
    fix = {
        "outcome": "change",
        "reason": "The term is bound as a parameter, so it cannot change the query.",
        "check": "Search for ' OR 1=1 -- and expect no additional products.",
        "changes": [
            {
                "file": "routes/search.ts",
                "line": 22,
                "lines": [
                    {"op": "context", "text": "  const term = req.query.q"},
                    {"op": "remove", "text": "  return db.query(`SELECT * FROM p WHERE n = '${term}'`)"},
                    {"op": "add", "text": "  return db.query('SELECT * FROM p WHERE n = ?', [term])"},
                    {"op": "vulnerable", "text": "  res.send(term)"},
                ],
            }
        ],
        "built_on": [{"name": "db.query", "file": "lib/db.ts", "line": 3}],
        "requirement_ids": ["SEC-INJ-1"],
    }
    fix.update(changes)
    return fix


def _card(tmp_path, fix, **finding):
    return _cards(tmp_path, [_mitigation()], [_finding(proposed_fix=fix, **finding)])["F-001"]


def test_a_proposed_change_stands_as_a_diff_before_the_fix(tmp_path):
    card = _card(tmp_path, _proposal())
    diff = (
        "```diff\n"
        "routes/search.ts\n"
        "  22 │   const term = req.query.q\n"
        "- 23 │   return db.query(`SELECT * FROM p WHERE n = '${term}'`)\n"
        "+    │   return db.query('SELECT * FROM p WHERE n = ?', [term])\n"
        "→ 24 │   res.send(term)\n"
        "```"
    )
    assert diff in card
    lead = "**Proposed change:** untested. It fulfils `SEC-INJ-1`. The term is bound as a parameter"
    folded = "<details>\n<summary>Further steps without code</summary>"
    built = "**Built on:** `db.query` (`lib/db.ts:3`)"
    order = ["**Fix:**", lead, diff, built, folded, "**Check:** Search for"]
    assert [card.index(part) for part in order] == sorted(card.index(part) for part in order)
    # The mitigation's steps fold away with their own check; the change's check is the one shown.
    steps = card.split(folded, 1)[1].split("</details>", 1)[0]
    assert "1. Bind the search term as a query parameter." in steps
    assert "**Check:** Confirm injection input returns no account records." in steps
    shown = card.replace(steps, "")
    assert shown.count("**Check:**") == 1 and "**Check the change:**" not in card


def test_proposed_code_cannot_leave_its_code_block_or_add_markup(tmp_path):
    fix = _proposal(reason="Binds <script>alert(1)</script> as the term.", requirement_ids=["x](javascript:alert(1))"])
    fix["changes"][0]["lines"][2]["text"] = "  return q('?', [t]) // ```` <script>alert(1)</script>"
    card = compose.keep_known_markup(_card(tmp_path, fix))
    block = card.split("`````diff\n", 1)[1].split("\n`````", 1)[0]
    assert "+    │   return q('?', [t]) // ```` <script>alert(1)</script>" in block
    prose = card.replace(block, "")
    assert "<script>" not in prose and "javascript:" not in card and "It fulfils" not in card


def test_a_change_without_a_project_part_says_that_none_was_found(tmp_path):
    card = _card(tmp_path, _proposal(built_on=[], requirement_ids=[]))
    assert "**Built on:** no suitable framework feature or helper was found in the repository." in card
    assert "**Proposed change:** untested. The term is bound" in card


def test_an_existing_control_takes_the_place_of_a_change(tmp_path):
    control = {"name": "security.appendUserId", "file": "server.ts", "line": 312}
    card = _card(
        tmp_path,
        _proposal(outcome="existing_control", changes=None, built_on=None, control=control, reason="It sets UserId."),
    )
    assert (
        "**Existing control:** `security.appendUserId` at `server.ts:312` may already prevent this finding, "
        "so no change is proposed. It sets UserId. Check: Search for" in card
    )
    assert "**Proposed change:**" not in card and "```diff" not in card and "**Built on:**" not in card


def test_a_place_to_change_keeps_the_steps(tmp_path):
    location = {"file": "nginx.conf", "line": 4}
    card = _card(tmp_path, _proposal(outcome="steps", changes=None, location=location, reason="Set it in the proxy."))
    assert "**Where to change:** `nginx.conf:4`. Set it in the proxy." in card
    assert "1. Bind the search term as a query parameter." in card and "**Proposed change:**" not in card


@pytest.mark.parametrize(
    "fix",
    [
        _proposal(changes=[]),
        _proposal(outcome="existing_control", changes=None),
        _proposal(outcome="steps", changes=None),
        _proposal(outcome="unknown"),
    ],
)
def test_an_incomplete_proposal_leaves_the_card_as_it_was(tmp_path, fix):
    assert _card(tmp_path, fix) == _cards(tmp_path, [_mitigation()], [_finding()])["F-001"]


def test_the_lines_a_change_shows_are_not_repeated_as_an_excerpt(tmp_path):
    repo = tmp_path / "repo"
    (repo / "routes").mkdir(parents=True)
    (repo / "routes" / "search.ts").write_text("".join(f"line {n}\n" for n in range(1, 41)))

    def card(finding):
        model = {"mitigations": [_mitigation()], "threats": [finding], "meta": {"repository_root": str(repo)}}
        text = compose._render_threat_register(_mk_ctx(tmp_path, yaml_data=model), None, {"heading": "## 8."})
        return text.split("#### F-001", 1)[1]

    assert "```typescript" in card(_finding())
    shown = card(_finding(proposed_fix=_proposal()))
    assert "```typescript" not in shown and "```diff" in shown


def test_an_example_implementation_with_a_fence_inside_keeps_its_block(tmp_path):
    example = "const doc = `\n```\n<b>x</b>\n```\n`;"
    mitigation = _mitigation(how="1. Escape it.", code_example=example, how_code_lang="typescript")
    card = compose.keep_known_markup(_cards(tmp_path, [mitigation])["F-001"])
    assert "````typescript\n" + example + "\n````" in card
