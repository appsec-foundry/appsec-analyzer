"""What the Trust Boundaries table may call violated, to check or not checked (REQ-005, REQ-006)."""

from __future__ import annotations

import copy

import pytest
from renderers.boundary_conditions import boundary_results

COMPONENTS = [
    {"id": "web", "name": "Web application", "tier": "application"},
    {"id": "auth", "name": "Login service", "tier": "application"},
    {"id": "db", "name": "PostgreSQL store", "tier": "data"},
]
LINE = [{"file": "src/a.py", "line": 7}]


def _boundary(number=1, **changes):
    return {
        "id": f"tb-{number}",
        "from": "external",
        "to": "web",
        "kind": "network",
        "assumption": "Every request is checked.",
        "evidence": LINE,
        "confidence": "confirmed",
        "resolution_status": "resolved",
        **changes,
    }


def _leg(leg, condition):
    return [{"leg": leg, "condition": condition}]


def _finding(cwe, component="web", **changes):
    return {
        "id": "T-001",
        "cwe": cwe,
        "component": component,
        "evidence_check": "verified",
        "evidence": LINE,
        **changes,
    }


def _results(boundaries, threats=(), controls=()):
    model = {"components": COMPONENTS, "threats": list(threats), "security_controls": list(controls)}
    before = copy.deepcopy(model)
    results = boundary_results(model, boundaries)
    assert model == before, "the table must not write links or verdicts into the model"
    return results


def _states(*args):
    return {(c.leg, c.state) for crossing in _results(*args) for c in crossing.conditions}


OWNERSHIP = _boundary(assumption_legs=_leg("authorization", "Object ids are checked against the owner."))


def test_a_finding_at_the_cited_line_proves_a_condition_it_denies():
    assert _states([OWNERSHIP], [_finding("CWE-639")]) == {("authorization", "violated")}


@pytest.mark.parametrize(
    "change",
    [
        {"evidence_check": "ambiguous"},
        {"evidence": [{"file": "src/a.py", "line": 8}]},
        {"evidence_check": None},
    ],
)
def test_unproven_or_distant_findings_never_violate(change):
    states = _states([OWNERSHIP], [_finding("CWE-639", **change)])
    assert ("authorization", "violated") not in states


def test_an_undecided_finding_stays_to_check_and_a_refuted_one_disappears():
    far = [{"file": "src/c.py", "line": 3}]
    for verdict, state in (("ambiguous", "check"), ("refuted", "open")):
        finding = _finding("CWE-639", evidence_check=verdict, evidence=far)
        assert _states([OWNERSHIP], [finding]) == {("authorization", state)}


def test_a_matching_class_does_not_disprove_an_unrelated_condition():
    # A missing throttle at the cited line says nothing about token verification.
    login = _boundary(assumption_legs=_leg("authentication", "Handlers accept only signed tokens."))
    linked = _finding("CWE-307", boundary_refs=[{"boundary_id": "tb-1", "leg": "authentication"}])
    assert _states([login], [linked]) == {("authentication", "check")}
    webhook = _boundary(
        **{"from": "web", "to": "external"},
        assumption_legs=_leg("egress-destination", "Only the operator sets the webhook address."),
    )
    assert _states([webhook], [_finding("CWE-918")]) == {("egress-destination", "check")}


def test_a_line_two_separate_crossings_cite_proves_neither():
    other = {**OWNERSHIP, "id": "tb-2", "from": "auth"}
    assert "violated" not in {state for _, state in _states([OWNERSHIP, other], [_finding("CWE-639")])}


STORE = {
    "from": "auth",
    "to": "db",
    "kind": "process",
    "evidence": [{"file": "src/db.py", "line": 1}],
    "enforcement_point": "SQLKit parameter binding",
    "assumption_legs": _leg("data-interpretation", "Values reach the database only as bound parameters."),
}


@pytest.mark.parametrize(
    ("connection", "state"),
    [
        ("The name is concatenated into the text passed to app.sqlkit.execute.", "violated"),
        ("The name is concatenated and run through LegacyStatement.executeQuery.", "check"),
        ("The name is concatenated into a query that bypasses SQLKit.", "check"),
        ("", "check"),
    ],
)
def test_an_injection_violates_only_the_store_its_query_call_names(connection, state):
    finding = _finding("CWE-89", mechanism_trace={"connection": connection})
    assert _states([_boundary(**STORE)], [finding]) == {("data-interpretation", state)}


def test_an_injection_of_another_query_language_stays_out_of_a_sql_store():
    assert _states([_boundary(**STORE)], [_finding("CWE-943")]) == {("data-interpretation", "open")}


def test_both_directions_of_one_exchange_share_one_row():
    inbound = _boundary(
        1, kind="third-party", confidence="inferred", assumption_legs=_leg("authentication", "Issued for this client.")
    )
    outbound = _boundary(2, **{"from": "web", "to": "external"}, kind="third-party")
    [crossing] = _results([inbound, outbound], [_finding("CWE-345")])
    assert [row["id"] for row in crossing.boundaries] == ["tb-1", "tb-2"]
    assert {c.leg: c.state for c in crossing.conditions}["authentication"] == "violated"
    elsewhere = {**outbound, "evidence": [{"file": "src/b.py", "line": 1}]}
    assert len(_results([inbound, elsewhere])) == 2


def test_a_provider_exchange_does_not_collect_the_findings_of_its_component():
    provider = _boundary(kind="third-party")
    far = _finding("CWE-79", evidence=[{"file": "src/c.py", "line": 3}])
    assert _states([provider], [far]) == {("", "open")}
    assert _states([_boundary()], [far]) == {("", "check")}


@pytest.mark.parametrize(
    ("rating", "state"), [("Missing", "check"), ("Partial", "check"), ("Adequate", "adequate"), ("Unknown", "open")]
)
def test_a_control_rating_at_the_crossing_is_shown_but_proves_nothing(rating, state):
    control = {"control": "Login", "effectiveness": rating, "component_ids": ["web"], "evidence": LINE}
    assert _states([_boundary()], [], [control]) == {("", state)}
    assert _states([_boundary()], [], [{**control, "component_ids": ["db"]}]) == {("", "open")}


def test_nothing_examined_reads_as_open():
    assert _states([OWNERSHIP]) == {("authorization", "open")}
