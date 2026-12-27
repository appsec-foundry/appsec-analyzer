"""Known abuse cases bound to findings and used to order the run (VER-084)."""

from __future__ import annotations

from appsec_verifier.abuse_cases import abuse_memberships, exploit_path, predecessors
from appsec_verifier.loader import plans_from
from appsec_verifier.planning import _chain, chain_order, chain_predecessors


def _threat(n: int, cwe: str = "CWE-79", **extra) -> dict:
    return {"id": f"T-{n}", "cwe": cwe, "severity": "high", "title": f"Finding {n}",
            "evidence": {"file": "app.ts", "line": n}, "scenario": f"reach GET /x{n}", **extra}


def _doc(threats, cases) -> dict:
    return {"threats": threats, "abuse_case_analysis": {"status": "completed", "cases": cases}}


def _case(cid, members, steps=None):
    return {"id": cid, "title": f"Case {cid}", "combined_risk": "High", "chain_verdict": "fully_viable",
            "matched_finding_ids": members,
            "steps": steps or [{"step": i + 1, "finding_id": f, "outcome": f"do {f}", "action": "act",
                                "reason": "why"} for i, f in enumerate(members)]}


def test_a_case_is_matched_to_the_run_findings_by_number_whether_written_f_or_t():
    doc = _doc([_threat(2), _threat(3)], [_case("AC-1", ["F-002", "F-003"])])
    memberships = abuse_memberships(doc, {"T-2", "T-3"})
    assert set(memberships) == {"T-2", "T-3"}
    assert memberships["T-2"][0].members == ("T-2", "T-3")
    assert memberships["T-2"][0].position == 0 and memberships["T-3"][0].position == 1
    # The own step of each finding is bound as a hint.
    assert memberships["T-2"][0].summary["step"]["outcome"] == "do F-002"


def test_members_follow_the_step_order_not_the_matched_list():
    case = _case("AC-1", ["F-002", "F-003"],
                 steps=[{"step": 1, "finding_id": "F-003", "outcome": "first"},
                        {"step": 2, "finding_id": "F-002", "outcome": "second"}])
    memberships = abuse_memberships(_doc([_threat(2), _threat(3)], [case]), {"T-2", "T-3"})
    assert memberships["T-2"][0].members == ("T-3", "T-2")
    assert predecessors(memberships["T-2"]) == ["T-3"]


def test_a_case_with_no_member_in_the_run_is_dropped():
    doc = _doc([_threat(2)], [_case("AC-1", ["F-050", "F-051"])])
    assert abuse_memberships(doc, {"T-2"}) == {}


def test_a_missing_or_malformed_analysis_binds_nothing():
    assert abuse_memberships({"threats": []}, {"T-2"}) == {}
    assert abuse_memberships({"abuse_case_analysis": {"cases": "x"}}, {"T-2"}) == {}
    assert abuse_memberships({"abuse_case_analysis": {"cases": [{"id": "AC-1"}]}}, {"T-2"}) == {}


def test_enrich_binds_the_case_and_the_exploit_path_to_the_finding():
    path = {"access": {"reason": "no auth", "shown": True}, "effect": {"reason": "takeover", "shown": True}}
    doc = _doc([_threat(2, exploit_path=path), _threat(3)], [_case("AC-1", ["F-002", "F-003"])])
    plans = {p.id: p for p in plans_from(doc)}
    assert plans["T-2"].context["abuse_cases"][0]["id"] == "AC-1"
    assert plans["T-2"].context["exploit_path"]["access"]["reason"] == "no auth"
    assert "exploit_path" not in plans["T-3"].context  # the finding without one gets none
    assert exploit_path({"exploit_path": {}}) is None


def test_chain_order_groups_a_case_in_step_order_at_its_earliest_member():
    # Order before chaining: A, B, C, D; B and D form one chain with D before B.
    doc = _doc([_threat(1), _threat(2), _threat(3), _threat(4)],
               [_case("AC-1", ["F-004", "F-002"],
                      steps=[{"step": 1, "finding_id": "F-004"}, {"step": 2, "finding_id": "F-002"}])])
    plans = plans_from(doc)
    order = {"T-1": 0, "T-2": 1, "T-3": 2, "T-4": 3}
    plans.sort(key=lambda p: order[p.id])
    out = [p.id for p in chain_order(plans)]
    # T-4 and T-2 cluster where T-2 (the earlier of the two in the base order) stood, D before B.
    assert out == ["T-1", "T-4", "T-2", "T-3"]


def test_a_finding_gets_its_chain_predecessors_so_the_run_passes_their_results_on():
    doc = _doc([_threat(2), _threat(3), _threat(4)],
               [_case("AC-1", ["F-002", "F-003", "F-004"])])
    plans = {p.id: p for p in plans_from(doc)}
    assert chain_predecessors(plans["T-4"]) == ["T-2", "T-3"]
    assert chain_predecessors(plans["T-2"]) == []


def test_a_single_member_case_does_not_reorder_but_is_still_bound():
    doc = _doc([_threat(1), _threat(2)], [_case("AC-1", ["F-002"])])
    plans = plans_from(doc)
    assert _chain(next(p for p in plans if p.id == "T-2")) == (None, [], 0)
    assert [p.id for p in chain_order(plans)] == [p.id for p in plans]
    assert next(p for p in plans if p.id == "T-2").context["abuse_cases"][0]["id"] == "AC-1"
