"""Each location of a grouped finding has its own test and result (VER-082), offline."""

from __future__ import annotations

import io
import re
from collections import Counter
from types import SimpleNamespace

import pytest
import yaml
from jsonschema import Draft202012Validator

from appsec_verifier import cli
from appsec_verifier.agent.prompts import _seed
from appsec_verifier.endpoints import Endpoint
from appsec_verifier.limits import Limits, RunBudget
from appsec_verifier.loader import load_plans, plans_from
from appsec_verifier.locations import location_results
from appsec_verifier.locations import tested_text as coverage
from appsec_verifier.planning import evidence_id, expand_variants
from appsec_verifier.progress import RunProgress
from appsec_verifier.term_style import Style
from appsec_verifier.verify.annotation_view import findings
from appsec_verifier.verify.probes import ProbeRegistry, ProbeResult
from appsec_verifier.verify.report import (
    _overall,
    annotate_assessment,
    merge_reports,
    rating_after_verification,
    remaining_variants,
    to_markdown,
)
from appsec_verifier.verify.runner import run_verification
from appsec_verifier.version_info import resource_root

ABOUT, ADMIN, SEARCH = "about.ts:120", "admin.ts:57", "search.ts:171"
SCOPE = {"base_url": "https://app.example.com", "hosts": ["app.example.com"]}


def _instance(spot, scenario=None, **extra):
    file, line = spot.rsplit(":", 1)
    return {"file": file, "line": int(line), **({"scenario": scenario} if scenario else {}), **extra}


def _threat(fid="T-1", cwe="CWE-79", instances=None, **extra):
    """A finding like the grouped XSS finding of a shop: two stored sinks and one that takes a value of the URL."""
    instances = instances or [
        _instance(ABOUT, "A customer sends POST /api/Feedbacks with markup; the about page renders it."),
        _instance(ADMIN, "A customer sends POST /api/Users with markup as email; the user list renders it."),
        _instance(SEARCH, "The search page renders the query parameter q without encoding."),
    ]
    first = instances[0]
    return {"id": fid, "cwe": cwe, "title": "Client-side rendering of untrusted HTML", "effective_severity": "Medium",
            "likelihood": "Low", "impact": "High", "evidence": {"file": first["file"], "line": first["line"]},
            "instances": instances, **extra}


def _plans(*threats):
    return expand_variants(plans_from({"threats": list(threats)}))


def _variant(vid, path, evidence, method="GET"):
    return {"id": vid, "request": {"method": method, "path": path, "inputs": [{"name": "q", "location": "query"}]},
            "hypothesis": "the value is rendered", "evidence": [evidence]}


def _run(plans, verdicts, *, progress=None, parallel=1, cost=None, **options):
    """A run whose probe answers each (finding, location) from `verdicts`; what it tested, and the report."""
    ran = []
    budget = RunBudget(Limits())

    class Probe:
        def __init__(self, cls):
            self.cls = cls

        def run(self, ctx):
            p = ctx.plan
            ran.append((p.id, p.location))
            if cost:
                budget.note_cost(cost)
            verdict = verdicts.get((p.id, p.location), "inconclusive")
            proof = {"checked": True, "contract": 3, "steps": [1]} if verdict != "inconclusive" else {}
            return ProbeResult(verdict=verdict, proof=proof, rationale="r", confidence="high")

    registry = ProbeRegistry({cls: Probe(cls) for cls in ("xss", "access-control", "path-traversal")})
    doc = run_verification(assessment_path="a.yaml", scope=SCOPE, scope_path=None, plans=plans, limits=budget.limits,
                           identities=[], registry=registry, verifier_version="t", target_base=SCOPE["base_url"],
                           authorization={}, budget=budget, progress=progress, parallel=parallel, **options)
    return ran, doc


def _verdicts(doc, fid="T-1"):
    return {r["finding_ref"].get("location"): r["verdict"] for r in doc["results"] if r["finding_ref"]["id"] == fid}


# ── the plans ───────────────────────────────────────────────────────────────

def test_a_grouped_finding_gets_one_plan_per_location_those_a_read_can_test_first():
    plans = _plans(_threat())
    assert [p.location for p in plans] == [SEARCH, ABOUT, ADMIN]
    assert {p.id for p in plans} == {"T-1"} and [p.instance for p in plans] == [p.location for p in plans]
    assert [[str(e) for e in p.endpoints] for p in plans] == [[], ["POST /api/Feedbacks"], ["POST /api/Users"]]
    assert "query parameter q" in plans[0].brief and "Feedbacks" not in plans[0].brief
    assert len({evidence_id(p) for p in plans}) == 3
    assert expand_variants(plans) == plans


def test_a_location_with_a_named_read_comes_before_those_that_write_for_another_class():
    plans = _plans(_threat(cwe="CWE-639", instances=[
        _instance("server.ts:1", "PUT /api/items/:id updates any item."), _instance("server.ts:2"),
        _instance("server.ts:3", "GET /api/baskets/:id returns any basket.")]))
    assert [p.location for p in plans] == ["server.ts:3", "server.ts:2", "server.ts:1"]


@pytest.mark.parametrize("instances", [
    [_instance("a.ts:1")], [_instance("a.ts:1", "first"), _instance("a.ts:1", "second")], [{"line": 4}]])
def test_a_finding_with_one_location_is_planned_as_before(instances):
    threat = _threat(instances=[_instance("a.ts:1")]) | {"instances": instances}
    (plan,) = _plans(threat)
    assert (plan.location, plan.variant_digest, plan.instance) == (None, None, "a.ts:1")


def test_a_variant_belongs_to_the_location_its_evidence_names():
    unnamed = {k: v for k, v in _variant("v3", "/other", None).items() if k != "evidence"}
    context = {"version": 1, "variants": [_variant("v1", "/search", _instance(SEARCH)),
                                          _variant("v2", "/about", _instance("about.ts:9")), unnamed]}
    plans = _plans(_threat(verification_context=context))
    assert Counter((p.location, p.variant_id) for p in plans) == Counter(
        [(SEARCH, "v1"), (ABOUT, "v2"), (ABOUT, "v3"), (ADMIN, None)])
    assert len({evidence_id(p) for p in plans}) == 4
    assert expand_variants(plans) == plans


@pytest.mark.parametrize("cwe, named", [("CWE-79", {ABOUT: "v1"}), ("CWE-639", {})])
def test_a_variant_for_code_outside_the_group_is_reported_but_proves_none_of_its_locations(cwe, named):
    """The Analyzer can move a location into a finding of its own and leave its variant with the group."""
    variants = [_variant("v1", "/about", _instance(ABOUT))] if named else []
    variants.append(_variant("v2", "/moved", _instance("moved.ts:146")))
    plans = _plans(_threat(cwe=cwe, instances=[_instance(ABOUT), _instance(ADMIN)],
                           verification_context={"version": 1, "variants": variants}))
    # A primary location without a variant of its own is still tested.
    assert {(p.location, p.variant_id) for p in plans if p.status == "dynamic"} == {
        (ABOUT, named.get(ABOUT)), (ADMIN, None)}
    assert not any("/moved" in str(e) for p in plans if p.status == "dynamic" for e in p.endpoints)
    ran, doc = _run(plans, {("T-1", None): "confirmed"})
    assert sorted(ran) == [("T-1", ABOUT), ("T-1", ADMIN)]
    (row,) = [r for r in doc["results"] if r["finding_ref"].get("variant") == "v2"]
    assert (row["verdict"], row["finding_ref"].get("location")) == ("not-attempted", None)
    assert "none of the finding's locations" in row["rationale"]
    assert _overall(doc["results"]) == "inconclusive"
    assert coverage(doc["results"]) == "2/2 locations tested"


def test_a_location_of_an_unsupported_class_is_reported_as_not_tested():
    instances = [_instance("a.ts:1", "GET /a renders it."), _instance("b.ts:2", cwe="CWE-1104")]
    ran, doc = _run(_plans(_threat(instances=instances)), {})
    assert ran == [("T-1", "a.ts:1")]
    assert _verdicts(doc) == {"a.ts:1": "inconclusive", "b.ts:2": "not-attempted"}
    assert "CWE-1104" in doc["results"][1]["rationale"]


def test_the_recorded_assessment_keeps_every_location_and_variant():
    path = next((resource_root() / "tests/fixtures/full-run").glob("*/assessment/appsec-assessment.yaml"))
    for plan in load_plans(path):
        expanded = expand_variants([plan])
        spots = {f"{i['file']}:{i.get('line')}" for t in yaml.safe_load(path.read_text())["threats"]
                 if t["id"] == plan.id for i in t.get("instances") or []} if plan.locations else {None}
        assert {p.location for p in expanded} == spots
        declared = {v["id"] for v in plan.verification_context.get("variants", [])}
        assert {p.variant_id for p in expanded if p.variant_id} == declared
        assert len({evidence_id(p) for p in expanded}) == len(expanded)


def test_only_the_prompt_of_a_located_plan_names_the_restriction():
    def seed(plan):
        return _seed(SimpleNamespace(plan=plan, target_base=SCOPE["base_url"], scope={}, marker="vrfabc"))

    located, single = _plans(_threat())[0], _plans(_threat(instances=[_instance("a.ts:1")]))[0]
    sentence = "verify only this one of the finding's locations"
    assert f"Evidence location: {SEARCH}; {sentence}" in seed(located)
    assert sentence not in seed(single)


# ── the run ─────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("parallel", [1, 3])
def test_after_a_confirmation_the_other_locations_follow_all_other_findings(parallel):
    single = [_threat(f"T-{n}", instances=[_instance(f"x{n}.ts:1")]) for n in (2, 3, 4)]
    ran, doc = _run(_plans(_threat(), *single), {("T-1", SEARCH): "confirmed", ("T-1", ADMIN): "not-reproducible"},
                    parallel=parallel)
    assert ran[-2:] == [("T-1", ABOUT), ("T-1", ADMIN)]
    assert sorted(ran[:-2]) == [("T-1", SEARCH), ("T-2", None), ("T-3", None), ("T-4", None)]
    assert _verdicts(doc) == {SEARCH: "confirmed", ABOUT: "inconclusive", ADMIN: "not-reproducible"}


@pytest.mark.parametrize("parallel", [1, 3])
def test_without_a_confirmation_the_other_locations_follow_all_other_findings_too(parallel):
    """VER-026: every finding is tested once before one is tested again, whatever the first test gave."""
    single = [_threat(f"T-{n}", instances=[_instance(f"x{n}.ts:1")]) for n in (2, 3)]
    ran, doc = _run(_plans(_threat(), *single), {("T-1", ABOUT): "confirmed"}, parallel=parallel)
    assert sorted(ran[:-2]) == [("T-1", SEARCH), ("T-2", None), ("T-3", None)]
    assert ran[-2:] == [("T-1", ABOUT), ("T-1", ADMIN)]
    assert _verdicts(doc) == {SEARCH: "inconclusive", ABOUT: "confirmed", ADMIN: "inconclusive"}


def test_a_confirmation_ends_the_variants_of_its_location_only():
    context = {"version": 1, "variants": [_variant(v, f"/{v}", _instance(SEARCH)) for v in ("v1", "v2")]}
    ran, doc = _run(_plans(_threat(verification_context=context)), {("T-1", SEARCH): "confirmed"})
    assert ran == [("T-1", SEARCH), ("T-1", ABOUT), ("T-1", ADMIN)]
    v2 = next(r for r in doc["results"] if r["finding_ref"]["variant"] == "v2")
    assert v2["rationale"] == "not tested: this location was already confirmed through v1"


def test_the_locations_share_the_findings_cost_cap():
    ran, doc = _run(_plans(_threat()), {}, cost=3)
    assert ran == [("T-1", SEARCH)]
    assert _verdicts(doc) == {SEARCH: "inconclusive", ABOUT: "not-attempted", ADMIN: "not-attempted"}


def test_a_location_the_run_cannot_test_is_not_tested_after_a_confirmation_either():
    plans = _plans(_threat())
    skipped = {evidence_id(p): "needs --allow-intrusive" for p in plans if p.location == ADMIN}
    ran, doc = _run(plans, {("T-1", SEARCH): "confirmed"}, skipped=skipped)
    assert ran == [("T-1", SEARCH), ("T-1", ABOUT)]
    assert _verdicts(doc)[ADMIN] == "not-attempted"


def test_the_compact_console_shows_the_confirmation_at_once_and_the_locations_at_the_end():
    out = io.StringIO()
    progress = RunProgress(out, detail="compact", env={})
    _run(_plans(_threat(), _threat("T-2", instances=[_instance("x.ts:1")])),
         {("T-1", SEARCH): "confirmed", ("T-1", ADMIN): "not-reproducible"}, progress=progress)
    progress.close()
    rows = re.sub(r"\s+", " ", out.getvalue())
    first, last = (m.start() for m in re.finditer("● verified", rows))
    assert first < rows.index("T-2") < last
    assert f"1/3 locations tested · Confirmed at {SEARCH} · 2 more after the other findings" in rows[first:last]
    assert (f"3/3 locations tested · Confirmed at {SEARCH} · Not reproduced at {ADMIN} · Undecided at {ABOUT}"
            in rows[last:])


# ── the results ─────────────────────────────────────────────────────────────

def _reported(verdicts=None, **options):
    threat = _threat()
    plans = _plans(threat)
    ran, doc = _run(plans, verdicts or {("T-1", SEARCH): "confirmed", ("T-1", ADMIN): "not-reproducible"}, **options)
    return threat, plans, doc


def test_the_report_names_the_confirmed_locations_and_the_others_with_their_result():
    threat, _, doc = _reported()
    text = to_markdown(doc, {"threats": [threat]})
    assert (f"3 of 3 locations tested. Confirmed at `{SEARCH}`. Not reproduced at `{ADMIN}`. "
            f"Undecided at `{ABOUT}`.") in text
    assert "**Verified (1 of 3 locations)**" in text and f"Location {SEARCH}" in text and "variants tested" not in text


def test_the_console_results_name_the_locations():
    skipped = {evidence_id(p): "needs --allow-intrusive" for p in _plans(_threat()) if p.location == ADMIN}
    _, plans, doc = _reported({("T-1", SEARCH): "confirmed"}, skipped=skipped)
    compact = "\n".join(cli._results(Style(False), doc, plans, {}))
    assert "No conclusive proof" not in compact
    for said in ("2/3 locations tested", f"Confirmed at {SEARCH}", f"Undecided at {ABOUT}", f"Not tested: {ADMIN}"):
        assert said in compact
    verbose = "\n".join(cli._results(Style(False), doc, plans, {}, verbose=True))
    assert f"{SEARCH}: " in verbose and f"{ABOUT}: undecided" in verbose and f"{ADMIN}: not attempted" in verbose


def test_the_test_plan_has_a_line_per_location():
    plans = _plans(_threat())
    lines = "\n".join(cli._test_cases(Style(False), plans, {}))
    assert "3 runs with their locations and variants" in lines
    assert f"{ABOUT}  POST /api/Feedbacks" in lines and f"{SEARCH}  no request declared" in lines


def test_the_annotated_copy_holds_each_location_and_matches_its_schema():
    threat, _, doc = _reported()
    out = annotate_assessment({"threats": [threat]}, doc, verification_report="v.yaml")
    schema = yaml.safe_load((resource_root() / "schemas/annotated-assessment.schema.yaml").read_text())
    Draft202012Validator(schema).validate(out)
    block = out["threats"][0]["dynamic_verification"]
    assert (block["verdict"], block["coverage"]) == ("confirmed", "partial")
    assert {v["location"]: v["verdict"] for v in block["variants"]} == _verdicts(doc)
    assert block["rating"]["changed"]
    (entry,) = findings(out, doc)[1]
    view = entry["dynamic_verification"]
    assert not view["partial"] and f"Confirmed at {SEARCH}" in view["reason"]


@pytest.mark.parametrize("blocked, verdict, changed", [
    ((SEARCH, ABOUT, ADMIN), "blocked-by-control", True), ((SEARCH, ABOUT), "inconclusive", False)])
def test_a_block_lowers_the_rating_only_when_every_location_was_blocked(blocked, verdict, changed):
    threat, _, doc = _reported({("T-1", spot): "blocked-by-control" for spot in blocked})
    assert _overall(doc["results"]) == verdict
    assert rating_after_verification(threat, doc["results"])["changed"] is changed


def test_a_long_list_of_locations_is_cut_with_its_count():
    rows = [{"finding_ref": {"location": f"a.ts:{n}"}, "verdict": "inconclusive"} for n in range(15)]
    (said,) = location_results(rows, _overall)
    assert said.endswith("a.ts:11 and 3 more") and coverage(rows) == "15/15 locations tested"


# ── --resume ────────────────────────────────────────────────────────────────

def test_resume_takes_up_the_other_locations_of_a_confirmed_finding_after_the_rest():
    threat, other = _threat(), _threat("T-2", instances=[_instance("x.ts:1")])
    plans = plans_from({"threats": [threat, other]})
    _, doc = _run(expand_variants(plans), {("T-1", SEARCH): "confirmed", ("T-1", ADMIN): "not-reproducible"})
    todo = remaining_variants(plans, doc)
    assert [(p.id, p.location) for p in todo] == [("T-1", ABOUT), ("T-2", None)]
    ran, new = _run(todo, {}, confirmed_before=[r for r in doc["results"] if r["verdict"] == "confirmed"])
    assert ran == [("T-2", None), ("T-1", ABOUT)]
    merged = merge_reports(doc, new)
    assert len(merged["results"]) == 4 and _verdicts(merged) == _verdicts(doc)


def test_a_result_saved_without_a_location_covers_the_one_it_tested_only():
    threat = _threat()
    plans = plans_from({"threats": [threat]})
    _, doc = _run(expand_variants(plans), {("T-1", ABOUT): "confirmed"})
    row = next(r for r in doc["results"] if r["finding_ref"]["location"] == ABOUT)
    row["finding_ref"] |= {"location": None, "variant_digest": None}
    legacy = {"meta": doc["meta"], "results": [row]}
    todo = remaining_variants(plans, legacy)
    assert [p.location for p in todo] == [SEARCH, ADMIN]
    assert len(merge_reports(legacy, _run(todo, {})[1])["results"]) == 3
    row["verdict"] = "inconclusive"             # tested again, so its new result replaces it
    todo = remaining_variants(plans, legacy)
    assert [p.location for p in todo] == [SEARCH, ABOUT, ADMIN]
    assert len(merge_reports(legacy, _run(todo, {})[1])["results"]) == 3


def test_each_location_gets_the_requests_of_its_own_handler():
    """A location's own routes supply its requests; another location's do not (VER-008)."""
    surface = [{"entry_point": "GET /a", "notes": "handler: a.ts:1"},
               {"entry_point": "GET /b", "notes": "handler: b.ts:2"}]
    plans = expand_variants(plans_from({"attack_surface": surface, "threats": [
        _threat(instances=[_instance("a.ts:1"), _instance("b.ts:2")])]}))
    assert [(p.location, p.endpoints) for p in plans] == [
        ("a.ts:1", (Endpoint("GET", "/a", None),)), ("b.ts:2", (Endpoint("GET", "/b", None),))]
