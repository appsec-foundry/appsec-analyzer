"""Runner builds a schema-shaped report; unverified findings are not-attempted,
never refuted; safe mode forces read-only; a registered probe runs (VER-008/020/024/030)."""

from __future__ import annotations

from pathlib import Path

from appsec_verifier.endpoints import Endpoint
from appsec_verifier.limits import Limits
from appsec_verifier.loader import FindingPlan
from appsec_verifier.verify import default_registry, run_verification
from appsec_verifier.verify.probes import ProbeContext, ProbeRegistry, ProbeResult

SCOPE = {"base_url": "https://app.example.com", "hosts": ["app.example.com"], "ports": [443],
         "schemes": ["https"], "window": {"from": "2026-01-01T00:00:00Z", "until": "2099-12-31T23:59:59Z"},
         "owner": {"name": "tester"}, "allow_state_change": True}


def _plan(id, cls, status="dynamic", cwe="CWE-79"):
    return FindingPlan(id=id, cwe=cwe, severity="High", title=f"{cls} finding", match_key=f"f.ts|{cwe}",
                       instance="f.ts:10", status=status, cls=cls, reason="r")


def _run(plans, registry=None, safe=True, read_only=True):
    return run_verification(
        assessment_path=Path("security-assessment.yaml"), scope=SCOPE, scope_path=Path("scope.yaml"),
        plans=plans, limits=Limits(), identities=[{"role": "a", "method": "form"}],
        registry=registry or default_registry(), verifier_version="test",
        target_base="https://app.example.com", authorization={"confirmed": False, "mode": "interactive", "at": None},
        safe=safe, read_only=read_only, contacted=False,
    )


def test_no_probe_yields_not_attempted_not_refuted():
    doc = _run([_plan("T-1", "xss")])
    r = doc["results"][0]
    assert r["verdict"] == "not-attempted"
    assert "no probe" in r["rationale"]
    assert r["finding_ref"]["match_key"] == "f.ts|CWE-79"
    assert r["result_id"] == "VF-001"
    assert "request_sources" not in r


def test_available_request_sources_survive_review_without_copying_request_data():
    class FakeProbe:
        cls = "xss"

        def run(self, ctx):
            if ctx.plan.id in ("T-1", "T-2"):
                ctx.derived_requests.append({"path": "/private-example"})
            return ProbeResult(verdict="inconclusive", rationale="no result")

    registry = ProbeRegistry()
    registry.register(FakeProbe())
    plans = [_plan(f"T-{i}", "xss") for i in range(1, 5)]
    plans[0].variant_id = "variant-001"
    plans[0].endpoints = plans[2].endpoints = (Endpoint("GET", "/example", None),)
    rows = _run(plans, registry=registry)["results"]
    assert [r["request_sources"] for r in rows] == [
        ["analyzer-variant", "verifier-derived"], ["verifier-derived"], ["assessment"], [],
    ]
    assert "/private-example" not in str(rows)


def test_static_only_reported_with_reason():
    doc = _run([_plan("T-2", None, status="static-only", cwe="CWE-327")])
    r = doc["results"][0]
    assert r["eligibility"]["status"] == "static-only"
    assert r["verdict"] == "not-attempted"
    assert r["class"] is None


def test_summary_tally_and_safety_block():
    doc = _run([_plan("T-1", "xss"), _plan("T-2", "access-control", cwe="CWE-639")])
    assert doc["meta"]["summary"] == {"confirmed": 0, "shown_without_exploit": 0, "not_reproducible": 0, "blocked": 0,
                                      "inconclusive": 0, "not_attempted": 2, "total": 2}
    assert doc["meta"]["safety"] == {"mode": "safe", "read_only": True,
                                     "destructive_actions": "forbidden", "state_changes_cleaned": None}


def test_safe_mode_forces_read_only_in_report():
    # even though scope.allow_state_change is True, safe mode keeps it read-only
    doc = _run([_plan("T-1", "xss")], safe=True, read_only=True)
    assert doc["meta"]["safety"]["mode"] == "safe"
    assert doc["meta"]["safety"]["read_only"] is True


def test_an_intrusive_run_never_claims_its_writes_were_cleaned_up():
    """The Verifier removes nothing it wrote; marked records stay on the target (VER-010, VER-014)."""
    safety = _run([_plan("T-1", "xss")], safe=False, read_only=False)["meta"]["safety"]
    assert safety["mode"] == "intrusive" and safety["state_changes_cleaned"] is False


def test_registered_probe_runs_and_sees_safe_flag():
    seen = {}

    class FakeXss:
        cls = "xss"

        def run(self, ctx: ProbeContext) -> ProbeResult:
            seen["safe"] = ctx.safe
            seen["read_only"] = ctx.read_only
            return ProbeResult(verdict="confirmed", confidence="high", rationale="marker executed",
                               proof={"executed": True}, identities_used=["a"])

    reg = ProbeRegistry()
    reg.register(FakeXss())
    doc = _run([_plan("T-1", "xss")], registry=reg)
    assert doc["results"][0]["verdict"] == "confirmed"
    assert doc["meta"]["summary"]["confirmed"] == 1
    assert seen == {"safe": True, "read_only": True}


def test_a_confirmed_variant_ends_the_findings_other_variants():
    """VER-026, VER-039: one confirmed variant establishes the weakness, so the finding's other variants are not
    tested; they stay visible as not tested, naming the variant that confirmed it."""
    seen = []

    class OnceXss:
        cls = "xss"

        def run(self, ctx: ProbeContext) -> ProbeResult:
            seen.append(ctx.plan.variant_id)
            return ProbeResult(verdict="confirmed", confidence="high", rationale="marker executed",
                               proof={"executed": True}, identities_used=["a"])

    reg = ProbeRegistry()
    reg.register(OnceXss())
    v1 = FindingPlan(id="T-1", cwe="CWE-79", severity="High", title="t", match_key="f.ts|CWE-79",
                     instance="f.ts:10", status="dynamic", cls="xss", reason="r", variant_id="variant-001")
    v2 = FindingPlan(id="T-1", cwe="CWE-79", severity="High", title="t", match_key="f.ts|CWE-79",
                     instance="f.ts:10", status="dynamic", cls="xss", reason="r", variant_id="variant-002")
    doc = _run([v1, v2], registry=reg)
    assert seen == ["variant-001"]
    assert doc["results"][0]["verdict"] == "confirmed"
    assert doc["results"][1]["verdict"] == "not-attempted"
    assert doc["results"][1]["rationale"] == "not tested: the finding was already confirmed through variant-001"


def test_a_shared_request_without_equivalent_proof_context_is_retested():
    """VER-039: shared requests and incomplete attempts cannot establish equivalent coverage."""
    seen = []

    class RecordXss:
        cls = "xss"

        def run(self, ctx: ProbeContext) -> ProbeResult:
            seen.append(ctx.plan.variant_id)
            return ProbeResult(verdict="inconclusive", rationale="no proof")

    reg = ProbeRegistry()
    reg.register(RecordXss())
    base = dict(id="T-1", cwe="CWE-79", severity="High", title="t", match_key="f.ts|CWE-79",
                instance="f.ts:10", status="dynamic", cls="xss", reason="r")
    v1 = FindingPlan(**base, variant_id="v1", endpoints=(Endpoint("GET", "/x", None),))
    v2 = FindingPlan(**base, variant_id="v2", endpoints=(Endpoint("GET", "/x", None),))  # same request
    v3 = FindingPlan(**base, variant_id="v3", endpoints=(Endpoint("GET", "/y", None),))  # different request
    doc = _run([v1, v2, v3], registry=reg)
    assert seen == ["v1", "v2", "v3"]
    assert doc["results"][1]["verdict"] == "inconclusive"
    assert doc["results"][2]["verdict"] == "inconclusive"


def test_identities_expose_role_only_no_secrets():
    doc = _run([_plan("T-1", "xss")])
    ids = doc["meta"]["identities"]
    assert ids == [{"role": "a", "authenticated": True}]


def test_a_failing_probe_ends_only_its_finding_inconclusive():
    class Exploding:
        cls = "xss"

        def run(self, ctx: ProbeContext) -> ProbeResult:
            if ctx.plan.id == "T-1":
                raise RuntimeError("secret-ish detail /internal/path")
            return ProbeResult(verdict="not-reproducible", rationale="checked")

    reg = ProbeRegistry()
    reg.register(Exploding())
    doc = _run([_plan("T-1", "xss"), _plan("T-2", "xss")], registry=reg)
    first, second = doc["results"]
    assert first["verdict"] == "inconclusive" and first["rationale"] == "probe failed: RuntimeError"
    assert second["verdict"] == "not-reproducible"   # the run went on


def test_a_variant_with_another_input_on_the_same_route_is_still_tested():
    """VER-039: only an identical request (method, path, inputs) is skipped; another input is its own test."""
    seen = []

    class RecordXss:
        cls = "xss"

        def run(self, ctx: ProbeContext) -> ProbeResult:
            seen.append(ctx.plan.variant_id)
            return ProbeResult(verdict="inconclusive", rationale="no proof")

    from appsec_verifier.planning import expand_variants

    reg = ProbeRegistry()
    reg.register(RecordXss())
    base = FindingPlan(id="T-1", cwe="CWE-79", severity="High", title="t", match_key="f.ts|CWE-79",
                       instance="f.ts:10", status="dynamic", cls="xss", reason="r",
                       endpoints=(Endpoint("GET", "/x", None),))
    base.verification_context = {"variants": [
        {"id": "v1", "request": {"method": "GET", "path": "/x", "inputs": [{"location": "query", "name": "q"}]}},
        {"id": "v2", "request": {"method": "GET", "path": "/x", "inputs": [{"location": "query", "name": "q"}]}},
        {"id": "v3", "request": {"method": "GET", "path": "/x", "inputs": [{"location": "query", "name": "sort"}]}},
    ]}
    doc = _run(expand_variants([base]), registry=reg)
    assert seen == ["v1", "v2", "v3"]
    assert [r["verdict"] for r in doc["results"]] == ["inconclusive"] * 3


def test_only_completed_equivalent_variants_are_reused():
    """VER-039: a checked negative result ends only the tests of fully equivalent variants; the others still run."""
    from dataclasses import replace

    from appsec_verifier.planning import expand_variants

    seen = []

    class Proof:
        cls = "xss"

        def run(self, ctx):
            seen.append(ctx.plan.variant_id)
            return ProbeResult(verdict="not-reproducible", proof={"checked": True})

    variant = {"id": "first", "request": {"method": "GET", "path": "/search",
               "inputs": [{"location": "query", "name": "q"}]}, "hypothesis": "q reaches the script sink",
               "prerequisites": ["authenticated as account-1"],
               "expected_observations": ["marker executes"], "negative_controls": ["plain text cannot execute"]}
    base = replace(_plan("T-1", "xss"), verification_context={"variants": [
        variant, {**variant, "id": "duplicate"},
        {**variant, "id": "other-hypothesis", "hypothesis": "q reaches an attribute sink"},
        {**variant, "id": "other-identity", "prerequisites": ["anonymous"]},
        {**variant, "id": "other-proof", "negative_controls": ["encoded text cannot execute"]},
    ]})
    registry = ProbeRegistry()
    registry.register(Proof())
    results = _run(expand_variants([base]), registry=registry)["results"]
    assert seen == ["first", "other-hypothesis", "other-identity", "other-proof"]
    assert results[1]["verdict"] == "not-attempted" and "equivalent" in results[1]["rationale"]
