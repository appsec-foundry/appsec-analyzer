"""Tests for scripts/renderers/_severity_rollup.py — the shared finding-severity rules.

The module exists because two surfaces disagreed about the same model: the
report bucketed findings on `risk` while the show-security-assessment overview ranked
them by `effective_severity`. These tests pin the rules that resolved it.
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import renderers._severity_rollup as sr  # noqa: E402,I001


# ---------------------------------------------------------------------------
# display_id
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("T-001", "F-001"),
        ("t-042", "F-042"),
        ("T-1234", "F-1234"),
        ("F-007", "F-007"),
        ("M-003", "M-003"),
        ("W-002", "W-002"),
        ("AC-T-001", "AC-T-001"),
        ("", ""),
    ],
)
def test_display_id_maps_only_the_yaml_threat_id(raw, expected):
    assert sr.display_id(raw) == expected


def test_display_id_leaves_non_numeric_t_prefix_alone():
    # `TB-` (trust boundary) starts with T- but is not a finding id.
    assert sr.display_id("TB-01") == "TB-01"


# ---------------------------------------------------------------------------
# register_severity
# ---------------------------------------------------------------------------


def test_register_severity_ignores_effective_severity():
    """The abuse-chain elevated rating must not leak into the finding
    inventory — that is exactly the bug this module was extracted to fix."""
    threat = {"risk": "High", "effective_severity": "Critical"}
    assert sr.register_severity(threat) == "High"


def test_register_severity_falls_back_to_legacy_severity_field():
    assert sr.register_severity({"severity": "medium"}) == "Medium"


def test_register_severity_normalizes_case():
    assert sr.register_severity({"risk": "cRITICAL"}) == "Critical"


def test_register_severity_passes_through_unknown_label():
    assert sr.register_severity({"risk": "Catastrophic"}) == "Catastrophic"


def test_register_severity_empty_inputs():
    assert sr.register_severity(None) == ""
    assert sr.register_severity({}) == ""


# ---------------------------------------------------------------------------
# risk_distribution_counts
# ---------------------------------------------------------------------------


def _model(threats, weaknesses=None):
    doc = {"threats": threats}
    if weaknesses is not None:
        doc["weaknesses"] = weaknesses
    return doc


def test_risk_distribution_without_weakness_register_counts_every_threat():
    data = _model(
        [
            {"risk": "Critical", "evidence_tier": "insecure-practice"},
            {"risk": "High"},
            {"risk": "Medium"},
        ]
    )
    assert sr.risk_distribution_counts(data) == {
        "critical": 1,
        "high": 1,
        "medium": 1,
        "low": 0,
        "info": 0,
    }


def _practice_weakness(*ids):
    return {
        "kind": "implementation",
        "severity_basis": "observed-practice",
        "severity": "Medium",
        "observable_backing": {"practice_evidence": [{"file": "a.ts", "line": 1, "id": i} for i in ids]},
    }


def test_risk_distribution_folds_practice_sites_when_weaknesses_exist():
    data = _model(
        [
            {"id": "T-001", "risk": "Critical", "evidence_tier": "insecure-practice"},
            {"id": "T-002", "risk": "Critical"},
        ],
        weaknesses=[_practice_weakness("T-001")],
    )
    counts = sr.risk_distribution_counts(data)
    assert counts["critical"] == 1


@pytest.mark.parametrize(
    "listed,folds",
    [
        (["T-007"], True),  # listed by its weakness
        (["F-007"], True),  # listed under its display id
        (["T-070"], False),  # a different finding is listed
        ([], False),  # the weakness lists no practice site
    ],
)
def test_practice_site_folds_only_when_a_weakness_lists_it(listed, folds):
    """A practice site no weakness lists must stay a finding: folding it drops
    it from the headline and from every weakness at once."""
    site = {"id": "T-007", "risk": "Medium", "evidence_tier": "insecure-practice"}
    data = _model([site], weaknesses=[_practice_weakness(*listed)])
    headline = sum(sr.risk_distribution_counts(data).values())
    assert headline == (0 if folds else 1)
    represented = [p["id"][2:] for w in data["weaknesses"] for p in w["observable_backing"]["practice_evidence"]]
    # Invariant: every register finding is in the headline or under a weakness.
    assert headline == 1 or site["id"][2:] in represented


def test_practice_site_above_its_weakness_severity_still_folds():
    """Membership alone decides: a practice-only weakness takes its severity
    from design signals, never from its unproven sites."""
    data = _model(
        [{"id": "T-001", "risk": "Critical", "evidence_tier": "insecure-practice"}],
        weaknesses=[_practice_weakness("T-001")],
    )
    assert sum(sr.risk_distribution_counts(data).values()) == 0


def test_risk_distribution_adds_design_risk_weakness_once():
    """A design-risk weakness has no instance in threats[] — without this it
    would be invisible in the tally despite ranking in the report."""
    data = _model(
        [{"risk": "High"}],
        weaknesses=[{"kind": "design", "severity_basis": "design-risk", "severity": "Critical"}],
    )
    counts = sr.risk_distribution_counts(data)
    assert counts["critical"] == 1
    assert counts["high"] == 1


def test_risk_distribution_does_not_re_add_confirmed_weaknesses():
    data = _model(
        [{"risk": "High"}],
        weaknesses=[{"kind": "implementation", "severity_basis": "confirmed", "severity": "High"}],
    )
    assert sr.risk_distribution_counts(data)["high"] == 1


def test_risk_distribution_maps_informational_spellings():
    data = _model([{"risk": "informational"}, {"risk": "information"}, {"risk": "info"}])
    assert sr.risk_distribution_counts(data)["info"] == 3


# ---------------------------------------------------------------------------
# register_threats / weakness_basis_breakdown
# ---------------------------------------------------------------------------


def test_register_threats_keeps_folded_practice_sites():
    """§8 still renders a card for a practice site, so the overview must be
    able to list it — dropping it would lose a real Critical finding."""
    data = _model(
        [
            {"id": "T-011", "risk": "Critical", "evidence_tier": "insecure-practice"},
            {"id": "T-001", "risk": "Critical"},
        ],
        weaknesses=[{"kind": "implementation", "severity_basis": "confirmed", "severity": "High"}],
    )
    assert [t["id"] for t in sr.register_threats(data)] == ["T-011", "T-001"]


def test_register_threats_drops_refuted():
    data = _model(
        [
            {"id": "T-001", "risk": "High"},
            {"id": "T-002", "risk": "High", "evidence_check": "refuted"},
        ]
    )
    assert [t["id"] for t in sr.register_threats(data)] == ["T-001"]


def test_register_threats_is_the_set_of_findings_with_a_card():
    """A self-declared duplicate and a placeholder get no §8 card, so nothing may cite them."""
    data = _model(
        [
            {"id": "T-001", "risk": "High"},
            {"id": "T-014", "risk": "High", "scenario": "Duplicate of T-001 — same root finding"},
            {"id": "T-020", "risk": "Medium", "source": "coverage-gap"},
            {"id": "T-021", "risk": "Medium", "source": "architectural-anti-pattern"},
            # A duplicate of a finding that does not exist is not a duplicate.
            {"id": "T-030", "risk": "Low", "scenario": "Duplicate of T-099"},
        ]
    )
    assert [t["id"] for t in sr.register_threats(data)] == ["T-001", "T-030"]
    assert sr.register_counts(data) == {"critical": 0, "high": 1, "medium": 0, "low": 1, "info": 0}


def test_uncarded_redirects_follow_duplicates_to_a_card():
    data = _model(
        [
            {"id": "T-001", "risk": "High"},
            {"id": "T-014", "risk": "High", "scenario": "Duplicate of T-015"},
            {"id": "T-015", "risk": "High", "scenario": "Duplicate of [T-001]"},
            {"id": "T-016", "risk": "High", "scenario": "Duplicate of T-020"},
            {"id": "T-020", "risk": "Medium", "source": "coverage-gap"},
        ]
    )
    assert sr.uncarded_redirects(data) == {"F-014": "F-001", "F-015": "F-001"}


@pytest.mark.parametrize(
    ("risk", "tier"),
    [("Critical", "critical"), ("Informational", "info"), ("information", "info"), ("", ""), ("Moderate", "")],
)
def test_card_tier(risk, tier):
    assert sr.card_tier({"risk": risk}) == tier


def test_weakness_basis_breakdown_none_without_register():
    assert sr.weakness_basis_breakdown(_model([{"risk": "High"}])) is None
    assert sr.practice_fold_active(_model([{"risk": "High"}])) is False


def test_weakness_basis_breakdown_excludes_design_sources_and_bad_evidence():
    data = _model(
        [
            {"risk": "High", "evidence_check": "verified"},
            {"risk": "High", "source": "coverage-gap", "evidence_check": "verified"},
            {"risk": "High", "evidence_check": "refuted"},
            {"risk": "High", "evidence_check": "unchecked"},
            {"risk": "High"},
            {"risk": "High", "evidence_tier": "insecure-practice", "evidence_check": "verified"},
        ],
        weaknesses=[
            {"kind": "implementation"},
            {"kind": "design"},
            {"kind": "design"},
        ],
    )
    combined, confirmed, implementation, design = sr.weakness_basis_breakdown(data)
    assert (confirmed, implementation, design) == (1, 1, 2)
    assert combined == 4


@pytest.mark.parametrize("with_register", [True, False])
def test_finding_confirmation_counts_the_findings_of_the_verdict_tally(with_register):
    """In "X of N findings", N is the verdict's Findings tally: every finding with
    a card, folded practice sites included, but no placeholder, refuted or unrated
    row, whether or not practice sites fold. X is the finding-state authority, so
    a stored tier alone confirms nothing and an insecure practice is never
    confirmed exploitable."""
    threats = [
        {"risk": "High", "evidence_tier": "confirmed-exploitable", "evidence_check": "verified"},
        {"risk": "Medium", "evidence_tier": "confirmed-exploitable", "evidence_check": "ambiguous"},
        {"risk": "Medium", "evidence_tier": "confirmed-exploitable"},
        {"risk": "High", "source": "coverage-gap", "evidence_check": "verified"},
        {"id": "T-005", "risk": "High", "evidence_tier": "insecure-practice", "evidence_check": "verified"},
        {"risk": "Critical", "evidence_check": "refuted"},
        {"risk": "unrated", "evidence_check": "verified"},
    ]
    weaknesses = (
        [{"kind": "design", "severity_basis": "design-risk", "severity": "Critical"}, _practice_weakness("T-005")]
        if with_register
        else []
    )
    data = _model(threats, weaknesses=weaknesses)
    confirmed, findings = sr.finding_confirmation(data)
    assert findings == sum(sr.register_counts(data).values()) == 4
    assert sr.register_counts(data) == {"critical": 0, "high": 2, "medium": 2, "low": 0, "info": 0}
    assert confirmed == 1


def test_composer_delegates_to_this_module():
    """The composer's Management-Summary tally and this module must not drift
    apart again — they are the same function."""
    import renderers.compose_threat_model as compose

    data = _model(
        [{"risk": "Critical"}, {"risk": "High", "evidence_tier": "insecure-practice"}],
        weaknesses=[{"kind": "design", "severity_basis": "design-risk", "severity": "Medium"}],
    )
    assert compose._severity_rollup is sr
    assert compose._weakness_basis_breakdown(data) == sr.weakness_basis_breakdown(data)


# ---------------------------------------------------------------------------
# register floor / low cell
# ---------------------------------------------------------------------------


def test_register_floor_defaults_to_medium_when_meta_is_silent():
    """A model written before the floor was persisted ran under the resolver's
    default, so reading it as `medium` matches what actually happened."""
    assert sr.register_floor({}) == "medium"
    assert sr.register_floor({"meta": {}}) == "medium"
    assert sr.register_floor({"meta": {"register_severity_floor": "bogus"}}) == "medium"


def test_register_floor_reads_meta():
    assert sr.register_floor({"meta": {"register_severity_floor": "LOW"}}) == "low"
    assert sr.register_floor({"meta": {"register_severity_floor": "high"}}) == "high"


def test_low_is_suppressed_above_a_low_floor():
    assert sr.low_suppressed({"meta": {"register_severity_floor": "medium"}}) is True
    assert sr.low_suppressed({"meta": {"register_severity_floor": "high"}}) is True
    assert sr.low_suppressed({"meta": {"register_severity_floor": "low"}}) is False
    assert sr.low_suppressed({"meta": {"register_severity_floor": "informational"}}) is False


def test_low_cell_reports_na_only_when_nothing_could_be_counted():
    counts = {"low": 0}
    assert sr.low_cell({"meta": {"register_severity_floor": "medium"}}, counts) == "n/a"
    assert sr.low_cell({"meta": {"register_severity_floor": "low"}}, counts) == "0"
    assert sr.low_cell({"meta": {"register_severity_floor": "low"}}, {"low": 3}) == "3"


def test_low_cell_counts_low_findings_that_reached_the_register_above_the_floor():
    data = {"meta": {"register_severity_floor": "medium"}, "threats": [{"risk": "Low"}, {"risk": "Medium"}]}
    assert sr.low_suppressed(data) is False
    assert sr.low_cell(data, {"low": 1}) == "1"
    data["threats"] = [{"risk": "Medium"}]
    assert sr.low_suppressed(data) is True


# ---------------------------------------------------------------------------
# per-finding display basis (RA-20)
# ---------------------------------------------------------------------------

_DISPLAY_SHAPES = [
    pytest.param({"risk": "High", "effective_severity": "Critical", "chain_role": "keystone"}, id="chain-elevated"),
    pytest.param({"risk": "Medium", "effective_severity": "High", "chain_role": "contributor"}, id="contributor"),
    pytest.param({"risk": "Critical", "effective_severity": "Critical"}, id="same-rating"),
    pytest.param({"severity": "Low"}, id="legacy-severity"),
    pytest.param({"risk": "high"}, id="lower-case"),
]


@pytest.mark.parametrize("shape", _DISPLAY_SHAPES)
def test_every_per_finding_surface_shows_the_register_severity(tmp_path, shape):
    """A finding's dot, index entry and walkthrough phrase all equal its §8 heading."""
    import renderers.compose_threat_model as compose
    import renderers.walkthrough_renderer as wr

    threat = {"id": "T-001", "title": "X", **shape}
    expected = sr.register_severity(threat)
    ctx = compose.RenderContext(
        output_dir=tmp_path,
        contract={},
        yaml_data={"threats": [threat]},
        triage={},
        fragments_dir=tmp_path / ".fragments",
    )
    assert ctx.severity_for_ref("F-001") == expected
    assert compose._severity_by_finding_num([threat])[1] == (expected or "low").lower()
    phrase = wr.SEVERITY_PHRASES.get(expected.lower(), wr.SEVERITY_PHRASES["high"])
    assert wr.render_business_impact(threat, []).startswith(phrase)


@pytest.mark.parametrize(
    "threats,weaknesses,expected",
    [
        ([{"id": "T-081", "risk": "Critical"}], [], "red"),
        ([{"id": "F-207", "risk": "Medium", "effective_severity": "Critical"}], [], "red"),
        ([{"id": "T-081", "risk": "High"}], [], "yellow"),
        ([{"id": "T-081", "risk": "Medium"}], [], "green"),
        ([{"id": "T-081", "risk": "Critical", "evidence_check": "refuted"}], [], "green"),
        ([], [{"id": "W-031", "kind": "design", "severity_basis": "design-risk", "severity": "Critical"}], "red"),
        ([], [{"id": "W-044", "kind": "design", "severity_basis": "design-risk", "severity": "High"}], "yellow"),
        ([], [{"id": "W-031", "severity_basis": "observed-practice", "severity": "Critical"}], "green"),
    ],
)
def test_verdict_concern_basis(threats, weaknesses, expected):
    import copy

    model = {"threats": threats, "weaknesses": weaknesses}
    before = copy.deepcopy(model)
    assert sr.verdict_severity(model) == expected
    assert model == before  # overall concern never rewrites a finding's rating/evidence


def test_verdict_practice_concern_does_not_claim_confirmation():
    model = {
        "threats": [{"id": "T-081", "risk": "High", "evidence_tier": "insecure-practice"}],
        "weaknesses": [{"id": "W-001", "kind": "implementation", "severity_basis": "observed-practice"}],
    }
    assert sr.verdict_basis(model) == {"F-081": "High"}
    assert sr.weakness_basis_breakdown(model)[1] == 0


def test_a_contradicted_finding_supports_no_register_card_verdict_or_total():
    contradicted = {
        "id": "T-007",
        "risk": "Critical",
        "evidence_check": "ambiguous",
        "evidence_review_contradicted": {"reason": "A router-wide admin guard precedes the route."},
    }
    ambiguous = {"id": "T-008", "risk": "High", "evidence_check": "ambiguous"}
    model = {"threats": [contradicted, ambiguous], "weaknesses": []}
    assert [t["id"] for t in sr.register_threats(model)] == ["T-008"]
    assert [t["id"] for t in sr.dismissed_threats(model)] == ["T-007"]
    assert sr.verdict_basis(model) == {"F-008": "High"}
    assert sr.verdict_floor_ids(model) == []
    assert sr.verdict_severity(model) == "yellow"
    assert sr.risk_distribution_counts(model)["critical"] == 0
    assert sr.risk_distribution_counts(model)["high"] == 1


def test_a_development_only_finding_is_counted_but_never_raises_the_verdict():
    model = {"threats": [{"id": "T-006", "risk": "Critical", "development_only": True}], "weaknesses": []}
    assert sr.verdict_basis(model) == {}
    assert sr.verdict_severity(model) == "green"
    assert sr.risk_distribution_counts(model)["critical"] == 1
    model["threats"][0]["development_only"] = False
    assert sr.verdict_severity(model) == "red"


def _model_with_a_contradicted_finding() -> dict:
    review = {"reason": "A router-wide admin guard precedes the route."}
    return {
        "threats": [
            {"id": "T-001", "risk": "Critical", "component": "API", "evidence_review_contradicted": review},
            {"id": "T-002", "risk": "High", "component": "API"},
        ],
        "mitigations": [
            {"id": "M-001", "threat_ids": ["T-001"]},
            {"id": "M-002", "threat_ids": ["T-001", "T-002"]},
            {"id": "M-003", "threat_ids": []},
        ],
        "security_controls": [{"control": "Access checks", "linked_threats": ["T-001", "T-002"]}],
        "critical_findings": [{"threat_id": "T-001", "summary": "Anyone can read the orders."}],
    }


def test_the_report_model_describes_no_contradicted_finding():
    """REQ-040: neither the finding, nor a reference to it, nor a measure only it asks for."""
    model = _model_with_a_contradicted_finding()
    before = copy.deepcopy(model)
    shown = sr.report_model(model)
    assert model == before
    assert [t["id"] for t in shown["threats"]] == ["T-002"]
    assert [m["id"] for m in shown["mitigations"]] == ["M-002", "M-003"]
    assert "T-001" not in json.dumps(shown)


def test_the_report_model_is_the_model_without_contradicted_findings():
    model = _model_with_a_contradicted_finding()
    model["threats"][0].pop("evidence_review_contradicted")
    assert sr.report_model(model) is model and sr.dismissed_threats(model) == []


def test_walkthroughs_describe_no_contradicted_finding():
    from renderers.walkthrough_renderer import gen_attack_walkthroughs

    model = _model_with_a_contradicted_finding()
    for threat in model["threats"]:
        threat.update(title="Unsafe query", stride="Tampering", cwe="CWE-89", severity="Critical", risk="Critical")
    out = gen_attack_walkthroughs(model) or ""
    assert "F-002" in out and "F-001" not in out and "T-001" not in out
