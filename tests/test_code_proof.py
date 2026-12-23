"""REQ-008: a confirmed finding states whether the code alone settles it or which condition stays open."""

import copy
import hashlib
import sys
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import model.merge_threats as merge_threats
from contexts.multi_repo_analysis import contract, evidence_review_contract
from jsonschema import Draft202012Validator
from model.build_threat_model_yaml import build_assessment_model
from model.merge_threats import _combined_code_proof, _record_code_proof, _unscored
from orchestrator import orchestration_controller as controller
from renderers import compose_threat_model as compose
from shared._finding_state import PROOF_NOT_REVIEWED, code_proof, is_confirmed
from validators.validate_intermediate import validate_threat_model_output

from tests import test_multi_repo_builder as builder

ROOT = Path(__file__).resolve().parents[1]
ROLES = ("access", "effect", "controls")
SETTING = {"kind": "setting", "reason": "The flag that enables external entities is set at deployment."}


def _site(line=1):
    return {
        "file": "app.py",
        "line": line,
        "repository_id": "repo-" + "a" * 16,
        "sha256": hashlib.sha256(b"x").hexdigest(),
    }


def _finding(line=1, **fields):
    return {
        "evidence": _site(line),
        "evidence_tier": "confirmed-exploitable",
        "evidence_check": "verified",
        "evidence_basis": "llm-verified",
        **fields,
    }


def _path(line=1, **gaps):
    return {
        role: {"shown": False, "reason": gaps[role]}
        if role in gaps
        else {"shown": True, "reason": f"The source shows the {role}.", "evidence": [_site(line)]}
        for role in ROLES
    }


def _reviewed(line=1, *, open_conditions=(), path=None, verdict="verified", **fields):
    """A finding after its review recorded the proof; ``open_conditions=None`` leaves the statement out."""
    threat = _finding(line, exploit_path=_path(line) if path is None else path, **fields)
    decision = {"verdict": verdict}
    if open_conditions is not None:
        decision["open_conditions"] = list(open_conditions)
    _record_code_proof(threat, decision)
    return threat


def _kinds(proof):
    return [row["kind"] for row in proof.get("open_conditions", [])]


def test_a_complete_path_without_an_open_condition_is_settled_with_its_locations():
    assert _reviewed()["code_proof"] == {"status": "settled", "evidence": [_site()]}


@pytest.mark.parametrize("role", ROLES)
def test_a_part_the_review_could_not_show_keeps_the_finding_open(role):
    proof = _reviewed(path=_path(**{role: "The guard was not served."}))["code_proof"]
    assert proof["status"] == "open" and _kinds(proof) == ["not-shown"]
    assert proof["open_conditions"][0]["reason"] == f"{role.capitalize()}: The guard was not served."


@pytest.mark.parametrize("missing", ["statement", "path", "part"])
def test_what_the_review_did_not_state_is_open(missing):
    path = {} if missing == "path" else _path()
    if missing == "part":
        del path["access"]
    proof = _reviewed(open_conditions=None if missing == "statement" else (), path=path)["code_proof"]
    assert proof["status"] == "open" and proof["open_conditions"] == [PROOF_NOT_REVIEWED]


def test_a_named_condition_keeps_a_fully_shown_path_open():
    proof = _reviewed(open_conditions=[SETTING])["code_proof"]
    assert proof == {"status": "open", "open_conditions": [SETTING], "evidence": [_site()]}


def test_a_producer_trace_is_no_evidence_of_the_review():
    trace = {"input": _site(7), "sink": _site(8), "control": {"location": _site(9)}}
    assert _reviewed(mechanism_trace=trace)["code_proof"]["evidence"] == [_site()]
    assert _reviewed(mechanism_trace=trace, path={})["code_proof"]["status"] == "open"


@pytest.mark.parametrize("verdict", ["ambiguous", "refuted"])
def test_an_unconfirmed_verdict_records_no_proof(verdict):
    assert "code_proof" not in _reviewed(verdict=verdict)
    assert "code_proof" not in _reviewed(evidence_tier="insecure-practice")


def test_a_finding_that_loses_its_confirmation_loses_its_proof():
    threat = _reviewed()
    _unscored(threat)
    assert "code_proof" not in threat and code_proof(threat) is None


def test_two_settled_locations_stay_settled_and_keep_both_locations():
    assert _combined_code_proof([_reviewed(1), _reviewed(2)]) == {
        "status": "settled",
        "evidence": [_site(1), _site(2)],
    }


def test_one_open_location_keeps_the_combined_finding_open():
    proof = _combined_code_proof([_reviewed(1), _reviewed(2, open_conditions=[SETTING])])
    assert proof["status"] == "open" and proof["open_conditions"] == [SETTING]


def test_a_location_without_a_review_keeps_the_combined_finding_open():
    assert _kinds(_combined_code_proof([_reviewed(1), _finding(2)])) == ["not-reviewed"]
    several = _finding(1, instances=[{"file": "app.py", "line": 1}, {"file": "app.py", "line": 2}])
    assert _kinds(_combined_code_proof([_reviewed(1), several])) == ["not-reviewed"]


def test_a_second_review_that_failed_at_the_same_location_keeps_it_open():
    unproven = _finding(1, evidence_check="ambiguous", evidence_basis="ambiguous", evidence_tier="insecure-practice")
    assert _kinds(_combined_code_proof([_reviewed(1), unproven])) == ["not-reviewed"]
    # A repeated finding that takes over the review of its location adds no open question.
    assert _combined_code_proof([_reviewed(1), _finding(1)])["status"] == "settled"


def test_no_combined_condition_or_location_is_dropped():
    members = [
        _reviewed(line, open_conditions=[{"kind": "setting", "reason": f"The flag of route {line} is unknown."}])
        for line in range(1, 31)
    ]
    proof = _combined_code_proof(members)
    assert len(proof["open_conditions"]) == len(proof["evidence"]) == 30


def test_a_finding_without_a_record_is_open_and_never_settled():
    assert code_proof(_finding()) == {"status": "open", "open_conditions": [PROOF_NOT_REVIEWED]}
    # A status alone, or one beside an open condition, does not settle anything.
    assert code_proof(_finding(code_proof={"status": "settled"}))["status"] == "open"
    mixed = {"status": "settled", "evidence": [_site()], "open_conditions": [SETTING]}
    assert code_proof(_finding(code_proof=mixed))["status"] == "open"


@pytest.mark.parametrize(
    "fields",
    [
        {"evidence_tier": "insecure-practice"},
        {"evidence_check": "ambiguous", "evidence_basis": "ambiguous"},
        {"evidence_check": "refuted", "evidence_basis": "refuted"},
        {"evidence_review_contradicted": {"reason": "A guard exists."}},
    ],
)
def test_an_unconfirmed_finding_has_no_proof_even_with_a_saved_record(fields):
    settled = {"status": "settled", "evidence": [_site()]}
    assert code_proof(_finding(code_proof=settled, **fields)) is None


def test_a_control_verification_found_reopens_a_settled_finding_once():
    threat = _reviewed(verification_contradicted=[{"test_case_id": "TC-1", "file": "app.py", "line": 1}])
    first = code_proof(threat)
    assert first["status"] == "open" and _kinds(first) == ["other"]
    assert code_proof({**threat, "code_proof": first}) == first


# --- the review contract and instructions


@pytest.mark.parametrize("depth", ["quick", "standard", "thorough"])
def test_the_review_may_leave_the_statement_out_and_gives_it_last(depth):
    item = evidence_review_contract(depth)["properties"]["decisions"]["items"]
    assert list(item["properties"])[-1] == "open_conditions" and "open_conditions" not in item["required"]
    check = Draft202012Validator(item["properties"]["open_conditions"])
    assert check.is_valid([]) and check.is_valid(None) and check.is_valid([SETTING])
    assert not check.is_valid([{**SETTING, "kind": "not-reviewed"}])
    assert not check.is_valid([{"kind": "setting"}])


def test_the_instructions_keep_the_verdict_independent_of_open_conditions():
    text = controller._OPEN_CONDITION_INSTRUCTIONS
    assert "no reason to change the verdict" in text and "also when it has mechanism_trace" in text


# --- schemas and the published model


@pytest.mark.parametrize("name", ["threats-merged-v2.schema.json", "threat-model.output-v2.schema.yaml"])
def test_both_schemas_tie_the_status_to_its_fields(name):
    schema = contract(name) if name.endswith(".json") else yaml.safe_load((ROOT / "schemas" / name).read_text("utf-8"))
    field = schema["properties"]["threats"]["items"]["properties"]["code_proof"]
    check = Draft202012Validator({**field, "$defs": schema.get("$defs", {})})
    settled = {"status": "settled", "evidence": [_site()]}
    opened = {"status": "open", "open_conditions": [SETTING]}
    assert check.is_valid(settled) and check.is_valid(opened) and check.is_valid({**opened, "evidence": [_site()]})
    for wrong in (
        {},
        {"status": "settled"},
        {"status": "open"},
        {"status": "open", "open_conditions": []},
        {**settled, "open_conditions": [SETTING]},
        {**settled, "status": "likely"},
        {"status": "open", "open_conditions": [{**SETTING, "kind": "guess"}]},
    ):
        assert not check.is_valid(wrong), wrong


def _published(tmp_path, monkeypatch, *, tier="confirmed-exploitable", named=()):
    """The published model of a run whose reviews show each path; ``named=None`` is an older review."""
    real = merge_threats.merge_assessment

    def reviewed(scope, components, documents, reviews, **kwargs):
        documents, reviews = copy.deepcopy(documents), copy.deepcopy(reviews)
        for document in documents:
            document["threats"][0]["evidence_tier"] = tier
        for review in reviews:
            decision = review["decisions"][0]
            if named is not None:
                decision["exploit_conditions"] = {
                    role: dict(reason=f"The served source shows the {role} of the attack.", evidence_indices=[0])
                    for role in ROLES
                }
                decision["open_conditions"] = list(named)
        return real(scope, components, documents, reviews, **kwargs)

    monkeypatch.setattr(builder, "merge_assessment", reviewed)
    scope, kwargs = builder.inputs(tmp_path)
    assert Draft202012Validator(contract("threats-merged-v2.schema.json")).is_valid(kwargs["merged"])
    document, _ = build_assessment_model(scope, **kwargs)
    assert validate_threat_model_output(document)[0]
    return document["threats"]


@pytest.mark.parametrize(
    ("named", "status", "kinds"),
    [((), "settled", []), ([SETTING], "open", ["setting"]), (None, "open", ["not-reviewed"])],
)
def test_the_published_model_states_the_proof_of_each_confirmed_finding(tmp_path, monkeypatch, named, status, kinds):
    threats = _published(tmp_path, monkeypatch, named=named)
    assert threats and all(is_confirmed(threat) for threat in threats)
    for threat in threats:
        assert threat["code_proof"]["status"] == status and _kinds(threat["code_proof"]) == kinds
        if status == "settled":
            assert threat["code_proof"]["evidence"] == [threat["evidence"][0]]


def test_an_insecure_practice_publishes_no_proof(tmp_path, monkeypatch):
    assert all("code_proof" not in t for t in _published(tmp_path, monkeypatch, tier="insecure-practice"))


def test_the_proof_changes_no_verdict_rating_or_order(tmp_path, monkeypatch):
    def rest(name, named):
        with monkeypatch.context() as patch:
            threats = _published(tmp_path / name, patch, named=named)
        return [
            {k: t.get(k) for k in ("id", "risk", "evidence_check", "evidence_tier", "cvss_v4", "title")}
            for t in threats
        ]

    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    assert rest("a", ()) == rest("b", [SETTING])


# --- the report


def test_card_and_overview_word_each_state():
    settled, opened, older = _reviewed(), _reviewed(open_conditions=[SETTING]), _finding()
    assert compose._exploitation_card(settled).endswith("confirmed by static analysis · settled in the code")
    assert compose._exploitation_card(opened).endswith("· open: " + SETTING["reason"].rstrip("."))
    assert compose._code_proof_text(opened, brief=True) == "open: a setting"
    assert compose._exploitation_card(older).endswith("· open: not fully assessed by the review")
    practice = _finding(evidence_tier="insecure-practice")
    assert "open:" not in compose._exploitation_card(practice) and "settled" not in compose._exploitation_card(practice)


def test_the_card_bounds_a_long_list_of_conditions_and_says_so():
    named = [{"kind": "setting", "reason": f"The flag number {i} is unknown."} for i in range(5)]
    text = compose._code_proof_text(_reviewed(open_conditions=named))
    assert text.count("The flag number") == 3 and text.endswith("; and 2 more in the YAML result")


def test_a_condition_stays_text_on_the_card():
    named = [{"kind": "other", "reason": "See [this](http://evil) <b>flag</b> before\n\n# testing."}]
    text = compose._exploitation_card(_reviewed(open_conditions=named))
    assert "\\[this\\]" in text and "&lt;b&gt;" in text and "\n" not in text


def test_the_report_counts_both_groups_and_calls_them_a_code_review(tmp_path):
    from tests.test_compose_threat_model import CONTRACT, _prepare_output_dir, _with_model

    out = _prepare_output_dir(tmp_path)
    threats = yaml.safe_load((out / "threat-model.yaml").read_text("utf-8"))["threats"]
    for threat in threats:
        threat.update(evidence_tier="insecure-practice")
    base = {k: v for k, v in _finding().items() if k != "evidence"}
    threats[0].update(base, code_proof=_reviewed()["code_proof"])
    threats[1].update(base, code_proof=_reviewed(open_conditions=[SETTING])["code_proof"])
    threats[2].update(base)
    _with_model(out, threats=threats)
    rendered, _ = compose.render(CONTRACT, out)
    summary = rendered.split("**Evidence in the code.**", 1)[1].split("\n", 1)[0]
    assert "confirmed 3 findings: 1 settled in the code, 2 with an open condition" in summary
    assert "not from a runtime test" in summary
    overview = rendered.split('id="findings-overview"', 1)[1].split("### ", 1)[0]
    assert "**Confirmed findings:** 1 settled in the code · 2 with an open condition." in overview
    assert overview.count("confirmed by static analysis · settled in the code") == 1
    assert overview.count("confirmed by static analysis · open: ") == 2


def test_a_report_without_a_confirmed_finding_states_no_counts(tmp_path):
    from tests.test_compose_threat_model import CONTRACT, _prepare_output_dir, _with_model

    out = _prepare_output_dir(tmp_path)
    threats = yaml.safe_load((out / "threat-model.yaml").read_text("utf-8"))["threats"]
    for threat in threats:
        threat.update(evidence_tier="insecure-practice")
    _with_model(out, threats=threats)
    rendered, _ = compose.render(CONTRACT, out)
    assert "**Evidence in the code.**" not in rendered and "**Confirmed findings:**" not in rendered
