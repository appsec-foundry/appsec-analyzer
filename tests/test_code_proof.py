"""REQ-008, REQ-056: each finding states what checking it in the code found, and what a verified one rests on."""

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
from shared._finding_state import PROOF_NOT_REVIEWED, code_check, code_proof, is_confirmed
from validators.validate_intermediate import validate_threat_model_output

from tests import test_multi_repo_builder as builder

ROOT = Path(__file__).resolve().parents[1]
ROLES = ("access", "effect", "controls")
OTHER = {"kind": "other-weakness", "reason": "Script execution in the page comes first."}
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
    text = controller._EXPLOITATION_INSTRUCTIONS
    assert "no reason to change the verdict" in text and "also when it has mechanism_trace" in text
    assert "whatever its evidence_tier claims" in text and "Do not list what is true of any application" in text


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


@pytest.mark.parametrize(("named", "result"), [((), "verified"), ([OTHER], "weakness-only"), (None, "weakness-only")])
def test_the_published_model_states_the_result_of_each_claimed_practice(tmp_path, monkeypatch, named, result):
    threats = _published(tmp_path, monkeypatch, tier="insecure-practice", named=named)
    assert threats and {t["code_check"] for t in threats} == {result}
    assert all(("code_proof" in t) is (result == "verified") for t in threats)


def test_an_open_condition_changes_no_verdict_rating_or_order(tmp_path, monkeypatch):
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


def test_card_and_overview_word_each_result():
    settled, opened, older = _reviewed(), _reviewed(open_conditions=[SETTING]), _finding()
    assert compose._code_check_card(settled) == (
        "**Code check:** ✅ Verified in code · reliability medium, survey and verification did not both find it"
    )
    assert compose._code_check_card(opened).endswith("· depends on a setting: " + SETTING["reason"].rstrip("."))
    assert compose._code_check_cell(opened) == "🔶 Verified,<br>depends on a setting"
    assert compose._code_check_card(older).startswith("**Code check:** 🔶 Verified in code · reliability ")
    assert compose._code_check_card(older).endswith(" · conditions not recorded")
    practice = _finding(evidence_tier="insecure-practice", exploit_prerequisite={"reason": "Script runs in the page."})
    assert compose._code_check_card(practice).startswith("**Code check:** ⚪ Weakness only · ")
    assert compose._code_check_card(practice).endswith("An attacker first needs more: Script runs in the page")
    undecided = _finding(evidence_check="ambiguous", evidence_basis="ambiguous", evidence_tier="insecure-practice")
    undecided["evidence_review_unproven"] = {"reason": "The login handler was not read."}
    assert (
        compose._code_check_card(undecided)
        == "**Code check:** ❔ Not decided · reliability low, this may be a false positive"
        " · missing: The login handler was not read"
    )
    contradicted = {**undecided, "evidence_review_contradicted": {"reason": "A guard runs first."}}
    assert compose._code_check_cell(contradicted) == "❌ Contradicted"
    assert compose._code_check_cell({"source": "deployment-check"}) == "—"


def test_the_card_bounds_a_long_list_of_conditions_and_says_so():
    named = [{"kind": "setting", "reason": f"The flag number {i} is unknown."} for i in range(5)]
    text = compose._code_check_card(_reviewed(open_conditions=named))
    assert text.count("The flag number") == 3 and text.endswith("; and 2 more in the YAML result")


def test_a_condition_stays_text_on_the_card():
    named = [{"kind": "other", "reason": "See [this](http://evil) <b>flag</b> before\n\n# testing."}]
    text = compose._code_check_card(_reviewed(open_conditions=named))
    assert "\\[this\\]" in text and "&lt;b&gt;" in text and "\n" not in text


def test_a_combined_finding_shows_each_checked_value_once():
    value = dict(name="q", kind="outside", safeguard="absent", flow="First text.", evidence=[_site()])
    values = [value, {**value, "flow": "Same place, other words."}, {**value, "evidence": [_site(2)]}]
    card = compose._injection_card(_finding(cwe="CWE-89", input_source={"kind": "outside", "values": values}))
    assert card.count("First text.") == 2 and "other words" not in card


def test_a_data_flow_that_shows_the_only_value_is_not_repeated():
    value = dict(name="q", kind="outside", safeguard="absent", flow="The value reaches the call.", evidence=[_site()])
    trace = {"input": _site(), "sink": _site(), "connection": "One line.", "control": {"status": "absent"}}
    finding = _finding(cwe="CWE-89", mechanism_trace=trace, input_source={"kind": "outside", "values": [value]})
    assert compose._injection_card(finding) == ""
    # A second value, or one used elsewhere, is not on the data flow card.
    second = {**value, "name": "sort", "evidence": [_site(2)]}
    for values in ([value, second], [second]):
        assert "sort" in compose._injection_card({**finding, "input_source": {"kind": "outside", "values": values}})


def test_the_report_counts_each_result_and_calls_them_a_code_review(tmp_path):
    from tests.test_compose_threat_model import CONTRACT, _prepare_output_dir, _with_model

    out = _prepare_output_dir(tmp_path)
    threats = yaml.safe_load((out / "threat-model.yaml").read_text("utf-8"))["threats"]
    base = {k: v for k, v in _finding().items() if k != "evidence"}
    for threat in threats:
        threat.update(base, evidence_tier="insecure-practice")
    threats[0].update(base, code_proof=_reviewed()["code_proof"])
    threats[1].update(base, code_proof=_reviewed(open_conditions=[SETTING])["code_proof"])
    _with_model(out, threats=threats)
    rendered, _ = compose.render(CONTRACT, out)
    counts = f"✅ 1 verified in code · 🔶 1 verified with an open condition · ⚪ {len(threats) - 2} weakness only"
    summary = rendered.split("**Checked in the code.**", 1)[1].split("\n", 1)[0]
    assert counts in summary and "not from a runtime test" in summary
    overview = rendered.split('id="findings-overview"', 1)[1].split("### ", 1)[0]
    assert f"**Code check:** {counts}" in overview and "❔" not in overview
    assert overview.count("✅ Verified in code<") == 1 and "depends on a setting" in overview


# --- the review decides the result


def _settled(named=(), *, tier="insecure-practice", path=None, **fields):
    threat = _finding(evidence_tier=tier, exploit_path=_path() if path is None else path, **fields)
    if not threat["exploit_path"]:
        del threat["exploit_path"]
    merge_threats._settle_exploitation(
        threat, {"verdict": "verified", **({} if named is None else {"open_conditions": list(named)})}
    )
    return threat


def test_a_complete_path_verifies_what_the_first_analysis_called_a_practice():
    assert code_check(_settled()) == "verified"
    assert code_check(_settled([SETTING])) == "verified-with-condition"


@pytest.mark.parametrize("tier", ["insecure-practice", "confirmed-exploitable"])
def test_a_gap_or_another_needed_weakness_leaves_only_the_weakness(tier):
    gap = _settled(tier=tier, path=_path(access="The route was not read."))
    other = _settled([OTHER], tier=tier)
    assert code_check(gap) == code_check(other) == "weakness-only"
    assert "code_proof" not in gap and other["exploit_prerequisite"] == {"reason": OTHER["reason"]}


@pytest.mark.parametrize(
    "reason",
    [
        "A reverse proxy might block these paths; none is shown in the source.",
        "An upstream proxy might add authentication; this was not evidenced in the source.",
        "A gateway or proxy in front of the app could throttle logins; its configuration is not in the source.",
        "A web application firewall may filter such requests.",
        "Any upstream proxy or WAF filtering is not shown.",
        "A reverse proxy restricting /api/v1.0/metrics is not visible in the source.",
    ],
)
def test_a_proxy_that_might_exist_is_no_condition(reason):
    general = {"kind": "deployment", "reason": reason}
    assert code_check(_settled([general])) == "verified"
    assert _kinds(_settled([general, SETTING])["code_proof"]) == ["setting"]
    # It never hides that an attacker first needs another weakness.
    assert code_check(_settled([general, OTHER])) == "weakness-only"


@pytest.mark.parametrize(
    "kind,reason",
    [
        ("deployment", "A front proxy that overwrites X-Forwarded-For would limit spoofing; deployment not shown."),
        ("deployment", "Whether a load balancer terminates TLS is not in the source."),
        ("deployment", "Rate limiting in earlier global middleware or a proxy was not read."),
        ("deployment", "Network egress limits of the host decide which internal targets are reachable."),
        ("deployment", "A CSP set by the server or proxy was not read."),
        # A gateway or proxy the review can name, or one that is no protection in front of the application.
        ("deployment", "The API gateway authenticates this route according to the deployment guide; it was not read."),
        ("other", "Whether the payment gateway verifies the order amount is not in the source."),
        ("deployment", "The script comes from a CDN; who can change it there is unknown."),
        # A second open question beside the general one.
        ("deployment", "Route registration and any auth or proxy in front are not shown."),
        ("deployment", "A proxy might block this, and it is open whether production enables the debug route."),
        ("deployment", "A proxy might block this and the guard of the parent router was not read."),
        ("setting", "The proxy setting of the framework selects the vulnerable branch."),
        ("library", "How the gateway library validates tokens was not read."),
    ],
)
def test_a_specific_fact_about_the_deployment_stays_a_condition(kind, reason):
    assert code_check(_settled([{"kind": kind, "reason": reason}])) == "verified-with-condition"


def test_without_a_statement_or_path_the_first_judgment_stays():
    assert code_check(_settled(None)) == "weakness-only"
    assert code_check(_settled(path={})) == "weakness-only"
    assert code_check(_settled(tier="confirmed-exploitable", path={})) == "verified-with-condition"


def test_an_injection_is_verified_only_with_an_unprotected_outside_value():
    def source(kind, safeguard):
        return dict(kind=kind, values=[dict(kind=kind, safeguard=safeguard)])

    assert code_check(_settled(cwe="CWE-89", input_source=source("outside", "absent"))) == "verified"
    assert code_check(_settled(cwe="CWE-89", input_source=source("unknown", "unknown"))) == "weakness-only"
    assert code_check(_settled(cwe="CWE-89", input_source=source("outside", "effective"))) == "weakness-only"


def test_a_combined_finding_keeps_the_verified_part_and_names_the_others():
    """A scanner's part gives the text; the survey's part was verified (F-006 of the Juice Shop run of 2026-12-23)."""
    proven = _reviewed(1)
    scanner = _finding(1, evidence_tier="insecure-practice")
    merge_threats._merge_member_metadata(scanner, [proven, scanner], systemic=False)
    assert code_check(scanner) == "verified"
    elsewhere = _finding(7, evidence_tier="insecure-practice")
    merge_threats._merge_member_metadata(elsewhere, [_reviewed(1), elsewhere], systemic=True)
    assert code_check(elsewhere) == "verified-with-condition"
    assert elsewhere["code_proof"]["open_conditions"][0]["reason"] == "No attack path is shown at app.py:7."
    # A producer's claim nobody reviewed raises nothing.
    claimed, practice = _finding(1), _finding(1, evidence_tier="insecure-practice")
    merge_threats._merge_member_metadata(practice, [claimed, practice], systemic=False)
    assert code_check(practice) == "weakness-only"


def test_a_case_step_does_not_overrule_a_gap_the_review_named():
    from model.promote_verified_abuse_cases import _confirm_reviewed_finding

    finding = _settled([OTHER], tier="confirmed-exploitable", claimed_tier="confirmed-exploitable", cwe="CWE-922")
    _confirm_reviewed_finding(finding)
    assert code_check(finding) == "weakness-only"
