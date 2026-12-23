"""REQ-056: a second round of the evidence review follows up on the findings the first round left open."""

import copy
import hashlib
import json
from types import SimpleNamespace

import pytest
import yaml
from contexts import multi_repo_analysis as analysis
from model.build_threat_model_yaml import build_assessment_model
from model.merge_threats import merge_assessment, merge_late_findings
from orchestrator import orchestration_controller as controller
from renderers import compose_threat_model as compose
from renderers import pregenerate_fragments
from runtime import assessment_host as host
from runtime.analyst_host import HostReply
from runtime.assessment_jobs import AssessmentBudget, AssessmentJobs
from runtime.multi_repo_scope import AssessmentScope, RepositoryView
from shared._finding_state import counts_toward_assessment, is_confirmed
from validators import validate_fragment
from validators.validate_intermediate import validate_threat_model_output

from tests.test_build_threat_model_yaml import ROOT
from tests.test_multi_repo_analysis import FP, stride
from tests.test_multi_repo_builder import _assembly, _held, _verification, crossing_input
from tests.test_promote_verified_abuse_cases import _sidecars, mod

RID = "repo-" + "1" * 16
FILES = {
    "app.js": b"const read = (req, res) => db.find(req.params.id)\nconst write = (req, res) => db.save(req.body.id)\n",
    "server.js": b"app.get('/records/:id', read)\napp.post('/records', bindUser(), write)\n",
}
SELECTOR = "evidence:api"
QUESTION = "The route registration was not in the supplied source."


def _cite(file, line):
    return dict(repository_id=RID, file=file, line=line, sha256=hashlib.sha256(FILES[file]).hexdigest())


def _decision(local_id, verdict, *evidence, reason=QUESTION, **extra):
    return dict(local_id=local_id, verdict=verdict, reason=reason, evidence=list(evidence), **extra)


class Review:
    """Runs the evidence review of two findings on real jobs; ``rounds`` scripts each round's model answers."""

    def __init__(self, tmp_path, first, second=(), *, cwe="CWE-862", usd=0.0, budget=None):
        self.scope = AssessmentScope(
            (RepositoryView(RID, tmp_path / "source", "a" * 40, "b" * 64, FILES),), tmp_path / "out"
        )
        paths = [dict(repository_id=RID, path=name, sha256=_cite(name, 1)["sha256"]) for name in FILES]
        self.component = dict(id="api", name="API", tier="application", repository_ids=[RID], paths=paths)
        self.findings = [
            dict(local_id=f"issue-{n}", title=title, cwe=cwe, evidence=_cite("app.js", n))
            for n, title in ((1, "Any record can be read"), (2, "Any record can be written"))
        ]
        self.identity = dict(
            source_scope_sha256=self.scope.inventory()["scope_sha256"], component_inventory_fingerprint=FP
        )
        self.replies = {SELECTOR: list(first), SELECTOR + controller.FOLLOW_UP_SUFFIX: list(second)}
        self.packets, self.systems, self.gaps_said = [], [], []
        self.budget = budget or AssessmentBudget(5.0, 0.5, 60, 60)
        self.usd = usd
        self.jobs = AssessmentJobs(
            self.scope, tmp_path / "jobs", self.budget, lambda role, ceiling: self, lambda: False, lambda: None
        )

    def invoke(self, system, prompt, schema, timeout_s, should_stop):
        packet = json.loads(prompt.split(f"<<<{host.MARKER}\n")[1].split(f"\n{host.MARKER}>>>")[0])
        self.packets.append(packet)
        self.systems.append(system)
        follow_up = "open_questions" in packet["context"]
        reply = self.replies[SELECTOR + (controller.FOLLOW_UP_SUFFIX if follow_up else "")].pop(0)
        if isinstance(reply, Exception):
            raise reply
        if isinstance(reply, list):
            artifact = dict(schema_version=2, **self.identity, decisions=reply)
            reply = dict(action="complete", reads=[], artifact=artifact)
        return HostReply(reply, self.usd)

    def run(self, depth="standard", **kwargs):
        return controller._assessment_evidence_review(
            self.jobs,
            analysis,
            self.scope,
            self.identity,
            self.component,
            self.findings,
            [],
            {},
            FP,
            analysis.source_selection([self.component]),
            SELECTOR,
            depth=depth,
            **kwargs,
        )

    def follow_ups(self):
        return [packet for packet in self.packets if "open_questions" in packet["context"]]


def _path(index=0, **gaps):
    """The answer to the three questions of an attack path; ``gaps`` names the parts not shown and why."""
    return {
        role: dict(shown=False, reason=gaps[role], evidence_indices=[])
        if role in gaps
        else dict(shown=True, reason=f"The code shows the {role}.", evidence_indices=[index])
        for role in ("access", "effect", "controls")
    }


DECIDED = _decision(
    "issue-1",
    "verified",
    _cite("app.js", 1),
    reason="The handler reads the record by its ID alone.",
    exploit_conditions=_path(),
    open_conditions=[],
)
OPEN = _decision("issue-2", "ambiguous", _cite("app.js", 2))
READ_ROUTES = dict(
    action="read", reads=[dict(repository_id=RID, path="server.js", start_line=1, end_line=2)], artifact=None
)
NAMED = "Exploitation depends on whether the proxy strips the user header."


@pytest.mark.parametrize("depth", ["standard", "thorough"])
@pytest.mark.parametrize(
    "verdict,reason,outcome",
    [
        ("verified", "The write route is registered without an owner check.", "confirmed"),
        ("refuted", "bindUser() replaces the ID before the handler runs.", "contradicted"),
        ("ambiguous", NAMED, "open"),
    ],
)
def test_only_the_open_finding_is_followed_up_and_takes_the_new_decision(tmp_path, depth, verdict, reason, outcome):
    shown = dict(exploit_conditions=_path(1), open_conditions=[]) if verdict == "verified" else {}
    answer = _decision("issue-2", verdict, _cite("app.js", 2), _cite("server.js", 2), reason=reason, **shown)
    review = Review(tmp_path, [[DECIDED, OPEN]], [READ_ROUTES, [answer]])
    decided, followed = review.run(depth)["decisions"]
    assert decided == DECIDED
    assert followed == {**answer, "follow_up": outcome}
    packet = review.follow_ups()[0]
    assert [finding["local_id"] for finding in packet["context"]["findings"]] == ["issue-2"]
    assert packet["context"]["open_questions"] == [
        dict(local_id="issue-2", question=QUESTION, cited=[_cite("app.js", 2)])
    ]
    # The second round has its own instructions; the first round's stay as they were.
    assert "evidence against the finding" in review.systems[-1] and "second round" not in review.systems[0]


UNREAD = "Who may call the handler: its route registration was not read."
GAP = _decision(
    "issue-2",
    "verified",
    _cite("app.js", 2),
    reason="The handler saves the record by its ID alone.",
    exploit_conditions=_path(access=UNREAD),
    open_conditions=[],
)


@pytest.mark.parametrize("case", ["settled", "still open", "refuted", "unsure"])
def test_a_verified_weakness_with_a_gap_in_its_attack_path_is_looked_at_again(tmp_path, case):
    """REQ-056: more source can complete or disprove the attack; an unsure second look takes nothing back."""
    cited = [_cite("app.js", 2), _cite("server.js", 2)]
    answer = {
        "settled": dict(GAP, evidence=cited, exploit_conditions=_path(1)),
        "still open": dict(GAP, exploit_conditions=_path(access="The caller of the route is not in the repository.")),
        "refuted": _decision("issue-2", "refuted", *cited, reason="bindUser() replaces the ID first."),
        "unsure": _decision("issue-2", "ambiguous", _cite("app.js", 2), reason="The guard is unclear."),
    }[case]
    review = Review(tmp_path, [[DECIDED, GAP]], [READ_ROUTES, [answer]])
    result = review.run()["decisions"][1]
    kept = GAP if case == "unsure" else answer
    outcome = {"settled": "confirmed", "refuted": "contradicted"}.get(case, "open")
    assert result == {**kept, "follow_up": outcome}
    (question,) = review.follow_ups()[0]["context"]["open_questions"]
    assert question["question"] == f"Attack path: Access: {UNREAD}"


def test_a_gap_is_closed_only_with_source_the_first_round_did_not_cite(tmp_path):
    claim = dict(GAP, exploit_conditions=_path())
    review = Review(tmp_path, [[DECIDED, GAP]], [[claim]] * (host.MAX_CORRECTIONS + 1))
    assert review.run()["decisions"][1] == {**GAP, "follow_up": "open"}


def test_what_more_source_cannot_settle_is_not_looked_at_again():
    def question(*conditions, path=None):
        decision = dict(GAP, exploit_conditions=path or _path(), open_conditions=list(conditions))
        return controller._open_question({"cwe": "CWE-862"}, decision)

    unread = dict(kind="unread-source", reason="lib/guard.js was not read.")
    assert question(unread) == "Attack path: lib/guard.js was not read."
    assert question() is None and question(dict(kind="setting", reason="The flag is unknown.")) is None
    other = dict(kind="other-weakness", reason="A copy of the database comes first.")
    assert question(other, unread) is None and question(other, path=_path(access=UNREAD)) is None


def test_the_most_severe_open_finding_comes_first(tmp_path):
    first = [dict(OPEN, local_id="issue-1", evidence=[_cite("app.js", 1)]), OPEN]
    review = Review(tmp_path, [first], [[]])
    review.findings[0]["risk"], review.findings[1]["risk"] = "Low", "Critical"
    review.run()
    assert [row["local_id"] for row in review.follow_ups()[0]["context"]["findings"]] == ["issue-2", "issue-1"]


def test_every_finding_of_the_follow_up_gets_the_injection_read_limits(tmp_path):
    review = Review(tmp_path, [[DECIDED, OPEN]], [[dict(OPEN, reason=NAMED)]])
    review.run()
    rounds, reads = host.INJECTION_LIMITS["standard"]
    first, second = review.packets
    assert "source_read_rounds_remaining" not in first
    assert (second["source_read_rounds_remaining"], second["source_reads_remaining"]) == (rounds, reads)


def test_other_read_limits_never_reuse_a_follow_up(tmp_path, monkeypatch):
    review = Review(tmp_path, [[DECIDED, OPEN]], [[dict(OPEN, reason=NAMED)]])
    result = review.run()
    assert review.run() == result and len(review.packets) == 2
    monkeypatch.setitem(host.INJECTION_LIMITS, "standard", (2, 20))
    with pytest.raises(host.ExchangeError, match="stale"):
        review.run()


@pytest.mark.parametrize("verdict", ["verified", "refuted"])
def test_a_new_verdict_without_source_that_answers_the_question_leaves_the_finding_open(tmp_path, verdict):
    """The anchor and the lines already cited did not settle it; the other finding keeps its accepted verdict."""
    first = [dict(OPEN, local_id="issue-1", evidence=[_cite("app.js", 1)]), OPEN]
    answered = _decision("issue-1", "refuted", _cite("server.js", 1), reason="The route is never mounted.")
    empty = _decision("issue-2", verdict, _cite("app.js", 2), reason="The handler looks unsafe on reflection.")
    review = Review(tmp_path, [first], [READ_ROUTES, *[[answered, empty]] * (host.MAX_CORRECTIONS + 1)])
    one, two = review.run()["decisions"]
    assert one["follow_up"] == "contradicted"
    assert two == {**OPEN, "follow_up": "open"}
    assert "answers the open question" in json.dumps(review.packets[-1]["rejected_result"])
    assert not review.jobs.gaps


def test_source_outside_the_review_settles_nothing(tmp_path, monkeypatch):
    """The follow-up reads and cites only source the first round could read."""
    monkeypatch.setitem(FILES, "other.js", b"module.exports = guard\n")
    answer = _decision("issue-2", "refuted", _cite("other.js", 1), reason="Another component guards the route.")
    review = Review(tmp_path, [[DECIDED, OPEN]], [[answer]] * (host.MAX_CORRECTIONS + 1))
    review.component["paths"] = [row for row in review.component["paths"] if row["path"] != "other.js"]
    assert review.run()["decisions"][1] == {**OPEN, "follow_up": "open"}
    assert "outside this job's sources" in json.dumps(review.packets[-1]["rejected_result"])
    assert [gap["selector"] for gap in review.jobs.gaps] == [SELECTOR + controller.FOLLOW_UP_SUFFIX]


def test_a_failed_follow_up_keeps_the_first_decision(tmp_path):
    review = Review(tmp_path, [[DECIDED, OPEN]], [dict(action="unknown")])
    assert review.run()["decisions"] == [DECIDED, {**OPEN, "follow_up": "open"}]
    (gap,) = review.jobs.gaps
    assert not gap.get("budget")


def test_the_model_cannot_record_a_follow_up_itself(tmp_path):
    for depth in ("quick", "standard", "thorough"):
        fields = analysis.evidence_review_contract(depth)["properties"]["decisions"]["items"]["properties"]
        assert "follow_up" not in fields
    review = Review(tmp_path, [[DECIDED, dict(OPEN, follow_up="confirmed")]] * (host.MAX_CORRECTIONS + 1))
    decisions = review.run()["decisions"]
    assert all("follow_up" not in row and row["verdict"] == "ambiguous" for row in decisions)


@pytest.mark.parametrize("case", ["quick", "nothing open", "first round failed"])
def test_no_follow_up_without_an_open_question_or_at_quick_depth(tmp_path, case):
    first = {
        "quick": [DECIDED, OPEN],
        "nothing open": [DECIDED, dict(DECIDED, local_id="issue-2", evidence=[_cite("app.js", 2)])],
        "first round failed": dict(action="unknown"),
    }[case]
    review = Review(tmp_path, [first])
    decisions = review.run("quick" if case == "quick" else "standard")["decisions"]
    assert len(review.packets) == 1 and not any("follow_up" in row for row in decisions)


def _sourced(kind, *evidence, verdict="ambiguous"):
    value = dict(name="id", kind=kind, safeguard="unknown", flow="The value reaches the call.")
    indices = list(range(len(evidence)))
    return _decision(
        "issue-2",
        verdict,
        *evidence,
        input_source=dict(
            kind=kind,
            reason="The review followed the inserted value.",
            evidence_indices=indices,
            values=[dict(value, evidence_indices=indices)],
        ),
    )


def test_an_injection_whose_values_are_fixed_is_settled_and_not_followed_up(tmp_path):
    """REQ-009 removes such a location from the findings, so its first decision leaves no question."""
    injection = {"cwe": "CWE-89"}
    fixed, unknown = _sourced("constant", _cite("server.js", 1)), _sourced("unknown", _cite("app.js", 2))
    assert controller._follow_up_outcome(injection, fixed) == "fixed_inputs"
    assert controller._follow_up_outcome(injection, unknown) == "open"
    # The same statement about another weakness settles nothing.
    assert controller._follow_up_outcome({"cwe": "CWE-862"}, fixed) == "open"


def _refuse_follow_up(monkeypatch, times):
    """The reserve blocks the first ``times`` follow-ups; first rounds always fit."""
    original, asked = AssessmentBudget.available_usd, []

    def available(self):
        group, _role, _optional = getattr(self._local, "job", (None, None, False))
        if str(group).endswith(controller.FOLLOW_UP_SUFFIX) and len(asked) < times:
            asked.append(group)
            return 0.0
        return original(self)

    monkeypatch.setattr(AssessmentBudget, "available_usd", available)


def test_a_follow_up_the_budget_does_not_cover_is_recorded_and_keeps_the_decision(tmp_path, monkeypatch):
    _refuse_follow_up(monkeypatch, 99)
    review = Review(tmp_path, [[DECIDED, OPEN]])
    assert review.run()["decisions"] == [DECIDED, {**OPEN, "follow_up": "not_followed_up"}]
    assert len(review.packets) == 1 and review.jobs.gaps[0]["budget"]


def test_a_postponed_follow_up_runs_later_without_repeating_the_first_round(tmp_path, monkeypatch):
    _refuse_follow_up(monkeypatch, 1)
    answer = _decision("issue-2", "refuted", _cite("server.js", 2), reason="bindUser() replaces the ID first.")
    review = Review(tmp_path, [[DECIDED, OPEN]], [READ_ROUTES, [answer]])
    part = review.run()
    selector = SELECTOR + controller.FOLLOW_UP_SUFFIX
    postponed = controller._DeferredReview(
        0, 1, 0, selector, "API", lambda view: review.run(first=part), follow_up=True
    )
    result = SimpleNamespace(deferred=(postponed,), evidence_parts=(part,), review=dict(part))
    controller._retry_deferred_reviews(review.jobs, [result], lambda event: None)
    assert result.review["decisions"] == [DECIDED, {**answer, "follow_up": "contradicted"}]
    assert not review.jobs.gaps and len(review.packets) - len(review.follow_ups()) == 1
    assert review.jobs.reused == 0


def test_reviews_that_never_ran_are_retried_before_follow_ups(tmp_path, monkeypatch):
    order = []

    def item(number, follow_up):
        return controller._DeferredReview(
            number, 1, number, f"s-{number}", "API", lambda view: order.append(number) or {"decisions": []}, follow_up
        )

    result = SimpleNamespace(
        deferred=(item(0, True), item(1, False)), evidence_parts=({"decisions": []},) * 2, review={}
    )
    monkeypatch.setattr(
        controller, "_assessment_components_concurrently", lambda jobs, items, run: [run(1, i, jobs) for i in items]
    )
    controller._retry_deferred_reviews(SimpleNamespace(gaps=[]), [result], lambda event: None)
    assert order == [1, 0]


def test_the_console_line_separates_contradicted_from_refuted_findings():
    documents = [{"threats": [{"local_id": f"s-{n}"} for n in range(6)]}]
    rows = [
        dict(local_id="s-0", verdict="refuted"),
        dict(local_id="s-1", verdict="refuted", follow_up="contradicted"),
        dict(local_id="s-2", verdict="verified", follow_up="confirmed"),
        dict(local_id="s-3", verdict="ambiguous", follow_up="open"),
        dict(local_id="s-4", verdict="ambiguous", follow_up="not_followed_up"),
        dict(local_id="s-5", verdict="verified"),
    ]
    assert controller._evidence_line(documents, [{"decisions": rows}]) == (
        "Evidence · 6 checked · 2 confirmed · 2 unclear · 1 refuted (1 survey finding) · second look: "
        "1 settled, 1 contradicted, 1 still open, 1 not looked at again for budget reasons"
    )


# --- merge, model and report ------------------------------------------------------------------------------------

SOURCE = "".join(f"return_value = validate_request(value_{n})\n" for n in range(1, 4))


def _merged(tmp_path, *rows, review_groups=None):
    """The first component's findings, one per (line, verdict, follow_up), merged into the register."""
    files = {name: {"app.py": SOURCE} for name in ("edge", "service")}
    scope, components, receipt, flows, _ = crossing_input(tmp_path, files=files)
    identity = dict(
        schema_version=2,
        source_scope_sha256=components["source_scope_sha256"],
        component_inventory_fingerprint=receipt["component_inventory_fingerprint"],
    )
    documents, reviews = [], []
    evidences = flows["data_flows"][0]["evidence"]
    for component, evidence in zip(components["components"], evidences, strict=True):
        document = stride(component, evidence, identity)
        template = document["threats"][0]
        template["cwe"] = "CWE-862"
        decisions = []
        if not documents:
            document["threats"] = []
            for number, (line, verdict, follow_up) in enumerate(rows, 1):
                cited = dict(evidence, line=line)
                document["threats"].append(dict(copy.deepcopy(template), local_id=f"issue-{number}", evidence=cited))
                decisions.append(
                    dict(
                        local_id=f"issue-{number}",
                        verdict=verdict,
                        reason=f"Reason of finding {number}.",
                        evidence=[cited],
                        **({"follow_up": follow_up} if follow_up else {}),
                    )
                )
            covered = next(row for row in document["coverage"] if row["category"] == template["stride"])
            covered["finding_ids"] = [threat["local_id"] for threat in document["threats"]]
        else:
            decisions = [
                dict(local_id="issue-1", verdict="verified", reason="Source review decision.", evidence=[evidence])
            ]
        documents.append(document)
        reviews.append(dict(**identity, decisions=decisions))
    merged = merge_assessment(scope, components, documents, reviews, boundaries=[], review_groups=review_groups)
    first = components["components"][0]["id"]
    own = [threat for threat in merged["threats"] if threat["component_id"] == first]
    return merged, own, (scope, _assembly(components, receipt, flows, merged))


def test_a_finding_the_follow_up_refutes_stays_visible_and_stops_counting(tmp_path):
    merged, (threat,), (scope, inputs) = _merged(tmp_path, (1, "refuted", "contradicted"))
    assert threat["evidence_check"] == "ambiguous" and threat["evidence_tier"] == "insecure-practice"
    assert threat["evidence_review_contradicted"] == {"reason": "Reason of finding 1."}
    assert "cvss_v4" not in threat and "evidence_review_unproven" not in threat
    assert not counts_toward_assessment(threat) and not is_confirmed(threat)
    assert not any(threat["t_id"] in json.dumps(weakness) for weakness in merged.get("weaknesses") or [])
    document, _ = build_assessment_model(scope, **inputs)
    assert validate_threat_model_output(document)[0]
    assert document["meta"]["evidence_follow_up"] == dict(confirmed=0, contradicted=1, open=0, not_followed_up=0)
    (published,) = [row for row in document["threats"] if row.get("evidence_review_contradicted")]
    assert "the evidence review contradicts this finding" in compose._code_check_card(published)


def test_a_finding_the_first_round_refutes_still_leaves_the_register(tmp_path):
    merged, (threat,), (scope, inputs) = _merged(tmp_path, (1, "refuted", None))
    assert threat["evidence_basis"] == "refuted" and "evidence_follow_up" not in merged
    document, _ = build_assessment_model(scope, **inputs)
    assert len(document["threats"]) == 1 and "evidence_follow_up" not in document["meta"]


def test_a_follow_up_that_finds_only_fixed_values_takes_the_location_out_of_the_findings(tmp_path, monkeypatch):
    """REQ-009 applies to the second round's decision as well; the counts name the location."""
    import tests.test_multi_repo_builder as builder

    source = dict(kind="constant", reason="Every inserted value is a literal.", evidence_indices=[0])
    builder._injection_reviews(monkeypatch, source)
    real = builder.merge_assessment

    def followed(scope, components, documents, reviews, **kwargs):
        reviews = copy.deepcopy(reviews)
        for review in reviews:
            review["decisions"][0].update(verdict="ambiguous", follow_up="fixed_inputs")
        return real(scope, components, documents, reviews, **kwargs)

    monkeypatch.setattr(builder, "merge_assessment", followed)
    scope, inputs = builder.inputs(tmp_path)
    document, _ = build_assessment_model(scope, **inputs)
    assert validate_threat_model_output(document)[0]
    assert document["threats"] == [] and len(document["untainted_injection_sites"]) == 2
    assert document["meta"]["evidence_follow_up"]["fixed_inputs"] == 2


def test_a_confirmed_and_a_still_open_follow_up_read_like_any_reviewed_finding(tmp_path):
    _, (confirmed, still_open), _ = _merged(tmp_path, (1, "verified", "confirmed"), (3, "ambiguous", "open"))
    assert (confirmed["evidence_check"], confirmed["evidence_basis"]) == ("verified", "llm-verified")
    assert still_open["evidence_review_unproven"] == {"reason": "Reason of finding 2."}
    assert still_open["evidence_tier"] == "insecure-practice" and "cvss_v4" not in still_open


def test_a_contradicted_finding_is_combined_neither_with_an_open_one_nor_across_locations(tmp_path):
    offered = []

    def review_groups(verdict, groups):
        offered.append((verdict, groups))
        return []

    _, own, _ = _merged(
        tmp_path,
        (1, "refuted", "contradicted"),
        (1, "ambiguous", "open"),
        (2, "refuted", "contradicted"),
        (2, "refuted", "contradicted"),
        (3, "ambiguous", "open"),
        review_groups=review_groups,
    )
    contradicted = [threat for threat in own if threat.get("evidence_review_contradicted")]
    # Two findings at one location are one; the reasons of different locations stay apart.
    assert sorted(threat["evidence"]["line"] for threat in contradicted) == [1, 2]
    assert all("evidence_review_unproven" not in threat for threat in contradicted)
    assert {t["evidence_review_unproven"]["reason"] for t in own if t not in contradicted} <= {
        "Reason of finding 2.",
        "Reason of finding 5.",
    }
    assert any(threat["evidence"]["line"] == 1 for threat in own if threat not in contradicted)
    assert "Reason of finding 1" not in json.dumps(offered) and not any("contradicted" in v for v, _ in offered)


def test_a_late_finding_never_joins_a_contradicted_one():
    def row(t_id, **extra):
        evidence = dict(file="app.py", line=1)
        return dict(
            t_id=t_id,
            title="Missing owner check",
            cwe="CWE-862",
            stride="Elevation of Privilege",
            risk="High",
            component_id="api",
            evidence=evidence,
            evidence_check="ambiguous",
            **extra,
        )

    rows = [row("T-001", evidence_review_contradicted={"reason": "A guard runs first."}), row("T-002")]
    components = [dict(id="api", repository_ids=[RID])]
    kept, folded = merge_late_findings(rows, ["T-002"], components)
    assert kept == rows and not folded


def test_a_contradicted_survey_finding_never_absorbs_a_verification_finding(tmp_path, monkeypatch):
    """The verification finding at the same place gets its own review and stays a finding of its own."""
    import tests.test_multi_repo_builder as builder

    real, asked = merge_assessment, []

    def followed(scope, components, documents, reviews, **kwargs):
        reviews = copy.deepcopy(reviews)
        reviews[0]["decisions"][0].update(verdict="refuted", follow_up="contradicted")
        return real(scope, components, documents, reviews, **kwargs)

    def review(ids):
        asked.extend(ids)
        return {i: dict(local_id=i, verdict="ambiguous", reason="Owner unknown.", follow_up="open") for i in ids}

    monkeypatch.setattr(builder, "merge_assessment", followed)
    merged, _ = _verification(tmp_path, lambda finding: None, review_verification=review)
    assert asked == ["TCF-001"]
    held = _held(merged, "TCF-001")
    assert held["found_by"] == ["verification"] and "evidence_review_contradicted" not in held
    assert merged["evidence_follow_up"] == dict(confirmed=0, contradicted=1, open=1, not_followed_up=0)


@pytest.mark.parametrize("verdict,outcome", [("refuted", "contradicted"), ("ambiguous", "not_followed_up")])
def test_the_follow_up_of_an_abuse_case_finding_joins_the_counts(tmp_path, verdict, outcome):
    """A new abuse-case finding the review refutes was never in the register; its step shows the reason."""
    _sidecars(tmp_path)
    decision = dict(verdict=verdict, reason="The template escapes the value.", evidence=[], follow_up=outcome)
    count, _ = mod.promote(tmp_path, review_injection=lambda threat: decision)
    merged = json.loads((tmp_path / ".threats-merged.json").read_text())
    counts = merged["evidence_follow_up"]
    assert counts[outcome] == 1 and sum(counts.values()) == 1
    assert count == int(verdict == "ambiguous")
    step = json.loads((tmp_path / ".abuse-case-verdicts.json").read_text())["verdicts"][0]["step_verdicts"][0]
    assert step["reason"] == decision["reason"]


def test_the_report_states_the_four_counts_and_an_earlier_result_states_nothing(tmp_path):
    from tests.test_compose_threat_model_cov import _mk_ctx

    counts = dict(confirmed=6, contradicted=2, open=5, not_followed_up=3)
    line = compose._follow_up_line(counts)
    assert "first left 16 findings open" in line and "not a runtime test" in line
    assert "6 settled · 2 contradicted · 5 still open · 3 not looked at again for budget reasons" in line
    assert "1 listed as insecure practice" in compose._follow_up_line({**counts, "fixed_inputs": 1})
    assert compose._follow_up_line(None) == ""
    card = {"t_id": "T-001", "id": "T-001", "title": "Missing check", "risk": "High", "evidence": {}}
    for meta, shown in (({"evidence_follow_up": counts}, True), ({}, False)):
        ctx = _mk_ctx(tmp_path, yaml_data={"meta": meta, "threats": [card]})
        assert (line in compose._findings_overview(ctx, [card])) is shown


@pytest.mark.parametrize("name", ["threat-model.output.schema.yaml", "threat-model.output-v2.schema.yaml"])
def test_both_model_contracts_know_the_counts_without_requiring_them(name):
    meta = yaml.safe_load((ROOT / "schemas" / name).read_text())["properties"]["meta"]
    assert "evidence_follow_up" in meta["properties"] and "evidence_follow_up" not in meta.get("required", [])


def test_a_whole_run_keeps_the_contradicted_finding_and_states_the_counts(tmp_path, monkeypatch):
    """From the scripted model answers to the published model and report, with the follow-up first postponed."""
    from tests.test_multi_repo_assessment import FullHost, _assess

    _refuse_follow_up(monkeypatch, 1)
    asked = []

    class OpenThenRefuted(FullHost):
        def invoke(self, role, *args):
            reply = super().invoke(role, *args)
            artifact = reply.payload.get("artifact") if role == "evidence_verifier" else None
            if artifact:
                packet = json.loads(args[1].split(f"<<<{host.MARKER}\n")[1].split(f"\n{host.MARKER}>>>")[0])
                follow_up = "open_questions" in packet["context"]
                asked.append(follow_up)
                for row in artifact["decisions"]:
                    row.pop("exploit_conditions", None)
                    row.update(verdict="refuted" if follow_up else "ambiguous", reason=NAMED)
                    if follow_up:
                        used = {cited["line"] for cited in row["evidence"]}
                        line = next(n for n in (1, 2, 3) if n not in used)
                        row["evidence"].append(dict(row["evidence"][0], line=line))
            return reply

    said = []
    outcome, _, out = _assess(
        tmp_path, monkeypatch, ("solo",), ("--no-pdf",), host=OpenThenRefuted(), progress=said.append
    )
    assert outcome["status"] == "complete" and asked[:2] == [False, True] and asked.count(False) == 1
    model = yaml.safe_load((out / "appsec-assessment.yaml").read_text())
    counts = model["meta"]["evidence_follow_up"]
    assert counts["contradicted"] >= 1 and counts["open"] == counts["not_followed_up"] == 0
    contradicted = [row for row in model["threats"] if row.get("evidence_review_contradicted")]
    assert contradicted and all(row["evidence_review_contradicted"]["reason"] == NAMED for row in contradicted)
    # No fix and no proposed change, only the card that asks a developer to check the review's reason.
    assert not any("proposed_fix" in row for row in contradicted)
    ids = {row["id"] for row in contradicted}
    cards = [row for row in model["mitigations"] if ids & set(row.get("threat_ids") or [])]
    assert cards and all(row["kind"] == "review" and "contradicts this finding" in row["how"] for row in cards)
    report = (out / "appsec-assessment.md").read_text()
    assert compose._follow_up_line(counts) in report
    assert "the evidence review contradicts this finding" in report
    # Nothing counts any more: the run still delivers its report, with a verdict that cites no finding.
    assert model["verdict"]["severity"] == "green" and model["verdict"]["bullets"] == []
    assert "Residual risks worth reviewing" not in report
    (line,) = [text for text in said if str(text).startswith("Evidence · ")]
    assert "contradicted" in line


def test_a_contradicted_finding_never_supports_the_deterministic_verdict(tmp_path):
    row = {"id": "T-001", "risk": "Critical", "stride": "Tampering", "evidence_review_contradicted": {"reason": NAMED}}
    counting = {"id": "T-002", "risk": "High", "stride": "Tampering"}
    mixed = json.loads(pregenerate_fragments.gen_verdict({"threats": [row, counting]}))
    assert mixed["severity"] == "yellow" and [bullet["refs"] for bullet in mixed["bullets"]] == [["T-002"]]
    alone = json.loads(pregenerate_fragments.gen_verdict({"threats": [row]}))
    assert alone["severity"] == "green" and alone["bullets"] == []
    model = tmp_path / "threat-model.yaml"
    model.write_text(yaml.safe_dump({"threats": [row]}))
    assert validate_fragment.verdict_floor_errors(tmp_path, alone) == []
    model.write_text(yaml.safe_dump({"threats": [row, counting]}))
    empty = dict(mixed, bullets=[])
    assert any("bullets is empty" in error for error in validate_fragment.verdict_floor_errors(tmp_path, empty))
