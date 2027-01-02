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
NEIGHBOR = {"title": "Any record can be read", **{k: v for k, v in DECIDED.items() if k != "local_id"}}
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
        dict(local_id="issue-2", question=QUESTION, cited=[_cite("app.js", 2)], same_place=[NEIGHBOR])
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
    # A complete path asks only whether the application supplies the need; with another gap it stays incomplete anyway.
    assert question(other, unread) == "Attack path: Needed first: A copy of the database comes first."
    assert question(other, path=_path(access=UNREAD)) is None


INJECTION_NEED = dict(
    GAP,
    exploit_conditions=_path(controls="The sanitizer was not read."),
    open_conditions=[dict(kind="other-weakness", reason="An administrator must open the page.")],
)


def test_an_injection_with_a_gap_is_looked_at_again_even_if_a_need_is_named():
    """REQ-056: the server code behind a page is unread more often than the attack is impossible."""
    question = controller._open_question({"cwe": "CWE-79"}, INJECTION_NEED)
    assert question == (
        "Attack path: Controls: The sanitizer was not read. Needed first: An administrator must open the page."
    )
    assert controller._open_question({"cwe": "CWE-862"}, INJECTION_NEED) is None
    # A second look that leaves the same gap settles nothing; one that closes it and upholds the need does.
    finding = {"cwe": "CWE-79"}
    assert controller._second_decision(finding, INJECTION_NEED, INJECTION_NEED)[1] == "open"


def test_a_gap_beside_a_need_is_closed_only_with_new_source(tmp_path):
    closed = dict(INJECTION_NEED, exploit_conditions=_path())
    scope = Review(tmp_path, [], []).scope
    finding = dict(local_id="issue-2", evidence=_cite("app.js", 2), cwe="CWE-862")
    identity = dict(source_scope_sha256=scope.inventory()["scope_sha256"], component_inventory_fingerprint=FP)
    readable = {(RID, name) for name in FILES}
    ranges = [
        dict(repository_id=RID, path=name, sha256=_cite(name, 1)["sha256"], start_line=1, end_line=2) for name in FILES
    ]

    def check(decision):
        artifact = dict(schema_version=2, **identity, decisions=[decision])
        analysis.validate_evidence_follow_up(scope, [finding], [INJECTION_NEED], FP, artifact, ranges, readable)

    with pytest.raises(host.Rejection, match="cites no source"):
        check(closed)
    check(dict(closed, evidence=[_cite("app.js", 2), _cite("server.js", 2)]))
    check(INJECTION_NEED)


NEEDS = dict(
    GAP,
    exploit_conditions=_path(),
    open_conditions=[dict(kind="other-weakness", reason="The attacker needs the ID of the victim's record.")],
)


@pytest.mark.parametrize("case", ["supplied", "claimed without source", "upheld"])
def test_a_need_the_application_supplies_itself_does_not_keep_an_attack_open(tmp_path, case):
    """REQ-056: a listing that returns the ID completes the attack; only a new citation can show that."""
    supplied = dict(NEEDS, evidence=[_cite("app.js", 2), _cite("server.js", 1)], open_conditions=[])
    answer = {"supplied": supplied, "claimed without source": dict(NEEDS, open_conditions=[]), "upheld": NEEDS}[case]
    replies = [[answer]] * (host.MAX_CORRECTIONS + 1) if case == "claimed without source" else [READ_ROUTES, [answer]]
    review = Review(tmp_path, [[DECIDED, NEEDS]], replies)
    kept, outcome = (NEEDS, "open") if case == "claimed without source" else (answer, "confirmed")
    assert review.run()["decisions"][1] == {**kept, "follow_up": outcome}
    (question,) = review.follow_ups()[0]["context"]["open_questions"]
    assert question["question"] == "Attack path: Needed first: The attacker needs the ID of the victim's record."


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


def test_a_citation_nobody_read_discards_only_its_own_answer(tmp_path):
    """The rejection names the citation's file and line, not the finding; the other answer still counts."""
    first = [dict(OPEN, local_id="issue-1", evidence=[_cite("app.js", 1)]), OPEN]
    answered = _decision("issue-1", "refuted", _cite("server.js", 1), reason="The route is never mounted.")
    broken = _decision("issue-2", "refuted", dict(_cite("server.js", 2), line=999), reason="The ID is bound first.")
    review = Review(tmp_path, [first], [READ_ROUTES, *[[answered, broken]] * (host.MAX_CORRECTIONS + 1)])
    one, two = review.run()["decisions"]
    assert one["follow_up"] == "contradicted" and two == {**OPEN, "follow_up": "open"}


@pytest.mark.parametrize("surplus", ["twice", "not asked"])
def test_a_decision_twice_or_on_another_finding_discards_only_itself(tmp_path, surplus):
    first = [dict(OPEN, local_id="issue-1", evidence=[_cite("app.js", 1)]), OPEN]
    answered = _decision("issue-1", "refuted", _cite("server.js", 1), reason="The route is never mounted.")
    other = _decision("issue-2", "refuted", _cite("server.js", 2), reason="The ID is bound first.")
    extra = [other, dict(other, reason="Another reading.")] if surplus == "twice" else [dict(other, local_id="issue-9")]
    review = Review(tmp_path, [first], [READ_ROUTES, *[[answered, *extra]] * (host.MAX_CORRECTIONS + 1)])
    one, two = review.run()["decisions"]
    assert one["follow_up"] == "contradicted" and two == {**OPEN, "follow_up": "open"}
    assert "exactly once" in json.dumps(review.packets[-1]["rejected_result"])
    assert not review.jobs.gaps


def test_a_citation_of_a_comment_discards_only_its_own_answer(tmp_path, monkeypatch):
    monkeypatch.setitem(FILES, "guard.py", b"# the ID is bound first\nbind(user)\n")
    review = Review(tmp_path, [])
    good = _decision("issue-1", "refuted", _cite("guard.py", 2), reason="The ID is bound first.")
    bad = _decision("issue-2", "refuted", _cite("guard.py", 1), reason="The ID is bound first.")
    opened = [dict(OPEN, local_id="issue-1"), OPEN]
    ranges = [dict(repository_id=RID, path="guard.py", sha256=good["evidence"][0]["sha256"], start_line=1, end_line=2)]

    def rejected(*decisions):
        artifact = dict(schema_version=2, **review.identity, decisions=list(decisions))
        with pytest.raises(host.Rejection, match="executable implementation") as caught:
            analysis.validate_evidence_follow_up(
                review.scope, review.findings, opened, FP, artifact, ranges, {(RID, "guard.py")}
            )
        return analysis.follow_up_salvage(artifact, caught.value)

    assert rejected(good, bad)["decisions"] == [good]
    assert rejected(bad) is None  # nothing usable is left, so the job stays a reported gap


def test_source_outside_the_review_settles_nothing(tmp_path, monkeypatch):
    """The follow-up reads and cites only source the first round could read."""
    monkeypatch.setitem(FILES, "other.js", b"module.exports = guard\n")
    answer = _decision("issue-2", "refuted", _cite("other.js", 1), reason="Another component guards the route.")
    review = Review(tmp_path, [[DECIDED, OPEN]], [[answer]] * (host.MAX_CORRECTIONS + 1))
    review.component["paths"] = [row for row in review.component["paths"] if row["path"] != "other.js"]
    assert review.run()["decisions"][1] == {**OPEN, "follow_up": "open"}
    assert "outside this job's sources" in json.dumps(review.packets[-1]["rejected_result"])
    assert [gap["selector"] for gap in review.jobs.gaps] == [SELECTOR + controller.FOLLOW_UP_SUFFIX]


def _keys(packet):
    return {(row["path"], row["start_line"], row["end_line"]) for row in packet["source_slices"]}


def _outside(review, *names):
    """Move files out of the component; another analyzed component owns them."""
    review.component["paths"] = [row for row in review.component["paths"] if row["path"] not in names]
    return frozenset((RID, name) for name in FILES)


def test_the_second_round_gets_the_missing_source_of_another_component(tmp_path, monkeypatch):
    """REQ-056: the registration that decides the finding is served up front, may be cited, and more can be read."""
    monkeypatch.setitem(
        FILES, "server.js", b"const { write } = require('./app')\napp.post('/records', bindUser(), write)\n"
    )
    monkeypatch.setitem(FILES, "lib/session.js", b"module.exports = { ttl: 60 }\n")
    monkeypatch.setitem(FILES, "test/server.spec.js", b"const { write } = require('../app')\nwrite()\n")
    answer = _decision("issue-2", "refuted", _cite("server.js", 2), reason="bindUser() replaces the ID first.")
    review = Review(tmp_path, [[DECIDED, OPEN]], [[answer]])
    sources = _outside(review, "server.js", "lib/session.js", "test/server.spec.js")
    assert review.run(component_sources=sources)["decisions"][1] == {**answer, "follow_up": "contradicted"}
    first, second = review.packets
    assert "other_readable_sources" not in first["context"]
    assert second["context"]["other_readable_sources"] == [
        {"repository_id": RID, "paths": ["lib/session.js", "server.js"]}
    ]
    assert "server.js" not in {key[0] for key in _keys(first)}
    assert ("server.js", 1, 2) in _keys(second)


def test_the_second_round_stays_in_the_repositories_of_its_findings():
    other = "repo-" + "2" * 16
    sources = {(RID, "server.js"), (RID, "tests/server.js"), (other, "server.js")}
    assert analysis.follow_up_scope([{"evidence": _cite("app.js", 1)}], sources) == {(RID, "server.js")}


def _question_windows(tmp_path, files, anchor, question, allowed=None, **room):
    scope = AssessmentScope((RepositoryView(RID, tmp_path, "a" * 40, "b" * 64, files),), tmp_path / "out")
    finding = dict(local_id="f", evidence=dict(repository_id=RID, file=anchor[0], line=anchor[1]))
    allowed = frozenset((RID, name) for name in allowed or files)
    question = [dict(local_id="f", question=question)]
    found = analysis.question_preload(scope, [finding], question, [], allowed, **{"room": 60_000, **room})
    return [key[1:] for key in found]


def test_question_source_is_found_by_name_and_by_use_in_any_language(tmp_path):
    long = b"# filler\n" * 200
    files = {
        "shop/views.py": b"from .guards import owner\n\n\ndef update(id):\n    def helper():\n        pass\n    return save(id)\n",
        "shop/urls.py": long + b"from .views import update\nroute('/items', update)\n",
        "shop/guards.py": long + b"def check_owner(user):\n    return True\n",
        "shop/models.py": b"class Item:\n    owner = None\n",
        "docs/models.py": b"class Doc:\n    pass\n",
        "shop/other.py": b"update = 1\n",
    }
    windows = _question_windows(tmp_path, files, ("shop/views.py", 7), "models.py and check_owner() were not read.")
    # The model beside the handler, the named guard and the registration; no file that only shares a word.
    assert windows == [("shop/models.py", 1, 2), ("shop/guards.py", 199, 202), ("shop/urls.py", 196, 202)]
    # A name in the question grants no access, and nothing exceeds the room of the packet.
    hidden = _question_windows(
        tmp_path, files, ("shop/views.py", 7), "models.py was not read.", allowed=["shop/views.py"]
    )
    assert hidden == [] == _question_windows(tmp_path, files, ("shop/views.py", 7), "models.py", room=10)


def test_question_source_includes_the_binding_in_the_template(tmp_path):
    page = b"<p></p>\n" * 150 + b'<div [innerHTML]="caption"></div>\n'
    files = {
        "app/about.ts": b"@Component({ templateUrl: './about.html' })\nclass About {\n  show () { this.caption = trust(text) }\n}\n",
        "app/about.html": page,
    }
    windows = _question_windows(tmp_path, files, ("app/about.ts", 3), "The template binding was not read.")
    assert windows == [("app/about.html", 145, 151)]


def test_the_routes_supply_the_server_code_of_a_page_only_for_an_injection_and_within_the_review(tmp_path):
    files = {
        "web/page.ts": b"import { Api } from './api'\nitem.note = trust.bypassSecurityTrustHtml(item.note)\n",
        "web/api.ts": b"class Api { find () { return this.http.get('/api/items') } }\n",
        "server.ts": b"import { Item } from './models/item'\napp.get('/api/items', list)\n",
        "models/item.ts": b"Item.init({\n  note: {\n    set (note) { this.setDataValue('note', note) }\n  }\n})\n",
    }
    routes = {RID: [dict(method="GET", path="/api/items", handler_file="server.ts", handler_line=2)]}
    scope = AssessmentScope((RepositoryView(RID, tmp_path, "a" * 40, "b" * 64, files),), tmp_path / "out")

    def served(cwe, names=tuple(files)):
        finding = dict(local_id="f", cwe=cwe, evidence=dict(repository_id=RID, file="web/page.ts", line=2))
        question = [dict(local_id="f", question="The server code was not read.")]
        allowed = frozenset((RID, name) for name in names)
        found = analysis.question_preload(scope, [finding], question, [], allowed, room=60_000, routes=routes)
        return {key[1] for key in found}

    assert served("CWE-79") == {"models/item.ts", "server.ts"}
    assert served("CWE-862") == set()
    assert served("CWE-79", ("web/page.ts", "web/api.ts", "server.ts")) == {"server.ts"}


def _many(tmp_path, count, second):
    """A review of ``count`` findings on one handler that the first round all left open."""
    first = [dict(OPEN, local_id=f"issue-{n}") for n in range(1, count + 1)]
    review = Review(tmp_path, [first], second)
    review.findings = [
        dict(local_id=f"issue-{n}", title=f"Issue {n}", cwe="CWE-862", evidence=_cite("app.js", 2), risk="Medium")
        for n in range(1, count + 1)
    ]
    review.findings[-1]["risk"] = "Critical"
    return review


def test_many_open_findings_are_split_so_that_each_can_be_read_up_on(tmp_path):
    size = controller.FOLLOW_UP_FINDINGS
    review = _many(tmp_path, size + 2, [[], []])
    decisions = review.run()["decisions"]
    groups = [[row["local_id"] for row in packet["context"]["findings"]] for packet in review.follow_ups()]
    assert sorted(map(len, groups)) == [2, size]
    assert max(groups, key=len)[0] == f"issue-{size + 2}"
    assert [row["local_id"] for row in decisions] == [f"issue-{n}" for n in range(1, size + 3)]
    assert {row["follow_up"] for row in decisions} == {"open"}


def test_only_the_group_the_budget_left_out_is_looked_at_later(tmp_path, monkeypatch):
    size = controller.FOLLOW_UP_FINDINGS
    original, refuse = AssessmentBudget.available_usd, [True]

    def available(self):
        group, _role, _optional = getattr(self._local, "job", (None, None, False))
        return 0.0 if refuse[0] and str(group).endswith(":follow-up:2/2") else original(self)

    monkeypatch.setattr(AssessmentBudget, "available_usd", available)
    review = _many(tmp_path, size + 2, [[], []])
    part = review.run()
    assert [row["follow_up"] for row in part["decisions"]].count("not_followed_up") == 2
    assert controller._follow_up_postponed(review.jobs, SELECTOR)
    assert not controller._follow_up_postponed(review.jobs, SELECTOR[:-1])
    refuse[0] = False
    postponed = controller._DeferredReview(
        0,
        1,
        0,
        SELECTOR + controller.FOLLOW_UP_SUFFIX,
        "API",
        lambda view: review.run(first=part),
        follow_up=True,
    )
    result = SimpleNamespace(deferred=(postponed,), evidence_parts=(part,), review=dict(part))
    controller._retry_deferred_reviews(review.jobs, [result], lambda event: None)
    assert {row["follow_up"] for row in result.review["decisions"]} == {"open"}
    first, second = ({row["local_id"] for row in packet["context"]["findings"]} for packet in review.follow_ups())
    assert len(first) == size and len(second) == 2 and not first & second
    assert not review.jobs.gaps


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
    """A new abuse-case finding the review refutes is kept as contradicted; its step shows the reason."""
    _sidecars(tmp_path)
    decision = dict(verdict=verdict, reason="The template escapes the value.", evidence=[], follow_up=outcome)
    count, _ = mod.promote(tmp_path, review_injection=lambda threat: decision)
    merged = json.loads((tmp_path / ".threats-merged.json").read_text())
    counts = merged["evidence_follow_up"]
    assert counts[outcome] == 1 and sum(counts.values()) == 1
    assert count == 1
    assert ("evidence_review_contradicted" in merged["threats"][-1]) == (verdict == "refuted")
    step = json.loads((tmp_path / ".abuse-case-verdicts.json").read_text())["verdicts"][0]["step_verdicts"][0]
    assert step["reason"] == decision["reason"]


REFUTED = dict(verdict="refuted", reason="The query binds the value.", evidence=[])


def _sql_case(tmp_path, *threats, indication=False):
    """A case with a SQL injection step beside the given findings; ``indication`` makes it an unproven business case."""
    _sidecars(tmp_path)
    matches, verdicts, merged = (
        json.loads((tmp_path / name).read_text())
        for name in (".abuse-case-matches.json", ".abuse-case-verdicts.json", ".threats-merged.json")
    )
    match, verdict = matches["matches"][0], verdicts["verdicts"][0]
    match["case"]["chain"][0]["finding"]["cwe"] = "CWE-89"
    if indication:
        match["kind"] = "descriptive"
        match["case"].update(title="Order search", finding=dict(cwe="CWE-89"))
        match["step_matches"][0]["match_basis"] = "none"
        verdict["chain_verdict"] = verdict["step_verdicts"][0]["verdict"] = "inconclusive"
    merged["threats"] += threats
    for name, value in (
        (".abuse-case-matches.json", matches),
        (".abuse-case-verdicts.json", verdicts),
        (".threats-merged.json", merged),
    ):
        (tmp_path / name).write_text(json.dumps(value))
    return merged["threats"]


def test_a_contradicted_sql_injection_of_a_case_reaches_the_report_without_counting(tmp_path):
    _sql_case(tmp_path)
    assert mod.promote(tmp_path, review_injection=lambda threat: REFUTED)[0] == 1
    merged = json.loads((tmp_path / ".threats-merged.json").read_text())
    added = merged["threats"][-1]
    assert added["cwe"] == "CWE-89" and added["evidence_review_contradicted"]["reason"] == REFUTED["reason"]
    assert not counts_toward_assessment(added) and "cvss_v4" not in added
    step = json.loads((tmp_path / ".abuse-case-verdicts.json").read_text())["verdicts"][0]["step_verdicts"][0]
    assert step["verdict"] == "refuted" and step["matched_finding_id"] == added["t_id"]
    # A second promotion adds nothing.
    assert mod.promote(tmp_path, review_injection=lambda threat: REFUTED)[0] == 0


@pytest.mark.parametrize("grouped", [False, True])
def test_a_contradicted_case_injection_is_not_added_beside_a_finding_of_the_same_weakness(tmp_path, grouped):
    place = dict(file="src/template.ts", line=17)
    other = dict(t_id="T-002", title="SQL injection", cwe="CWE-89", scenario="Another wording.", evidence=place)
    if grouped:
        other.update(evidence=dict(file="src/other.ts", line=3), instances=[place])
    before = _sql_case(tmp_path, other)
    assert mod.promote(tmp_path, review_injection=lambda threat: REFUTED)[0] == 0
    assert json.loads((tmp_path / ".threats-merged.json").read_text())["threats"] == before


def test_a_contradicted_case_injection_beside_another_weakness_is_added(tmp_path):
    other = dict(t_id="T-002", title="No login", cwe="CWE-306", evidence=dict(file="src/template.ts", line=17))
    _sql_case(tmp_path, other)
    assert mod.promote(tmp_path, review_injection=lambda threat: REFUTED)[0] == 1


def test_an_unproven_case_indication_the_review_refutes_is_not_added(tmp_path):
    before = _sql_case(tmp_path, indication=True)
    asked = []
    assert mod.promote(tmp_path, review_injection=lambda threat: asked.append(threat) or REFUTED)[0] == 0
    assert len(asked) == 1
    assert json.loads((tmp_path / ".threats-merged.json").read_text())["threats"] == before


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
        assert (line in compose._render_threat_register(ctx, None, {"heading": "## 8. Findings Register"})) is shown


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
    assert f"### Dismissed by the code check ({len(contradicted)})" in report and f"**Reason:** {NAMED}" in report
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
