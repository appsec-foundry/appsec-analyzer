"""Combined-assessment abuse-case verification and architect review run as scoped, validated jobs."""

import contextlib
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

import analyzers.architect_review_runtime as runtime
import pytest
import yaml
from jsonschema import Draft202012Validator
from orchestrator import assessment_review as review
from orchestrator.assessment_workspace import Namespaces
from runtime.assessment_host import ExchangeError
from runtime.multi_repo_scope import AssessmentScope, RepositoryView

from tests.test_architect_review import finding, merged
from tests.test_architect_review_runtime import answer, model_for

ROOT = Path(__file__).resolve().parents[1]
EDGE, SERVICE = "repo-" + "a" * 16, "repo-" + "b" * 16
SINK = "    return eval(request.args['expr'])"
EDGE_APP = "\n".join([f"# line {n}" for n in range(1, 17)] + [SINK, "# end"]) + "\n"


def _repository(rid, files):
    """A repository whose files a test may still change, served like an admitted one."""
    repo = SimpleNamespace(repository_id=rid, files=files)
    repo.served_lines = lambda path: RepositoryView(rid, ROOT, "", "", repo.files).served_lines(path)
    return repo


class Scope:
    """The admitted-scope surface the review stages use."""

    read = AssessmentScope.read

    def __init__(self, files):
        self.repositories = [_repository(rid, rows) for rid, rows in files.items()]
        labels = {EDGE: "edge", SERVICE: "service"}
        self.rows = [{"repository_id": rid, "label": labels[rid]} for rid in files]

    def inventory(self):
        return {"repositories": self.rows, "scope_sha256": "f" * 64}

    @contextlib.contextmanager
    def scanner_snapshot(self, repository_id):
        repo = next(r for r in self.repositories if r.repository_id == repository_id)
        with tempfile.TemporaryDirectory() as root:
            for path, data in repo.files.items():
                target = Path(root, path)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
            yield Path(root)


class Jobs:
    """Contract-checking job runner: validates the artifact, then the caller's source rules."""

    def __init__(self, respond):
        self.respond = respond
        self.calls = []

    def execute(
        self, *, role, selector, instructions, context, schema, allowed_sources, validate, on_failure=None, preload=()
    ):
        self.calls.append(
            {"role": role, "selector": selector, "allowed": allowed_sources, "context": context, "preload": preload}
        )
        artifact, ranges = self.respond(role, context)
        if not Draft202012Validator(schema).is_valid(artifact):
            raise ExchangeError("Assessment job artifact violates its output contract")
        validate(artifact, ranges)
        return artifact


def served(rid, path, start, end, text=""):
    return {
        "repository_id": rid,
        "path": path,
        "start_line": start,
        "end_line": end,
        "sha256": hashlib.sha256(text.encode()).hexdigest(),
    }


def instructions(role, adaptation):
    return f"{role}: {adaptation}"


def serially(jobs, items, work):
    """The controller's pool contract, one item after another."""
    return [work(position, item, jobs) for position, item in enumerate(items, 1)]


# --------------------------------------------------------------------------- abuse cases

CASE = "AC-T-901"


def _matches(workspace: Path) -> None:
    step = {
        "step": 1,
        "label": "Expression input reaches evaluation",
        "grants": "code_execution",
        "description": "Attacker input reaches an evaluation sink.",
        "probe": {"sink_patterns": ["eval\\("]},
        "finding": {
            "title": "Untrusted expression reaches dynamic evaluation",
            "cwe": "CWE-95",
            "stride": "Elevation of Privilege",
            "severity": "High",
            "mitigation_title": "Remove dynamic expression evaluation",
            "remediation": "Parse expressions with a fixed grammar instead of evaluating them.",
        },
    }
    match = {
        "abuse_case_id": CASE,
        "title": "Expression evaluation leads to code execution",
        "structural_verdict": "candidate",
        "case": {
            "id": CASE,
            "source": "library",
            "attacker": {"actor_id": "external-user", "initial_access": "unauthenticated"},
            "goal": "Execute code on the server",
            "chain": [step],
        },
        "step_matches": [
            {
                "step": 1,
                "label": step["label"],
                "grants": step["grants"],
                "matched": False,
                "matched_finding_id": None,
                "match_basis": "source_probe",
                "evidence": {"file": "edge/app.py", "line": 17, "excerpt": SINK.strip()},
            }
        ],
        "matched_finding_ids": [],
    }
    (workspace / ".abuse-case-matches.json").write_text(json.dumps({"schema_version": 1, "matches": [match]}))


@pytest.fixture
def abuse(tmp_path):
    scope = Scope({EDGE: {"app.py": EDGE_APP.encode()}, SERVICE: {"main.py": b"print('ok')\n"}})
    root, workspace = tmp_path / "root", tmp_path / "workspace"
    (root / "edge").mkdir(parents=True)
    (root / "edge/app.py").write_text(EDGE_APP)
    (root / "service").mkdir()
    (root / "service/main.py").write_text("print('ok')\n")
    workspace.mkdir()
    cfg = {"repo_root": str(root), "output_dir": str(workspace), "mode": "full", "assessment_depth": "standard"}
    (workspace / ".skill-config.json").write_text(json.dumps(cfg))
    (workspace / ".threats-merged.json").write_text(
        json.dumps(
            {
                "version": 1,
                "generated_at": "2026-10-10T00:00:00Z",
                "threats": [{"t_id": "T-001", "title": "Existing finding"}],
            }
        )
    )
    sources = [{"label": "edge", "head": "0" * 40, "dirty": False}]
    (workspace / "threat-model.yaml").write_text(yaml.safe_dump({"meta": {"source_repositories": sources}}))
    return SimpleNamespace(scope=scope, names=Namespaces(scope), root=root, workspace=workspace, cfg=cfg, calls=[])


def _run_script(ctx, candidates=(CASE,)):
    """Real deterministic Stage-1d scripts; the matcher and model build are replaced by fixtures."""
    real = {
        "contexts/build_abuse_case_contexts.py",
        "validators/verify_abuse_cases.py",
        "model/promote_verified_abuse_cases.py",
        "validators/abuse_case_gate.py",
    }

    def run(name, args, acceptable=(0,)):
        ctx.calls.append((name, args[0]))
        if name == "model/match_abuse_cases.py" and args[0] == "match":
            _matches(ctx.workspace)
        elif name == "model/match_abuse_cases.py" and args[0] == "list-candidates":
            return subprocess.CompletedProcess(args, 0, "\n".join(candidates) + "\n", "")
        elif name == "model/build_threat_model_yaml.py":
            (ctx.workspace / "threat-model.yaml").write_text(yaml.safe_dump({"meta": {}, "threats": []}))
        elif name in real or (name == "model/match_abuse_cases.py" and args[0] == "finalize"):
            done = subprocess.run([sys.executable, str(ROOT / "scripts" / name), *args], text=True, capture_output=True)
            assert done.returncode in acceptable, done.stderr
            return done
        return subprocess.CompletedProcess(args, 0, "", "")

    return run


def _verifier(evidence_line=17, read=(10, 20)):
    def respond(role, context):
        assert role == "abuse_case_verifier"
        verdict = {
            "abuse_case_id": CASE,
            "step_verdicts": [
                {
                    "step": 1,
                    "verdict": "confirmed",
                    "state": "decided",
                    "matched_finding_id": None,
                    "reason": "the expression parameter reaches eval without validation",
                    "evidence": {
                        "repository_id": EDGE,
                        "file": "app.py",
                        "line": evidence_line,
                        "excerpt": SINK.strip(),
                    },
                    "controls_found": [],
                    "action": "Send an expression to evaluate",
                    "from": "Attacker",
                    "to": "Edge service",
                }
            ],
        }
        return verdict, [served(EDGE, "app.py", *read, EDGE_APP)]

    return respond


def _abuse(ctx, jobs, **kwargs):
    return review.run_abuse_cases(
        ctx.scope,
        jobs,
        ctx.names,
        ctx.workspace,
        ctx.root,
        {**ctx.cfg, **kwargs.pop("cfg", {})},
        instructions=instructions,
        run_script=kwargs.pop("run_script", None) or _run_script(ctx),
        rebuild=lambda: ctx.calls.append(("rebuild", "")),
        progress=lambda text: None,
        concurrently=kwargs.pop("concurrently", serially),
    )


def test_a_verified_case_is_promoted_with_its_namespaced_evidence_and_the_gate_passes(abuse):
    jobs = Jobs(_verifier())
    receipts = _abuse(abuse, jobs)

    assert jobs.calls[0]["allowed"] == frozenset({(EDGE, "app.py")})
    assert {"repository_id": EDGE, "path": "app.py", "workspace_path": "edge/app.py"} in jobs.calls[0]["context"][
        "sources"
    ]
    verdict = json.loads((abuse.workspace / f".abuse-case-verdict-{CASE}.json").read_text())
    assert verdict["step_verdicts"][0]["evidence"] == {"file": "edge/app.py", "line": 17, "excerpt": SINK.strip()}
    promoted = json.loads((abuse.workspace / ".threats-merged.json").read_text())["threats"][-1]
    assert promoted["abuse_case_id"] == CASE
    assert promoted["evidence_check"] == "verified"
    names = [name for name, _ in abuse.calls]
    order = [
        "model/promote_verified_abuse_cases.py",
        # A confirmed step changes a finding's evidence, which the weakness register is derived from.
        "model/merge_threats.py",
        "rebuild",
        "model/triage_compute_ranking.py",
        "renderers/render_abuse_cases.py",
        "validators/abuse_case_gate.py",
    ]
    assert [names.index(name) for name in order] == sorted(names.index(name) for name in order)
    assert ("model/merge_threats.py", "refresh-weaknesses") in abuse.calls
    # The controller's own build is the rebuild; a second builder here dropped its meta (RB-6).
    assert "model/build_threat_model_yaml.py" not in names and names.count("rebuild") == 1
    model = yaml.safe_load((abuse.workspace / "threat-model.yaml").read_text())
    assert model["meta"]["source_repositories"][0]["label"] == "edge"
    assert "Canonical abuse-case analysis persisted" in receipts


def test_each_verified_case_is_reported_with_its_title_and_position(abuse):
    shown = []
    review.run_abuse_cases(
        abuse.scope,
        Jobs(_verifier()),
        abuse.names,
        abuse.workspace,
        abuse.root,
        abuse.cfg,
        instructions=instructions,
        run_script=_run_script(abuse),
        rebuild=lambda: None,
        progress=shown.append,
        concurrently=serially,
    )
    assert f"Verifying abuse case: {CASE} — Expression evaluation leads to code execution (1/1)" in shown
    # The concurrent cases are listed once, before the first one starts.
    listed = f"Abuse cases to verify · Technical\n{CASE}  Expression evaluation leads to code execution"
    assert listed in shown
    assert shown.index(listed) < shown.index(
        f"Verifying abuse case: {CASE} — Expression evaluation leads to code execution (1/1)"
    )
    # The numbered steps count the checked cases; no second count as a phase result.
    assert not any(text.startswith("Phase result: Abuse cases") for text in shown)
    assert any(text.startswith("Review coverage: abuse-case verification:") for text in shown)


def test_abuse_cases_are_verified_on_the_controllers_pool(abuse):
    """The candidates are independent, so they share the bounded pool instead of running one by one."""
    pooled = []

    def pool(jobs, items, work):
        pooled.append(list(items))
        return serially(jobs, items, work)

    jobs = Jobs(_verifier())
    _abuse(abuse, jobs, concurrently=pool)
    assert pooled == [[CASE]] and [call["selector"] for call in jobs.calls] == [f"abuse:{CASE}"]


def test_abuse_coverage_distinguishes_checked_partial_and_missing_results(tmp_path):
    cases = [
        {"id": "AC-B-001", "chain_verdict": "inconclusive", "verification_complete": True},
        {"id": "AC-B-002", "verification_complete": False, "steps": [{"unverified": False}, {"unverified": True}]},
        {"id": "AC-B-003", "verification_complete": False, "steps": [{"unverified": True}]},
    ]
    (tmp_path / "threat-model.yaml").write_text(yaml.safe_dump({"abuse_case_analysis": {"cases": cases}}))
    coverage = review._abuse_coverage(tmp_path, [f"AC-B-{n:03d}" for n in range(1, 5)])
    assert (coverage.checked, coverage.partial, coverage.unchecked) == (1, 1, 2)
    assert coverage.detail() == ("abuse-case verification: 1 checked, 1 partial, 2 unchecked")


def _grouped_matches(tmp_path):
    matches = [
        {"abuse_case_id": "AC-T-001", "title": "Read foreign data", "source": "mandatory", "origin": "library"},
        {"abuse_case_id": "AC-B-002", "title": "Pay less", "source": "descriptive", "origin": "library"},
        {"abuse_case_id": "AC-B-003", "title": "Skip a step", "source": "descriptive", "origin": "library"},
        {"abuse_case_id": "MODEL-AC-001", "title": "Redeem twice", "source": "descriptive", "origin": "derived"},
        # The origin decides before what a case checks: a team's technical case is one of its own cases.
        {"abuse_case_id": "ORG-AC-001", "title": "Approve alone", "source": "descriptive", "origin": "org"},
        {"abuse_case_id": "REPO-AC-001", "title": "Refund\nmore", "source": "mandatory", "origin": "explicit"},
        {"abuse_case_id": "REPO-AC-002", "source": "mandatory", "origin": "repo"},
    ]
    (tmp_path / ".abuse-case-matches.json").write_text(json.dumps({"matches": matches}))
    return [match["abuse_case_id"] for match in matches]


def test_cases_to_verify_are_listed_per_group_with_aligned_titles(tmp_path):
    candidates = [case for case in _grouped_matches(tmp_path) if case != "AC-B-003"]
    assert review._listed_cases(tmp_path, candidates) == [
        "Abuse cases to verify · Technical\nAC-T-001      Read foreign data",
        "Abuse cases to verify · Business\nAC-B-002      Pay less\nMODEL-AC-001  Redeem twice (model-derived)",
        "Abuse cases to verify · Custom\n"
        "ORG-AC-001    Approve alone (organization)\n"
        "REPO-AC-001   Refund more\n"
        "REPO-AC-002",
    ]


def test_a_group_without_a_case_is_not_listed(tmp_path):
    _grouped_matches(tmp_path)
    assert review._listed_cases(tmp_path, ["AC-T-001"]) == [
        "Abuse cases to verify · Technical\nAC-T-001  Read foreign data"
    ]


def test_each_group_states_its_own_verdicts_and_the_cases_left_out(tmp_path):
    _grouped_matches(tmp_path)
    cases = [
        {"id": "AC-T-001", "chain_verdict": "fully_viable"},
        {"id": "AC-B-002", "chain_verdict": "mitigated"},
        {"id": "MODEL-AC-001", "chain_verdict": "mitigated"},
        {"id": "ORG-AC-001", "chain_verdict": "mitigated"},
        {"id": "REPO-AC-001", "chain_verdict": "inconclusive"},
    ]
    left_out = [{"id": "AC-B-003", "reason": "exceeds the limit of 3 business abuse cases at standard depth"}]
    analysis = {"cases": cases, "not_performed": left_out}
    (tmp_path / "threat-model.yaml").write_text(yaml.safe_dump({"abuse_case_analysis": analysis}))
    assert review._group_results(tmp_path) == [
        "Abuse case result · Technical: 1 confirmed",
        "Abuse case result · Business: 2 mitigated · 1 not checked (limit)",
        "Abuse case result · Custom: 1 unresolved · 1 mitigated",
    ]


def test_a_group_without_a_verdict_states_no_result(tmp_path):
    _grouped_matches(tmp_path)
    cases = [{"id": "AC-T-001", "chain_verdict": "fully_viable"}]
    (tmp_path / "threat-model.yaml").write_text(yaml.safe_dump({"abuse_case_analysis": {"cases": cases}}))
    assert review._group_results(tmp_path) == ["Abuse case result · Technical: 1 confirmed"]


def test_abuse_result_states_the_verdicts_the_phase_line_carries(tmp_path):
    cases = [{"id": "AC-B-001", "chain_verdict": "fully_viable"}, {"id": "AC-B-002", "chain_verdict": "inconclusive"}]
    (tmp_path / "threat-model.yaml").write_text(yaml.safe_dump({"abuse_case_analysis": {"cases": cases}}))
    assert review._abuse_result(tmp_path) == "1 confirmed · 1 unresolved"
    (tmp_path / "threat-model.yaml").write_text(yaml.safe_dump({"meta": {}}))
    assert review._abuse_result(tmp_path) == ""


@pytest.mark.parametrize("read", [(1, 5), (17, 17)], ids=["unread-line", "read-line"])
def test_a_verdict_must_cite_a_line_its_job_read(abuse, read):
    jobs = Jobs(_verifier(read=read))
    if read == (1, 5):
        with pytest.raises(ExchangeError, match="not retrieved"):
            _abuse(abuse, jobs)
        assert not (abuse.workspace / f".abuse-case-verdict-{CASE}.json").exists()
    else:
        _abuse(abuse, jobs)
        assert (abuse.workspace / f".abuse-case-verdict-{CASE}.json").is_file()


def test_a_verdict_reading_another_repository_is_rejected(abuse):
    def respond(role, context):
        verdict, _ = _verifier()(role, context)
        return verdict, [served(EDGE, "app.py", 10, 20), served(SERVICE, "main.py", 1, 1)]

    with pytest.raises(ExchangeError, match="outside its authorization"):
        _abuse(abuse, Jobs(respond))


def test_more_candidates_than_the_fan_out_bound_stop_before_any_job(abuse):
    jobs = Jobs(_verifier())
    many = [f"AC-T-{n:03d}" for n in range(1, review.MAX_CANDIDATES + 2)]
    with pytest.raises(review.AssessmentReviewError, match="maximum is 64"):
        _abuse(abuse, jobs, run_script=_run_script(abuse, many))
    assert jobs.calls == []


def test_thorough_depth_derives_cases_once_without_source_access(abuse):
    verifier = _verifier()

    def respond(role, context):
        if role == "abuse_case_deriver":
            return {
                "cases": [
                    {
                        "title": "Refund an order twice",
                        "check": "Check whether an order can be refunded twice.",
                        "path_patterns": ["**/refund*"],
                    }
                ]
            }, []
        return verifier(role, context)

    jobs = Jobs(respond)
    receipts = _abuse(abuse, jobs, cfg={"assessment_depth": "thorough"})

    assert jobs.calls[0]["role"] == "abuse_case_deriver" and jobs.calls[0]["allowed"] == frozenset()
    record = json.loads((abuse.workspace / ".abuse-case-derivation.json").read_text())
    assert record["admitted"] == ["MODEL-AC-001"]
    assert receipts[0].startswith("derived business cases admitted: 1")


def test_disabled_verification_runs_nothing(abuse):
    def forbidden(*args, **kwargs):
        raise AssertionError("no Stage-1d script runs when verification is disabled")

    receipts = _abuse(abuse, Jobs(_verifier()), cfg={"skip_abuse_case_verification": True}, run_script=forbidden)
    assert receipts == ["Abuse verification disabled"]


def test_case_context_preloads_current_sources_without_expanding_read_authority(abuse):
    jobs = Jobs(_verifier())
    _abuse(abuse, jobs)
    call = next(call for call in jobs.calls if call["role"] == "abuse_case_verifier")
    assert call["preload"]
    assert all((rid, path) in call["allowed"] for rid, path, start, end in call["preload"])
    assert (SERVICE, "main.py") not in call["allowed"]


def test_case_support_resolves_the_actual_handler_registration_and_guard():
    scope = Scope(
        {
            EDGE: {
                "server.ts": b"import { list } from './routes/items'\nimport { authorized } from './guards'\nconst app = express()\napp.get('/items/:id', authorized, list)\n",
                "routes/items.ts": b"export function list(req, res) { return res.json(req.params.id) }\n",
                "guards.ts": b"export function authorized(req, res, next) { if (!req.user) return res.sendStatus(401); next() }\n",
            },
            SERVICE: {"private.ts": b"export const unrelated = true\n"},
        }
    )
    key = (EDGE, "routes/items.ts", 1)
    support = review._case_source_support(scope, [{"repository_id": key[0], "file": key[1], "line": key[2]}])
    assert any(row[:2] == [EDGE, "server.ts"] for row in support[key]["related"])
    assert any(row[:2] == [EDGE, "guards.ts"] for row in support[key]["middleware"])
    assert all(row[0] == EDGE for row in support[key]["middleware"])


def test_finding_review_cannot_cite_a_line_outside_the_served_ranges():
    artifact = {
        "step_verdicts": [
            {
                "evidence": None,
                "finding_review": {
                    "evidence": [{"repository_id": EDGE, "file": "app.py", "line": 90}],
                },
            }
        ]
    }
    with pytest.raises(ExchangeError, match="not retrieved"):
        review._validate_retrieved(artifact, [served(EDGE, "app.py", 1, 10)], frozenset({(EDGE, "app.py")}))


def test_case_cannot_close_an_open_claim_with_only_its_original_anchor(abuse):
    from contexts.build_abuse_case_contexts import write_candidate

    _matches(abuse.workspace)
    path = abuse.workspace / ".abuse-case-matches.json"
    matches = json.loads(path.read_text())
    matches["matches"][0]["step_matches"][0]["matched_finding_id"] = "T-001"
    path.write_text(json.dumps(matches))
    (abuse.workspace / ".threats-merged.json").write_text(
        json.dumps(
            {
                "threats": [
                    {
                        "t_id": "T-001",
                        "title": "Untrusted expression evaluation",
                        "cwe": "CWE-95",
                        "evidence": {"file": "edge/app.py", "line": 17},
                        "evidence_check": "ambiguous",
                        "evidence_review_unproven": {"reason": "The upstream authorization is unknown."},
                    }
                ]
            }
        )
    )
    write_candidate(abuse.workspace, CASE, repo_root=abuse.root)

    def respond(role, context):
        artifact, ranges = _verifier()(role, context)
        step = artifact["step_verdicts"][0]
        step["matched_finding_id"] = "T-001"
        step["finding_review"] = {
            "finding_id": "T-001",
            "verdict": "verified",
            "reason": "The sink exists.",
            "condition_resolution": "Authorization is said to be settled without reading its implementation.",
            "evidence": [step["evidence"]],
        }
        return artifact, ranges

    with pytest.raises(ExchangeError, match="supporting source"):
        review._verify_candidate(
            abuse.scope, Jobs(respond), abuse.names, abuse.workspace, CASE, instructions=instructions
        )


@pytest.mark.parametrize(
    "label_path",
    [(SERVICE, "docs/security/abuse-cases/refunds.yaml"), (SERVICE, ".appsec/abuse-cases/refunds.yml")],
)
def test_repository_case_files_are_rejected_rather_than_misattributed(abuse, label_path):
    rid, path = label_path
    abuse.scope.repositories[1].files[path] = b"cases: []\n"
    with pytest.raises(review.AssessmentReviewError, match=f"service:{path}"):
        _abuse(abuse, Jobs(_verifier()))


@pytest.mark.parametrize("path", ["docs/security/abuse-cases/refunds.yaml", ".appsec/abuse-cases/refunds.yml"])
def test_a_sole_repository_keeps_its_case_files_as_a_single_scan_does(path):
    """Its files sit at the combined root itself, so the resolver attributes them correctly."""
    sole = Scope({SERVICE: {path: b"cases: []\n"}})
    review.reject_repository_case_files(sole, Namespaces(sole), {})
    review.reject_repository_case_files(sole, Namespaces(sole), {"abuse_case_files": [path]})
    pair = Scope({EDGE: {"app.py": b"x\n"}, SERVICE: {path: b"cases: []\n"}})
    with pytest.raises(review.AssessmentReviewError, match="per-scan"):
        review.reject_repository_case_files(pair, Namespaces(pair), {"abuse_case_files": [path]})
    with pytest.raises(review.AssessmentReviewError, match=f"service:{path}"):
        review.reject_repository_case_files(pair, Namespaces(pair), {})


def test_a_repository_labelled_docs_cannot_inject_combined_root_cases():
    scope = Scope({EDGE: {"security/abuse-cases/x.yaml": b""}, SERVICE: {"security/abuse-cases/notes.md": b""}})
    scope.rows[0]["label"] = "docs"
    with pytest.raises(review.AssessmentReviewError, match="docs:security/abuse-cases/x.yaml"):
        review.reject_repository_case_files(scope, Namespaces(scope), {})
    # The same file under any other label is neither loaded nor rejected.
    other = Scope({SERVICE: {"security/abuse-cases/x.yaml": b""}})
    review.reject_repository_case_files(other, Namespaces(other), {})


# --------------------------------------------------------------------------- architect review


@pytest.fixture
def architect(tmp_path):
    scope = Scope({EDGE: {"routes/orders.py": b"x\n"}, SERVICE: {"lib/records.rs": b"y\n"}})
    cfg = {"run_id": "combined-run", "architect_review": True, "architect_model": "sonnet", "mode": "full"}
    source = merged(finding("T-001", "gateway", "edge/routes/orders.py"))
    components = {
        "schema_version": 1,
        "components": [
            {"id": "gateway", "name": "Gateway [edge]", "paths": ["edge/routes/orders.py"]},
            {"id": "records", "name": "Records [service]", "paths": ["service/lib/records.rs"]},
        ],
    }
    for name, value in (
        (".skill-config.json", cfg),
        (".threats-merged.json", source),
        (".components.json", components),
    ):
        (tmp_path / name).write_text(json.dumps(value))
    return SimpleNamespace(scope=scope, names=Namespaces(scope), workspace=tmp_path, cfg=cfg, source=source)


def _reviewer(reads):
    def respond(role, context):
        assert role == "architect_reviewer"
        proposals = {packet["packet_id"]: answer(packet) for packet in context["packets"]}
        return {"schema_version": 1, "job_id": context["job_id"], "proposals": proposals}, reads

    return respond


def _architect(ctx, jobs, scripts=None, progress=lambda text: None):
    return review.run_architect_review(
        ctx.scope,
        jobs,
        ctx.names,
        ctx.workspace,
        ctx.cfg,
        instructions=instructions,
        run_script=lambda name, args, **kw: (scripts if scripts is not None else []).append(name),
        progress=progress,
    )


def test_an_architect_correction_is_applied_and_preserved_downstream(architect):
    jobs = Jobs(_reviewer([served(EDGE, "routes/orders.py", 1, 1)]))
    scripts = []
    shown = []
    receipts = _architect(architect, jobs, scripts, progress=shown.append)
    assert "Review coverage: architect review: 1 reviewed (0 unresolved), 0 unreviewed" in shown

    assert [call["allowed"] for call in jobs.calls] == [frozenset({(EDGE, "routes/orders.py")})]
    assert receipts[0].startswith("architect review")
    assert scripts == ["validators/validate_intermediate.py"]
    snapshot = json.loads((architect.workspace / ".threats-merged.json").read_text())
    assert snapshot["threats"][0]["risk"] == "High"
    assert architect.source["threats"][0]["risk"] == "Medium"
    saved = runtime.load_review(architect.workspace)
    model = runtime.project_model(architect.workspace, model_for(snapshot), snapshot)
    assert runtime.verify_model(architect.workspace, model) == saved
    # A repeated call replays the completed transaction without another job.
    _architect(architect, jobs)
    assert len(jobs.calls) == 1


def test_missing_architect_proposals_are_reported_as_unreviewed(architect):
    jobs = Jobs(lambda role, context: ({"schema_version": 1, "job_id": context["job_id"], "proposals": {}}, []))
    shown = []
    _architect(architect, jobs, progress=shown.append)
    assert "Review coverage: architect review: 0 reviewed (0 unresolved), 1 unreviewed" in shown


def test_a_promoted_abuse_finding_is_reviewed_before_rebuild_and_ranking(abuse):
    from tests.test_architect_review_runtime import review as initial_review

    abuse.cfg.update(architect_review=True, run_id="promoted-case-review", architect_model="sonnet")
    workspace = abuse.workspace
    (workspace / ".skill-config.json").write_text(json.dumps(abuse.cfg))
    (workspace / ".stride-analyst-context.json").write_text("{}")
    (workspace / ".threats-merged.json").write_text(json.dumps(merged(finding(filename="edge/app.py"))))
    (workspace / ".components.json").write_text(
        json.dumps(
            {
                "components": [
                    {"id": "gateway", "name": "Gateway", "paths": ["edge/app.py"]},
                ]
            }
        )
    )
    initial = initial_review(workspace, abuse.cfg)
    model = yaml.safe_load((workspace / "threat-model.yaml").read_text())
    model["components"] = [{"id": "gateway", "name": "Gateway", "paths": ["edge/app.py"]}]
    (workspace / "threat-model.yaml").write_text(yaml.safe_dump(model))
    order = []

    def respond(role, context):
        order.append(role)
        if role == "abuse_case_verifier":
            return _verifier()(role, context)
        assert role == "architect_reviewer"
        packets = context["packets"]
        assert [row["finding"]["t_id"] for packet in packets for row in packet["findings"]] == ["T-002"]
        proposals = {}
        for packet in packets:
            proposal = answer(packet)
            for row in proposal["decisions"]:
                row.update(assessment="unchanged")
                row.pop("rating")
                row["fix"]["operation"] = "add"
                row["fix"]["value"].update(
                    title="Replace expression evaluation with a fixed grammar",
                    steps=[
                        "Parse expressions using the fixed grammar.",
                        "Reject unsupported operations before evaluation.",
                    ],
                    verification="Code-bearing expressions are rejected; supported arithmetic still succeeds.",
                )
            proposals[packet["packet_id"]] = proposal
        return {"schema_version": 1, "job_id": context["job_id"], "proposals": proposals}, []

    real = _run_script(abuse)

    def run(name, args, **kw):
        order.append(name)
        return real(name, args, **kw)

    _abuse(abuse, Jobs(respond), run_script=run)
    current = json.loads((workspace / ".threats-merged.json").read_text())
    assert current["threats"][0] == initial["snapshot"]["threats"][0]
    assert current["threats"][1]["remediation"]["steps"][0].startswith("Parse expressions")
    model = runtime.project_model(workspace, model_for(current), current)
    assert runtime.verify_model(workspace, model)
    expected = ["model/promote_verified_abuse_cases.py", "architect_reviewer", "model/triage_compute_ranking.py"]
    assert [order.index(name) for name in expected] == sorted(order.index(name) for name in expected)
    assert runtime.review_coverage(runtime.load_review(workspace))["reviewed"] == 2


def test_a_reviewer_reading_another_components_file_is_rejected(architect):
    jobs = Jobs(_reviewer([served(SERVICE, "lib/records.rs", 1, 1)]))
    with pytest.raises(ExchangeError, match="outside its component"):
        _architect(architect, jobs)
    assert not (architect.workspace / ".dispatch-context/architect/gateway.proposals.json").exists()


def test_disabled_architect_review_dispatches_nothing(architect):
    jobs = Jobs(_reviewer([]))
    architect.cfg["architect_review"] = False
    assert _architect(architect, jobs) == ["Architect review disabled"]
    assert jobs.calls == []
    assert not (architect.workspace / ".architect-review.json").exists()


@pytest.mark.parametrize("given", ["release/cases.yaml", "ABSOLUTE"])
def test_a_sole_repository_per_scan_case_file_is_read_below_the_assessment_root(tmp_path, given):
    """The matcher reads below the controller's copy, so the path becomes repository-relative."""
    checkout = tmp_path / "service"
    sole = Scope({SERVICE: {"release/cases.yaml": b"cases: []\n"}})
    sole.repositories[0].root = checkout
    raw = str(checkout / "release/cases.yaml") if given == "ABSOLUTE" else given
    assert review.scan_case_files(sole, Namespaces(sole), [raw]) == ["release/cases.yaml"]


@pytest.mark.parametrize("raw", ["../outside.yaml", "release/missing.yaml", "/etc/cases.yaml"])
def test_a_per_scan_case_file_outside_the_admitted_repository_is_refused(tmp_path, raw):
    sole = Scope({SERVICE: {"release/cases.yaml": b"cases: []\n"}})
    sole.repositories[0].root = tmp_path / "service"
    with pytest.raises(review.AssessmentReviewError, match="outside the selected repository|not an admitted file"):
        review.scan_case_files(sole, Namespaces(sole), [raw])


TEAM_CASES = """schema_version: 2
abuse_cases:
- id: REPO-AC-901
  kind: descriptive
  title: Customer refunds an order twice
  check: Check whether a customer can receive a refund for the same order more than once.
  scope_qualifier:
    path_patterns: ['*export*']
"""


@pytest.mark.parametrize("depth", ["standard", "quick"])
@pytest.mark.parametrize(
    "case_path", ["release/cases.yaml", "docs/security/abuse-cases/cases.yaml", ".appsec/abuse-cases/cases.yaml"]
)
def test_a_sole_repository_selects_shipped_business_and_per_scan_cases_with_the_real_matcher(
    tmp_path, depth, case_path
):
    """The controller's own matcher call: shipped business cases and the run's case file become candidates."""
    files = {
        "routes/export.js": b"module.exports = (req, res) => res.json(store.all(req.query.account))\n",
        case_path: TEAM_CASES.encode(),
    }
    scope = Scope({SERVICE: files})
    scope.repositories[0].root = tmp_path / "checkout"
    names = Namespaces(scope)
    root, workspace = tmp_path / "root", tmp_path / "workspace"
    for path, data in files.items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_bytes(data)
    workspace.mkdir()
    case_files = review.scan_case_files(scope, names, [str(scope.repositories[0].root / case_path)])
    cfg = {"repo_root": str(root), "output_dir": str(workspace), "mode": "full", "assessment_depth": depth}
    (workspace / ".skill-config.json").write_text(json.dumps({**cfg, "abuse_case_files": case_files}))
    components = [{"id": "api", "name": "API", "tier": "application", "paths": ["routes/export.js"]}]
    (workspace / ".components.json").write_text(json.dumps({"schema_version": 1, "components": components}))
    (workspace / ".threats-merged.json").write_text(json.dumps({"version": 1, "threats": []}))
    keys = ["has_auth_surface", "has_public_routes"]
    (workspace / ".recon-signals.json").write_text(
        json.dumps({"schema_version": 2, "signals": dict.fromkeys(keys, True), "component_hints": []})
    )
    listed = []

    class Stop(Exception):
        pass

    def run(name, args, acceptable=(0,)):
        if name != "model/match_abuse_cases.py":
            raise Stop(name)
        done = subprocess.run([sys.executable, str(ROOT / "scripts" / name), *args], text=True, capture_output=True)
        assert done.returncode in acceptable, done.stderr
        if args[0] == "list-candidates":
            listed.extend(done.stdout.split())
        return done

    with pytest.raises(Stop):
        review.run_abuse_cases(
            scope,
            None,
            names,
            workspace,
            root,
            {**cfg, "abuse_case_files": case_files},
            instructions=instructions,
            run_script=run,
            rebuild=lambda: None,
            progress=lambda text: None,
            concurrently=serially,
        )
    assert ("AC-B-001" in listed) == (depth == "standard")
    assert "REPO-AC-901" in listed
    matches = json.loads((workspace / ".abuse-case-matches.json").read_text())["matches"]
    selected = [match for match in matches if match["abuse_case_id"] == "REPO-AC-901"]
    assert len(selected) == 1 and selected[0]["requested"]


def test_a_matcher_configuration_error_stops_the_run_instead_of_matching_nothing(abuse):
    """An org-profile or catalog error writes no matches; it must not read as "none matched"."""
    real = _run_script(abuse)

    def run(name, args, acceptable=(0,)):
        if name == "model/match_abuse_cases.py" and args[0] == "match":
            return subprocess.CompletedProcess(args, 1, "", "org profile: abuse_cases must be a mapping")
        return real(name, args, acceptable)

    with pytest.raises(review.AssessmentReviewError, match="org profile"):
        _abuse(abuse, Jobs(_verifier()), run_script=run)


def test_promoted_findings_of_a_weakness_already_found_join_it_and_move_their_bindings(tmp_path):
    token = {"cwe": "CWE-922", "stride": "Information Disclosure", "evidence_check": "verified", "component_id": "web"}
    survey = {"t_id": "T-005", "title": "Session JWT in localStorage", "risk": "Medium", "threat_category_id": "TH-04"}
    promoted = {"t_id": "T-104", "title": "Session token in client storage", "risk": "High", "source": "source-scan"}
    other = {
        "t_id": "T-105",
        "title": "Debug route left enabled",
        "risk": "Low",
        "cwe": "CWE-489",
        "component_id": "web",
    }
    threats = [
        {**survey, **token, "evidence": {"file": "src/login.ts", "line": 101}},
        {**promoted, **token, "evidence": {"file": "src/basket.ts", "line": 64}, "abuse_case_id": "AC-T-001"},
        {
            **other,
            "stride": "Elevation of Privilege",
            "evidence_check": "verified",
            "evidence": {"file": "a.ts", "line": 1},
        },
    ]
    (tmp_path / ".threats-merged.json").write_text(json.dumps({"version": 2, "threats": threats}))
    (tmp_path / ".components.json").write_text(json.dumps({"components": [{"id": "web", "repository_ids": ["r"]}]}))
    step = {"step": 1, "matched_finding_id": "T-104"}
    matches = {
        "matches": [{"abuse_case_id": "AC-T-001", "step_matches": [step], "matched_finding_ids": ["T-005", "T-104"]}]
    }
    (tmp_path / ".abuse-case-matches.json").write_text(json.dumps(matches))
    verdicts = {
        "verdicts": [{"abuse_case_id": "AC-T-001", "step_verdicts": [{"step": 1, "matched_finding_id": "T-104"}]}]
    }
    (tmp_path / ".abuse-case-verdicts.json").write_text(json.dumps(verdicts))

    def merge_review(verdict, groups):
        return [{"group_id": group["group_id"], "action": "merge", "merge_target_index": 0} for group in groups]

    line = review._merge_promoted(tmp_path, {"T-005"}, merge_review)
    assert line == "Merge of abuse-case findings · 1 joined T-005 · 1 added as a new finding"
    merged = json.loads((tmp_path / ".threats-merged.json").read_text())
    assert [threat["t_id"] for threat in merged["threats"]] == ["T-005", "T-105"]
    # The abuse case now cites the finding that absorbed its step, once.
    case = json.loads((tmp_path / ".abuse-case-matches.json").read_text())["matches"][0]
    assert case["step_matches"][0]["matched_finding_id"] == "T-005" and case["matched_finding_ids"] == ["T-005"]
    verdict = json.loads((tmp_path / ".abuse-case-verdicts.json").read_text())["verdicts"][0]
    assert verdict["step_verdicts"][0]["matched_finding_id"] == "T-005"
    # Without promoted findings there is nothing to merge or say.
    assert review._merge_promoted(tmp_path, {"T-005", "T-105"}, merge_review) == ""
