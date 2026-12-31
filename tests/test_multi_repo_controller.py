"""The production controller joins scoped fresh stages without imported models."""

import copy
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from orchestrator import orchestration_controller as controller
from runtime.analyst_host import HostReply
from runtime.assessment_host import MARKER, ExchangeError
from runtime.assessment_jobs import AssessmentBudget, AssessmentJobs
from runtime.multi_repo_scope import admit


def test_controller_script_resolves_parallel_limits_without_pythonpath(tmp_path, monkeypatch):
    monkeypatch.delenv("PYTHONPATH", raising=False)
    script = Path(controller.__file__).resolve()
    result = subprocess.run(
        [sys.executable, str(script), "assess", "--help"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    assert "--max-parallel N" in result.stdout


def checkout(root):
    root.mkdir()
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    subprocess.run(
        [
            "git",
            "-C",
            str(root),
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            "initial",
        ],
        check=True,
    )
    (root / "app.py").write_text(
        'cluster = "neutral-a"; endpoint = "https://api.example.invalid"; operation = "GET /records"\nvalue = request.args["record"]\n'
    )


class Host:
    def __init__(self, scope):
        self.scope = scope
        self.calls = []
        # The (repository_id, path, start, end) slices each call's packet carried.
        self.packets = []
        self.systems = []
        # The cache blocks each call's prompt was made of.
        self.blocks = []

    def factory(self, role, ceiling):
        owner = self

        class Transport:
            def invoke(self, system, prompt, schema, timeout_s, should_stop):
                owner.systems.append(system)
                owner.blocks.append(getattr(prompt, "blocks", (prompt,)))
                return owner.invoke(role, prompt)

        return Transport()

    def invoke(self, role, prompt):
        packet = json.loads(prompt.split(f"<<<{MARKER}\n")[1].split(f"\n{MARKER}>>>")[0])
        ctx, slices = packet["context"], packet["source_slices"]
        self.calls.append((role, copy.deepcopy(ctx)))
        self.packets.append([(s["repository_id"], s["path"], s["start_line"], s["end_line"]) for s in slices])
        rid = ctx.get("repository_id")
        # Discovery carries each serving unit by listing its first entry file.
        carried = [
            unit["entry_files"][0]
            for unit in ctx.get("deterministic_inventory", {}).get("serving_units", {}).get("units", [])
        ]
        if role == "recon_scanner":
            allowed = [(rid, "app.py"), *((rid, path) for path in carried)]
        elif "candidate" in ctx:
            allowed = [(p["repository_id"], p["path"]) for c in ctx["components"] for p in c["paths"]]
        else:
            components = ctx.get("components", [ctx.get("component")])
            # The architecture context names a path of its own repository by its relative path alone.
            allowed = [
                (p["repository_id"], p["path"]) if isinstance(p, dict) else (rid, p)
                for c in components
                if c
                for p in c.get("paths", [])
            ]
            # A survey context names its component's paths only by owner in readable_sources.
            own = (ctx.get("component") or {}).get("id")
            allowed += [
                (repository, path)
                for repository, owners in ctx.get("readable_sources", {}).items()
                for path in owners.get(own, [])
            ]
            allowed += [(f["evidence"]["repository_id"], f["evidence"]["file"]) for f in ctx.get("findings", [])]
        if not slices:
            targets = ctx.get("investigation_targets", ctx.get("findings", []))
            target_reads = {}
            for target in targets:
                anchor = target["evidence"]
                r, p = anchor["repository_id"], anchor["file"]
                start = max(1, ((anchor.get("line") or 1) // 400) * 400)
                repo = next(repo for repo in self.scope.repositories if repo.repository_id == r)
                target_reads[r, p, start] = dict(
                    repository_id=r,
                    path=p,
                    start_line=start,
                    end_line=min(start + 399, len(repo.files[p].splitlines())),
                )
            return HostReply(
                dict(
                    action="read",
                    artifact=None,
                    reads=[
                        dict(repository_id=r, path=p, start_line=1, end_line=20 if "findings" in ctx else 2)
                        for r, p in sorted(set(allowed))
                    ]
                    if not targets
                    else list(target_reads.values()),
                ),
                0.01,
            )
        evidence = [
            dict(
                repository_id=s["repository_id"],
                file=s["path"],
                line=min(s["start_line"] + 1, s["end_line"]),
                sha256=s["sha256"],
            )
            for s in slices
        ]
        if role == "recon_scanner":
            artifact = dict(
                schema_version=1,
                repository_id=rid,
                components=[
                    dict(
                        id="service",
                        name="Service",
                        description="Application service.",
                        tier="application",
                        paths=["app.py", *carried],
                    )
                ],
                interfaces=[
                    dict(
                        id="api",
                        component_id="service",
                        role="request" if rid == self.scope.repositories[0].repository_id else "serve",
                        protocol="HTTPS",
                        address="https://api.example.invalid",
                        deployment="neutral-a",
                        operation="GET /records",
                        evidence=[dict(file="app.py", line=1, quote=slices[0]["lines"][0].split(": ", 1)[1])],
                    )
                ],
            )
        elif "candidate" in ctx:
            artifact = dict(
                schema_version=1,
                scope_sha256=ctx["scope_sha256"],
                candidates_sha256=ctx["candidates_sha256"],
                component_inventory_fingerprint=ctx["component_inventory_fingerprint"],
                decisions=[
                    dict(
                        candidate_id=ctx["candidate"]["id"],
                        disposition="resolved",
                        reason="Both implementation endpoints and their deployment binding establish this communication.",
                        evidence=[
                            dict(
                                repository_id=s["repository_id"],
                                file=s["path"],
                                line=1,
                                quote=s["lines"][0].split(": ", 1)[1],
                            )
                            for s in slices
                        ],
                    )
                ],
            )
        else:
            identity = dict(
                schema_version=2,
                source_scope_sha256=ctx["source_scope_sha256"],
                component_inventory_fingerprint=ctx["component_inventory_fingerprint"],
            )
            if role == "architecture_analyst":
                artifact = dict(**identity, repository_id=rid, external_entities=[], data_flows=[], assets=[])
            elif role == "control_analyst":
                artifact = dict(
                    **identity,
                    security_controls=[
                        dict(
                            domain="Input Boundary Validation Controls",
                            control="Request Validation",
                            effectiveness="Partial",
                            assessment="The handler reads a request parameter directly.",
                            component_ids=[ctx["component"]["id"]],
                            evidence=[evidence[0]],
                        )
                    ],
                )
            elif role == "stride_analyzer":
                finding = dict(
                    local_id="issue-1",
                    title="Unvalidated input reaches the request handler",
                    stride="Tampering",
                    scenario="An attacker submits malformed input to the request handler.",
                    likelihood="Medium",
                    impact="Medium",
                    risk="Medium",
                    cwe="CWE-20",
                    evidence=evidence[0],
                    evidence_tier="insecure-practice",
                    threat_category_id="TH-01",
                    remediation=dict(
                        effort="Low",
                        steps=[
                            "Validate the accepted input type in the request handler.",
                            "Reject requests that fail validation.",
                        ],
                        verification="Submit malformed input and assert that the handler rejects it.",
                    ),
                )
                from contexts.multi_repo_analysis import STRIDE_CATEGORIES

                artifact = dict(
                    **identity,
                    component_id=ctx["component"]["id"],
                    component_name=ctx["component"]["name"],
                    analyzed_at="2026-01-01T00:00:00Z",
                    partial=False,
                    skipped_categories=[],
                    threats=[finding],
                    surface_coverage=[
                        dict(
                            target_id=t["local_id"],
                            disposition="examined",
                            reason="The target implementation was read and investigated.",
                            finding_ids=["issue-1"],
                            evidence=[t["evidence"]],
                        )
                        for t in ctx.get("investigation_targets", [])
                    ],
                    coverage=[
                        dict(
                            category=category,
                            disposition="finding" if category == "Tampering" else "no-evidence",
                            finding_ids=["issue-1"] if category == "Tampering" else [],
                            reason="The retrieved implementation establishes no other finding.",
                        )
                        for category in STRIDE_CATEGORIES
                    ],
                )
            else:
                artifact = dict(
                    **identity,
                    decisions=[
                        dict(
                            local_id=finding["local_id"],
                            verdict="verified",
                            reason="Independent reading confirms the insecure practice at the anchor.",
                            evidence=[{k: finding["evidence"][k] for k in ("repository_id", "file", "line", "sha256")}],
                        )
                        for finding in ctx["findings"]
                    ],
                )
        return HostReply(dict(action="complete", reads=[], artifact=artifact), 0.01)


@pytest.mark.parametrize("names", [("edge", "service"), ("west", "east")])
def test_controller_fresh_architecture_controls_and_stride_keep_equal_paths_distinct(tmp_path, names):
    roots = [tmp_path / name for name in names]
    for root in roots:
        checkout(root)
    scope = admit([str(r) for r in roots], str(tmp_path / "out"))
    host = Host(scope)
    jobs = AssessmentJobs(
        scope,
        scope.output / ".assessment/jobs",
        AssessmentBudget(2, 0.05, 60, 120),
        host.factory,
        lambda: False,
        lambda: None,
    )
    before = [
        {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in root.iterdir() if p.is_file()} for root in roots
    ]
    architecture = controller._assessment_architecture(scope, jobs, progress=lambda text: None)
    assert len(architecture["components"]["components"]) == 2
    assert len(architecture["data_flows"]["data_flows"]) == 1
    assert architecture["connection_review"]["decisions"][0]["disposition"] == "resolved"
    controls = controller._assessment_controls(scope, jobs, architecture, progress=lambda text: None)
    documents, reviews, merged = controller._assessment_stride(
        scope, jobs, architecture, controls, [], progress=lambda text: None
    )
    assert len(documents) == len(reviews) == 2
    assert len(merged["threats"]) == 2
    assert {t["evidence"]["repository_id"] for t in merged["threats"]} == {r.repository_id for r in scope.repositories}
    assert all(t["evidence"]["file"] == "app.py" for t in merged["threats"])
    calls = len(host.calls)
    resumed = controller._assessment_architecture(scope, jobs, progress=lambda text: None)
    assert resumed == architecture and len(host.calls) == calls
    assert before == [
        {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in root.iterdir() if p.is_file()} for root in roots
    ]


def _inventory_checkouts(tmp_path):
    roots = [tmp_path / "edge", tmp_path / "pay"]
    for root in roots:
        checkout(root)
    (roots[0] / "package.json").write_text(json.dumps({"name": "edge", "dependencies": {"express": "4.18.0"}}))
    (roots[0] / "server.js").write_text(
        "const express = require('express')\nconst app = express()\n"
        "app.get('/records/:id', (req, res) => res.json({}))\napp.listen(8080)\n"
    )
    (roots[1] / "package.json").write_text(json.dumps({"name": "pay", "dependencies": {"axios": "1.6.0"}}))
    (roots[1] / "client.js").write_text(
        "const axios = require('axios')\n"
        "export async function charge(order) { return axios.post('https://api.payments-provider.net/charge', order) }\n"
    )
    return roots


def test_stride_splits_surface_work_without_losing_findings_or_reading_foreign_sources(tmp_path):
    root = tmp_path / "service"
    checkout(root)
    path = root / "app.py"
    # Long lines make seven 400-line target windows exceed one job's preload room.
    path.write_text(path.read_text() + ("value = request.args['input'] + '" + "x" * 60 + "'\n") * 2400)
    peer = tmp_path / "peer"
    checkout(peer)
    scope = admit([str(root), str(peer)], str(tmp_path / "out"))
    host = Host(scope)
    jobs = AssessmentJobs(
        scope,
        scope.output / ".assessment/jobs",
        AssessmentBudget(2, 0.05, 60, 120),
        host.factory,
        lambda: False,
        lambda: None,
    )
    architecture = controller._assessment_architecture(scope, jobs, progress=lambda _: None)
    rid = next(r.repository_id for r in scope.repositories if r.root == root)
    architecture["route_inventories"] = {
        rid: {"routes": [dict(handler_file="app.py", handler_line=line) for line in range(1, 2402, 400)]}
    }
    documents, reviews, merged = controller._assessment_stride(
        scope,
        jobs,
        architecture,
        [],
        [],
        progress=lambda _: None,
        depth="thorough",
    )
    contexts = [
        ctx for role, ctx in host.calls if role == "stride_analyzer" and ctx["component"]["repository_ids"] == [rid]
    ]
    # The controller preloads every target window, so each job completes in one exchange;
    # the job count follows source size, and every target is decided exactly once.
    supplied = [t["local_id"] for ctx in contexts for t in ctx["investigation_targets"]]
    assert len(contexts) > 1 and len(supplied) == len(set(supplied)) == 7
    assert all(ctx["assessment_depth"] == "thorough" for ctx in contexts)
    assert len(documents) == len(reviews) == 2
    document = next(d for d in documents if d["threats"][0]["evidence"]["repository_id"] == rid)
    # Every job's finding survives the combination, anchored in that job's first window.
    first_windows = {
        max(1, min(t["evidence"]["line"] for t in ctx["investigation_targets"]) // 400 * 400) + 1 for ctx in contexts
    }
    assert len(document["threats"]) == len(contexts)
    assert {t["evidence"]["line"] for t in document["threats"]} == first_windows
    # Every finding is reviewed: one per job of this component plus the peer's single finding.
    peer = next(d for d in documents if d is not document)
    assert sum(len(r["decisions"]) for r in reviews) == len(contexts) + len(peer["threats"]) == len(contexts) + 1
    assert all(t["evidence"]["repository_id"] == rid for t in document["threats"])
    assert merged["threats"]


@pytest.mark.parametrize("line", [900, 1500])
def test_only_the_first_job_of_a_split_component_carries_its_context_lines(tmp_path, line):
    """Context-only weaknesses are one job's duty, so later jobs keep their room and do not repeat them."""
    root = tmp_path / "service"
    checkout(root)
    path = root / "app.py"
    path.write_text(path.read_text() + ("value = request.args['input'] + '" + "x" * 60 + "'\n") * 2400)
    peer = tmp_path / "peer"
    checkout(peer)
    scope = admit([str(root), str(peer)], str(tmp_path / "out"))
    host = Host(scope)
    jobs = AssessmentJobs(
        scope,
        scope.output / ".assessment/jobs",
        # One at a time, so the host records each job's request in job order.
        AssessmentBudget(2, 0.05, 60, 120, max_parallel=1),
        host.factory,
        lambda: False,
        lambda: None,
    )
    architecture = controller._assessment_architecture(scope, jobs, progress=lambda _: None)
    rid = next(r.repository_id for r in scope.repositories if r.root == root)
    architecture["route_inventories"] = {
        rid: {"routes": [dict(handler_file="app.py", handler_line=n) for n in range(1, 2402, 400)]}
    }
    component = next(c for c in architecture["components"]["components"] if c["repository_ids"] == [rid])
    controls = [
        dict(
            domain="Input Boundary Validation Controls",
            control="Request Validation",
            effectiveness="Partial",
            assessment="The handler reads a request parameter directly.",
            component_ids=[component["id"]],
            evidence=[
                dict(repository_id=rid, file="app.py", line=line, sha256=hashlib.sha256(path.read_bytes()).hexdigest())
            ],
        )
    ]
    calls = len(host.calls)
    steps = []
    controller._assessment_stride(scope, jobs, architecture, controls, [], progress=steps.append)
    calls_made = list(zip(host.calls[calls:], host.packets[calls:], host.systems[calls:], host.blocks[calls:]))
    stride = [
        (system, slices, ctx, blocks)
        for (role, ctx), slices, system, blocks in calls_made
        if role == "stride_analyzer" and ctx["component"]["id"] == component["id"]
    ]
    context_window = (rid, "app.py", line - 10)
    carriers = [
        index for index, (_, slices, *_) in enumerate(stride) if any(key[:3] == context_window for key in slices)
    ]
    assert len(stride) > 1 and carriers == [0]
    # Every job gets the same instructions and the same prompt start up to the component's context;
    # its share and its targets follow, so later jobs read that start from the host's prompt cache.
    assert len({system for system, *_ in stride}) == 1
    assert [ctx["survey_jobs"] for _, _, ctx, _ in stride] == [
        {"job": n, "of": len(stride)} for n in range(1, len(stride) + 1)
    ]
    assert all(len(blocks) == 4 for *_, blocks in stride) and len({blocks[:2] for *_, blocks in stride}) == 1
    shared = stride[0][3][1]
    assert '"readable_sources": ' in shared and "investigation_targets" not in shared and "survey_jobs" not in shared
    # A component analyzed in one job is not told about other jobs.
    single = [
        ctx for (role, ctx), *_ in calls_made if role == "stride_analyzer" and ctx["component"]["id"] != component["id"]
    ]
    assert single and not any("survey_jobs" in ctx for ctx in single)
    # MR-16 console: each finished job and each finished component is reported, in completion order.
    # Both repositories name their component "Service": the label tells them apart.
    name = f"{component['name']} [{component['id'][-6:]}]"
    assert [s for s in steps if s.startswith(f"Finished survey job: {name} ")] == [
        f"Finished survey job: {name} ({n}/{len(stride)})" for n in range(1, len(stride) + 1)
    ]
    finished = [s for s in steps if s.startswith("Analyzed component: ")]
    count = len(architecture["components"]["components"])
    assert len(finished) == count and [s.rsplit("(", 1)[1] for s in finished] == [
        f"{n}/{count})" for n in range(1, count + 1)
    ]


def _remaining_files(tmp_path, count, *, budget=(2, 0.05, 200, 120), host_type=None, signal=""):
    """A thorough scope whose component also holds `count` files that no lead points to, unless `signal` is one."""
    root = tmp_path / "service"
    checkout(root)
    for number in range(count):
        (root / f"plain{number}.py").write_text(f"def label{number}(value):\n    return value.strip()\n{signal}")
    peer = tmp_path / "peer"
    checkout(peer)
    # A security signal keeps each app.py a file with a lead.
    for path in (root / "app.py", peer / "app.py"):
        path.write_text(path.read_text() + 'password = request.args["password"]\n')
    scope = admit([str(root), str(peer)], str(tmp_path / "out"))
    host = (host_type or Host)(scope)
    jobs = AssessmentJobs(
        scope,
        scope.output / ".assessment/jobs",
        AssessmentBudget(*budget),
        host.factory,
        lambda: False,
        lambda: None,
    )
    architecture = controller._assessment_architecture(scope, jobs, progress=lambda _: None)
    # The stub host cites every file it reads in its data flows, which would make each a lead.
    architecture["data_flows"]["data_flows"] = []
    return scope, host, jobs, architecture


def _is_remaining_files_job(ctx):
    return any(target.get("coverage") for target in ctx.get("investigation_targets", []))


def test_thorough_surveys_files_without_a_lead_after_verification_and_reviews_what_it_found(tmp_path, monkeypatch):
    from orchestrator import assessment_test_cases

    scope, host, jobs, architecture = _remaining_files(tmp_path, 2)
    seen_by_verification = []

    def verification_sees(*args, **kwargs):
        seen_by_verification.extend(ctx for role, ctx in host.calls if _is_remaining_files_job(ctx))
        seen_by_verification.append("verification ran")
        return {"findings": []}

    monkeypatch.setattr(assessment_test_cases, "plan_pilot", lambda *args, **kwargs: {"work": []})
    monkeypatch.setattr(assessment_test_cases, "run_pilot", verification_sees)
    steps = []
    documents, reviews, merged = controller._assessment_stride(
        scope,
        jobs,
        architecture,
        [],
        [],
        progress=steps.append,
        depth="thorough",
        test_cases={"aspects": ["AuthZ"]},
        pilot={},
    )
    assert seen_by_verification == ["verification ran"]
    survey = [ctx for role, ctx in host.calls if role == "stride_analyzer"]
    remaining = [ctx for ctx in survey if _is_remaining_files_job(ctx)]
    assert [target["evidence"]["file"] for ctx in remaining for target in ctx["investigation_targets"]] == [
        "plain0.py",
        "plain1.py",
    ]
    # The job with leads keeps its request: it is the component's only one and does not know of the others.
    component = remaining[0]["component"]["id"]
    assert [ctx.get("survey_jobs") for ctx in survey if ctx["component"]["id"] == component] == [
        None,
        {"job": 2, "of": 2},
    ]
    assert not any(
        target.get("coverage")
        for ctx in survey
        if not _is_remaining_files_job(ctx)
        for target in ctx["investigation_targets"]
    )
    # Every finding of both passes is reviewed once, under the identifier the merge input carries.
    document = next(row for row in documents if row["component_id"] == component)
    review = next(row for row, source in zip(reviews, documents, strict=True) if source is document)
    assert {row["evidence"]["file"] for row in document["threats"]} == {"app.py", "plain0.py"}
    assert sorted(row["local_id"] for row in review["decisions"]) == sorted(
        row["local_id"] for row in document["threats"]
    )
    assert merged["threats"]
    (start, end) = [step for step in steps if step.startswith("Remaining files · ")]
    assert "2 program files" in start
    assert end == "Remaining files · 2 of 2 examined · 1 finding"


def test_the_jobs_for_files_without_a_lead_run_side_by_side(tmp_path, monkeypatch):
    import threading

    # One source window per job makes three files take three jobs.
    monkeypatch.setattr("runtime.assessment_host.MAX_PRELOAD_WINDOWS", 1)
    barrier = threading.Barrier(2, timeout=20)
    order = []

    class SideBySide(Host):
        def invoke(self, role, prompt):
            context = json.loads(prompt.split(f"<<<{MARKER}\n")[1].split(f"\n{MARKER}>>>")[0])["context"]
            if _is_remaining_files_job(context):
                order.append(context["survey_jobs"]["job"])
                # The first fills the prompt cache alone. In a row, the second would wait here until the barrier breaks.
                if context["survey_jobs"]["job"] > 2:
                    barrier.wait()
            return super().invoke(role, prompt)

    scope, host, jobs, architecture = _remaining_files(tmp_path, 3, host_type=SideBySide)
    documents, _, _ = controller._assessment_stride(
        scope, jobs, architecture, [], [], progress=lambda _: None, depth="thorough"
    )
    assert order[0] == 2 and sorted(order) == [2, 3, 4]
    assert not barrier.broken
    assert sum(len(row["threats"]) for row in documents) == 5


def test_the_survey_jobs_of_a_component_run_side_by_side_after_the_first(tmp_path, monkeypatch):
    import threading

    # One source window per job gives the files with a lead a job each.
    monkeypatch.setattr("runtime.assessment_host.MAX_PRELOAD_WINDOWS", 1)
    barrier = threading.Barrier(2, timeout=20)
    order = {}

    class SideBySide(Host):
        def invoke(self, role, prompt):
            context = json.loads(prompt.split(f"<<<{MARKER}\n")[1].split(f"\n{MARKER}>>>")[0])["context"]
            if role == "stride_analyzer" and "survey_jobs" in context:
                seen = order.setdefault(context["component"]["id"], [])
                seen.append(context["survey_jobs"]["job"])
                # The first fills the prompt cache alone. In a row, the next two would never meet here.
                if len(seen) in (2, 3):
                    barrier.wait()
            return super().invoke(role, prompt)

    scope, host, jobs, architecture = _remaining_files(
        tmp_path, 3, host_type=SideBySide, signal='password = request.args["password"]\n'
    )
    steps = []
    documents, _, _ = controller._assessment_stride(scope, jobs, architecture, [], [], progress=steps.append)
    ((component, seen),) = order.items()
    assert len(seen) >= 3 and seen[0] == 1 and sorted(seen) == list(range(1, len(seen) + 1))
    assert not barrier.broken
    # Finished jobs are counted, whichever job finished, and the findings keep the jobs' order.
    counted = [step.rsplit("(", 1)[1] for step in steps if step.startswith("Finished survey job: ")]
    assert [count for count in counted if count.endswith(f"/{len(seen)})")] == [
        f"{n}/{len(seen)})" for n in range(1, len(seen) + 1)
    ]
    document = next(row for row in documents if row["component_id"] == component)
    files = [row["evidence"]["file"] for row in document["threats"]]
    assert files == sorted(files)


def test_a_failed_component_stops_the_jobs_inside_other_components(tmp_path):
    scope, _, jobs, _ = _remaining_files(tmp_path, 0)
    started = []

    def job(view):
        # The failure of the first component is known before this job asks to start.
        view.halts[0].wait(5)
        view.execute(
            role="r",
            selector="inner",
            instructions="",
            context={},
            schema={},
            allowed_sources=frozenset(),
            validate=None,
        )
        started.append("inner")

    def analyze(position, component, view):
        if position == 1:
            raise ExchangeError("first component failed")
        controller._assessment_review_batches(view, [job, job])

    with pytest.raises(ExchangeError, match="first component failed"):
        controller._assessment_components_concurrently(jobs, ["a", "b"], analyze)
    assert started == []


def test_a_failure_inside_a_component_is_raised_and_not_the_stops_it_causes(tmp_path):
    scope, _, jobs, _ = _remaining_files(tmp_path, 0)

    def fail(view):
        raise ExchangeError("inner job failed")

    def analyze(position, component, view):
        if position == 1:
            controller._assessment_review_batches(view, [fail, lambda inner: None])
        else:
            # The second component only learns of the failure once the first has returned.
            view.halts[0].wait(5)
            view.execute(
                role="r",
                selector="after",
                instructions="",
                context={},
                schema={},
                allowed_sources=frozenset(),
                validate=None,
            )

    with pytest.raises(ExchangeError, match="inner job failed"):
        controller._assessment_components_concurrently(jobs, ["a", "b"], analyze)


def test_files_without_a_lead_stop_at_the_reserve_for_later_work_and_are_named(tmp_path):
    scope, host, jobs, architecture = _remaining_files(tmp_path, 2, budget=(1.05, 0.05, 200, 3600))
    jobs.budget.plan_completion()
    asked = []
    jobs.budget.on_budget_increase = asked.append
    # Two components keep USD 1 for consolidation and the abuse cases.
    documents, reviews, merged = controller._assessment_stride(
        scope, jobs, architecture, [], [], progress=lambda _: None, depth="thorough"
    )
    assert not any(_is_remaining_files_job(ctx) for _, ctx in host.calls)
    assert asked == [] and jobs.budget.holds == {}
    gaps = [gap for gap in jobs.gaps if gap.get("budget")]
    assert gaps and {gap["selector"].split(":")[0] for gap in gaps} == {"coverage"}
    (note,) = [row["text"] for row in jobs.infos if "budget or the model" in row["text"]]
    assert "2 source files" in note and "plain0.py" in note
    # What the survey found before keeps its review.
    assert merged["threats"] and sum(len(row["threats"]) for row in documents) == 2
    assert sum(len(row["decisions"]) for row in reviews) == 2


def test_without_remaining_files_nothing_is_held_or_said(tmp_path):
    scope, host, jobs, architecture = _remaining_files(tmp_path, 2)
    steps = []
    controller._assessment_stride(scope, jobs, architecture, [], [], progress=steps.append, depth="standard")
    assert not any(_is_remaining_files_job(ctx) for _, ctx in host.calls)
    assert not any(step.startswith("Remaining files") for step in steps)


def test_a_job_with_more_preloaded_windows_than_reads_passes_its_receipt(tmp_path):
    """Preloaded windows join the receipt; its contract must admit more ranges than MAX_READS."""
    from runtime.assessment_host import MAX_READS

    root = tmp_path / "service"
    checkout(root)
    path = root / "app.py"
    # Short lines keep twenty-one 400-line windows within one job's preload room.
    path.write_text(path.read_text() + "v = 1\n" * 8000)
    peer = tmp_path / "peer"
    checkout(peer)
    scope = admit([str(root), str(peer)], str(tmp_path / "out"))
    host = Host(scope)
    jobs = AssessmentJobs(
        scope,
        scope.output / ".assessment/jobs",
        AssessmentBudget(2, 0.05, 60, 120),
        host.factory,
        lambda: False,
        lambda: None,
    )
    architecture = controller._assessment_architecture(scope, jobs, progress=lambda _: None)
    rid = next(r.repository_id for r in scope.repositories if r.root == root)
    architecture["route_inventories"] = {
        rid: {"routes": [dict(handler_file="app.py", handler_line=line) for line in range(1, 8002, 400)]}
    }
    controller._assessment_stride(scope, jobs, architecture, [], [], progress=lambda _: None)
    receipts = [json.loads(p.read_text()) for p in (scope.output / ".assessment/jobs").glob("*.receipt.json")]
    stride = [r for r in receipts if r["role"] == "stride_analyzer" and r["source_ranges"][0]["repository_id"] == rid]
    assert max(len(r["source_ranges"]) for r in stride) > MAX_READS


def test_toolless_architect_receives_the_shared_remediation_policy():
    policy = (controller.PLUGIN_ROOT / "agents/shared/architect-semantic-review.md").read_text()
    instructions = controller._assessment_role_instructions("architect_reviewer", "Review the supplied findings.")
    assert policy in instructions
    assert "fix.effect: prevents-mechanism" in instructions


def test_coverage_statements_reach_the_console_with_verbose_and_unassigned_code_always():
    entries = [
        {
            "component": "Order store",
            "files": 11,
            "text": "Order store: 11 source files were not individually examined",
        },
        {
            "component": "Build pipeline",
            "files": 4,
            "text": "Build pipeline: 4 source files were not individually examined",
        },
    ]
    assert controller._coverage_infos(entries, verbose=True) == [entry["text"] for entry in entries]
    assert controller._coverage_infos([], verbose=True) == []
    undecided = [
        {
            "undecided": {"component": "Web", "target": f"lib/{n}.ts: helper not read"},
            "text": f"Web: STRIDE could not decide {n}",
        }
        for n in ("a", "b")
    ]
    assert controller._coverage_infos(undecided, verbose=True) == [row["text"] for row in undecided]
    unowned = {
        "unowned": {"files": 3, "by_directory": []},
        "files": 3,
        "text": "3 program files belong to no component",
    }
    listed = {
        **unowned,
        "listing": [("lib/", 5, ["lib/a.ts", "lib/b\x1b[31m.ts"]), ("(repository root)", 1, ["top.js"])],
    }
    # --verbose names the first files per directory; control characters in a name never reach the terminal.
    assert controller._coverage_infos([listed], verbose=True) == [
        unowned["text"],
        "  lib/ 5: lib/a.ts, lib/b [31m.ts, … 3 more",
        "  (repository root) 1: top.js",
    ]
    # Files outside every component come first, then the locations not judged, then the components' files.
    assert controller._coverage_infos([*entries, *undecided, unowned], verbose=True) == [
        unowned["text"],
        *(row["text"] for row in undecided),
        *(entry["text"] for entry in entries),
    ]
    # Without --verbose the closing block names only the code outside every component, without its files (REQ-004);
    # the report keeps every statement (REQ-003).
    assert controller._coverage_infos([listed, *undecided, *entries], verbose=False) == [unowned["text"]]
    assert controller._coverage_infos([*undecided, *entries], verbose=False) == []
    # Files the build leaves out had no route or code site checks, which is worth a line in every run (REQ-003).
    not_built = {"not_built": {"files": 2, "examples": ["a.ts"]}, "text": "2 TypeScript files the build leaves out"}
    assert controller._coverage_infos([not_built, *entries], verbose=False) == [not_built["text"]]
    assert controller._coverage_infos([not_built, listed], verbose=False) == [unowned["text"], not_built["text"]]
    # Route files in Go, Ruby or PHP yield no route, so no route check reaches them (REQ-003).
    unsupported = {"unsupported_routes": {"files": 1, "examples": ["r.go"]}, "text": "1 route file in Go"}
    assert controller._coverage_infos([unsupported, *entries], verbose=False) == [unsupported["text"]]


def test_route_files_without_route_extraction_become_a_coverage_info():
    inventories = {
        "api": {"routes": [], "coverage": {"unsupported_route_files": [f"r{i}.go" for i in range(12)]}},
        "web": {"routes": [], "coverage": {"unsupported_route_files": ["config/routes.rb"]}},
        "old": {"routes": []},
    }
    info = controller._unsupported_route_info(inventories, lambda rid, path: f"{rid}:{path}")
    assert info["unsupported_routes"]["files"] == 13
    assert info["unsupported_routes"]["examples"] == [f"api:r{i}.go" for i in range(10)]
    assert info["text"] == "13 route files could not be read completely, so routes in them had no route checks"
    assert controller._unsupported_route_info({"api": {"routes": []}}, lambda rid, path: path) is None


def test_a_web_application_without_any_route_becomes_a_coverage_info():
    inventories = {
        "api": {"routes": [], "coverage": {"frameworks_without_routes": ["Micronaut"]}},
        "web": {"routes": [], "coverage": {}},
    }
    info = controller._without_routes_info(inventories, lambda rid, name: f"{rid}/{name}")
    assert info["without_routes"] == {"files": 1, "examples": ["api/Micronaut"]}
    assert info["text"] == "no routes were found for api/Micronaut, so no route checks ran there"
    assert controller._coverage_infos([info], verbose=False) == [info["text"]]
    assert controller._without_routes_info({"web": inventories["web"]}, lambda rid, name: name) is None


@pytest.mark.parametrize("role", ["stride_analyzer", "evidence_verifier"])
def test_source_reading_roles_learn_that_a_mask_marker_is_a_real_secret(role):
    """A masked literal must stay reportable: the model sees only the marker."""
    from validators.secret_scan import mask_text

    instructions = controller._assessment_role_instructions(role, "Analyze the supplied source.")
    pem = mask_text(
        "const signingKey = '-----BEGIN RSA PRIVATE KEY-----\\nMIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf\\n-----END RSA PRIVATE KEY-----'"
    )[0]
    assignment = mask_text('password = "S3cr3tP4ssw0rd!x"')[0]
    assert "[PEM PRIVATE KEY — REDACTED]" in pem and "[PEM PRIVATE KEY — REDACTED]" in instructions
    assert "**** (16 chars)" in assignment and "**** (N chars)" in instructions


def test_architecture_default_host_gets_only_the_current_repository_component_ids(tmp_path):
    roots = _inventory_checkouts(tmp_path)
    scope = admit([str(root) for root in roots], str(tmp_path / "out"))
    host = Host(scope)
    seen = set()

    def factory(role, ceiling):
        transport = host.factory(role, ceiling)
        invoke = transport.invoke

        def check_schema(system, prompt, schema, timeout_s, should_stop):
            packet = json.loads(prompt.split(f"<<<{MARKER}\n")[1].split(f"\n{MARKER}>>>")[0])
            context = packet["context"]
            if role == "architecture_analyst" and "deterministic_inventory" in context:
                ids = sorted(row["id"] for row in context["components"])
                fields = schema["$defs"]["assessment_artifact"]["properties"]
                endpoints = fields["data_flows"]["items"]["properties"]
                refs = fields["assets"]["items"]["properties"]["component_refs"]["items"]["properties"]
                assert endpoints["from"]["enum"] == endpoints["to"]["enum"] == [*ids, "external"]
                assert refs["component_id"]["enum"] == ids
                seen.add(context["repository_id"])
            return invoke(system, prompt, schema, timeout_s, should_stop)

        transport.invoke = check_schema
        return transport

    jobs = AssessmentJobs(
        scope,
        scope.output / ".assessment/jobs",
        AssessmentBudget(2, 0.05, 60, 120),
        factory,
        lambda: False,
        lambda: None,
    )
    controller._assessment_architecture(scope, jobs, progress=lambda text: None)
    assert seen == {repo.repository_id for repo in scope.repositories}


def test_discovery_and_architecture_receive_their_own_repository_inventories(tmp_path):
    roots = _inventory_checkouts(tmp_path)
    scope = admit([str(r) for r in roots], str(tmp_path / "out"))
    host = Host(scope)
    jobs = AssessmentJobs(
        scope,
        scope.output / ".assessment/jobs",
        AssessmentBudget(2, 0.05, 60, 120),
        host.factory,
        lambda: False,
        lambda: None,
    )
    architecture = controller._assessment_architecture(scope, jobs, progress=lambda text: None, constrain_evidence=True)
    rid = {repo.root.name: repo.repository_id for repo in scope.repositories}
    discovery = {
        ctx["repository_id"]: ctx["deterministic_inventory"] for role, ctx in host.calls if role == "recon_scanner"
    }
    local = {
        ctx["repository_id"]: ctx["deterministic_inventory"]
        for role, ctx in host.calls
        if role == "architecture_analyst" and "deterministic_inventory" in ctx
    }
    # Discovery lists every file already; it gets only the small inventories.
    assert all(set(rows) == {"role_units", "egress", "topology", "serving_units"} for rows in discovery.values())
    assert [u["id"] for u in discovery[rid["edge"]]["serving_units"]["units"]] == ["http-api:."]
    assert discovery[rid["pay"]]["serving_units"]["units"] == []
    assert [d["host"] for d in discovery[rid["pay"]]["egress"]["destinations"]] == ["api.payments-provider.net"]
    assert discovery[rid["edge"]]["egress"]["destinations"] == []
    # Each repository's job sees its own routes, repository-relative, never the other's.
    edge_routes = local[rid["edge"]]["route_projection"]["routes"]
    assert [(r["path"], r["handler_file"]) for r in edge_routes] == [("/records/:id", "server.js")]
    assert local[rid["pay"]]["route_projection"]["routes"] == []
    sent = json.dumps([ctx for _, ctx in host.calls])
    assert str(tmp_path) not in sent and '"match"' not in sent and "generated_at" not in sent
    assert set(architecture["route_inventories"]) == set(rid.values())
    # This scripted host omits all external services; the deterministic handoff restores the observed call.
    assert [e["name"] for e in architecture["data_flows"]["external_entities"]] == ["api.payments-provider.net"]
    outbound = next(f for f in architecture["data_flows"]["data_flows"] if f.get("to_entity"))
    assert outbound["evidence"][0]["repository_id"] == rid["pay"]
    assert outbound["evidence"][0]["file"] == "client.js"
    assert outbound["evidence"][0]["line"] == 2
    assert outbound["protocol"] == "HTTPS"
    assert "authentication" not in outbound


@pytest.mark.parametrize("omitted_first", [False, True])
def test_architecture_keeps_an_outbound_flow_when_finalized_components_share_its_file(tmp_path, omitted_first):
    """A shared call site without a flow is a correction of the job, not a stop of the run."""
    roots = _inventory_checkouts(tmp_path)
    scope = admit([str(root) for root in roots], str(tmp_path / "out"))
    corrections = []

    class SharedFileHost(Host):
        def invoke(self, role, prompt):
            reply = super().invoke(role, prompt)
            packet = json.loads(prompt.split(f"<<<{MARKER}\n")[1].split(f"\n{MARKER}>>>")[0])
            context = packet["context"]
            repository = next((r for r in scope.repositories if r.repository_id == context.get("repository_id")), None)
            if repository is None or "client.js" not in repository.files:
                return reply
            if role == "recon_scanner":
                if reply.payload["action"] == "read":
                    reply.payload["reads"].append(
                        dict(repository_id=repository.repository_id, path="client.js", start_line=1, end_line=2)
                    )
                else:
                    artifact = reply.payload["artifact"]
                    artifact["components"][0]["paths"].append("client.js")
                    artifact["components"].append(
                        dict(
                            id="adapter",
                            name="Adapter",
                            description="Outbound requests.",
                            tier="application",
                            paths=["client.js"],
                        )
                    )
            elif role == "architecture_analyst" and reply.payload["action"] == "complete":
                if "rejected_result" in packet:
                    corrections.append(packet["rejected_result"]["reason"])
                elif omitted_first:
                    # The model may leave an outbound call out; here it is the shared one.
                    return reply
                owner = next(c["id"] for c in context["components"] if c["local_id"] == "adapter")
                evidence = dict(
                    repository_id=repository.repository_id,
                    file="client.js",
                    line=2,
                    sha256=hashlib.sha256(repository.files["client.js"]).hexdigest(),
                )
                reply.payload["artifact"].update(
                    external_entities=[
                        dict(
                            id="ext-billing",
                            name="Billing",
                            kind="external-service",
                            description="Billing service.",
                            evidence=[evidence],
                        )
                    ],
                    data_flows=[
                        dict(
                            id="df-001",
                            **{"from": owner, "to": "external"},
                            to_entity="ext-billing",
                            label="Payment request",
                            diagram_label="Payment",
                            protocol="HTTPS",
                            data_classification="Restricted",
                            direction="request-response",
                            provenance="recon",
                            evidence=[evidence],
                        )
                    ],
                )
            return reply

    host = SharedFileHost(scope)
    jobs = AssessmentJobs(
        scope,
        scope.output / ".assessment/jobs",
        AssessmentBudget(2, 0.05, 60, 120),
        host.factory,
        lambda: False,
        lambda: None,
    )
    architecture = controller._assessment_architecture(scope, jobs, progress=lambda _: None)
    components = architecture["components"]["components"]
    shared = [c for c in components if any(p["path"] == "client.js" for p in c["paths"])]
    assert {c["local_id"] for c in shared} == {"service", "adapter"}
    (outbound,) = [f for f in architecture["data_flows"]["data_flows"] if f.get("to_entity")]
    assert outbound["from"] == next(c["id"] for c in shared if c["local_id"] == "adapter")
    assert outbound["data_classification"] == "Restricted"
    assert outbound["evidence"][0]["file"] == "client.js"
    if omitted_first:
        (reason,) = corrections
        assert "client.js:2" in reason
        assert all(c["id"] in reason for c in shared)
    else:
        assert corrections == []
    calls = len(host.calls)
    assert controller._assessment_architecture(scope, jobs, progress=lambda _: None) == architecture
    assert len(host.calls) == calls


def _large_service(tmp_path, count, stem):
    """A repository whose finalized component owns every one of `count` nested runtime modules."""
    root = tmp_path / "service"
    checkout(root)
    for i in range(count):
        folder = root / "service" / f"domain{i // 400:02d}" / "handlers" / f"group{i // 40:03d}"
        folder.mkdir(parents=True, exist_ok=True)
        (folder / f"{stem}_{i:04d}.py").write_text(f"def handler_{i}(request):\n    return request.args['value']\n")
    peer = tmp_path / "peer"
    checkout(peer)
    return admit([str(root), str(peer)], str(tmp_path / "out"))


class _FewReadsHost(Host):
    """Reads at most `reads` of the listed paths, or the first file the architecture context does not list.

    Discovery reports no interface, so no connection candidate joins the two repositories.
    """

    def __init__(self, scope, reads=4, unlisted=False):
        super().__init__(scope)
        self.reads, self.unlisted, self.requested = reads, unlisted, []

    def invoke(self, role, prompt):
        reply = super().invoke(role, prompt)
        if role == "recon_scanner" and reply.payload["action"] == "complete":
            # No connection candidate: the local architecture job is the only one that sees the large component.
            reply.payload["artifact"]["interfaces"] = []
        if reply.payload["action"] != "read":
            return reply
        reply.payload["reads"] = reply.payload["reads"][: self.reads]
        ctx = self.calls[-1][1]
        if role == "architecture_analyst" and self.unlisted and any("folded_paths" in c for c in ctx["components"]):
            repository = next(r for r in self.scope.repositories if r.repository_id == ctx["repository_id"])
            listed = {p for c in ctx["components"] for p in c["paths"]}
            path = next(p for p in sorted(repository.files) if p.endswith(".py") and p not in listed)
            self.requested.append(path)
            reply.payload["reads"] = [dict(repository_id=repository.repository_id, path=path, start_line=1, end_line=2)]
        return reply


def _architecture_run(scope, host):
    jobs = AssessmentJobs(
        scope,
        scope.output / ".assessment/jobs",
        # The time limit is not under test; coverage measurement makes a large repository slow.
        AssessmentBudget(2, 0.05, 60, 900),
        host.factory,
        lambda: False,
        lambda: None,
    )
    architecture = controller._assessment_architecture(scope, jobs, progress=lambda text: None)
    rid = next(r.repository_id for r in scope.repositories if r.root.name == "service")
    context = next(
        ctx
        for role, ctx in host.calls
        if role == "architecture_analyst" and "deterministic_inventory" in ctx and ctx["repository_id"] == rid
    )
    rows = [row for c in architecture["components"]["components"] if c["repository_ids"] == [rid] for row in c["paths"]]
    return architecture, context, rows


def test_a_large_repository_architecture_context_lists_each_path_once_without_hashes(tmp_path):
    from runtime.assessment_host import MAX_CONTEXT_BYTES

    scope = _large_service(tmp_path, 2400, "module")
    host = _FewReadsHost(scope)
    architecture, context, rows = _architecture_run(scope, host)
    assert len(rows) > 2400
    # The full rows, which this job used to receive, alone exceed the packet limit.
    assert len(json.dumps(rows).encode()) > MAX_CONTEXT_BYTES
    # The job sees every path by its relative path, with no hash or repeated repository.
    assert sorted(p for c in context["components"] for p in c["paths"]) == sorted(row["path"] for row in rows)
    assert not any("folded_paths" in c or "omitted_paths" in c for c in context["components"])
    assert len(json.dumps(context, ensure_ascii=False).encode()) <= MAX_CONTEXT_BYTES // 2
    # Acceptance keeps the qualified, hashed inventory.
    assert all(row["repository_id"] == context["repository_id"] and row["sha256"] for row in rows)


def test_architecture_folds_paths_beyond_its_budget_and_still_serves_a_folded_file(tmp_path):
    from runtime.assessment_host import MAX_CONTEXT_BYTES

    scope = _large_service(tmp_path, 2400, "module_with_a_rather_long_descriptive_name_for_request_handling")
    host = _FewReadsHost(scope, unlisted=True)
    architecture, context, rows = _architecture_run(scope, host)
    assert len(json.dumps(context, ensure_ascii=False).encode()) <= MAX_CONTEXT_BYTES // 2
    listed = [p for c in context["components"] for p in c["paths"]]
    folded = [row for c in context["components"] for row in c.get("folded_paths", [])]
    # Entry and shallow files stay listed; every other file is counted in its folder.
    assert "app.py" in listed and folded
    assert sum(c.get("omitted_paths", 0) for c in context["components"]) == len(rows) - len(listed)
    assert sum(row["files"] for row in folded) == len(rows) - len(listed)
    unlisted = [r["path"] for r in rows if r["path"] not in listed]
    assert all(row["files"] == sum(p.startswith(row["folder"]) for p in unlisted) for row in folded)
    # A folded file stays in the job's source selection: the controller serves it.
    (requested,) = host.requested
    assert requested not in listed
    assert any(path == requested for packet in host.packets for _, path, _, _ in packet)


def test_architecture_receives_model_integration_leads_and_reports_unmodelled_ones(tmp_path):
    roots = _inventory_checkouts(tmp_path)
    with (roots[1] / "app.py").open("a") as handle:
        handle.write("from anthropic import Anthropic\nclient = Anthropic()\n")
    scope = admit([str(r) for r in roots], str(tmp_path / "out"))
    host = Host(scope)
    jobs = AssessmentJobs(
        scope,
        scope.output / ".assessment/jobs",
        AssessmentBudget(2, 0.05, 60, 120),
        host.factory,
        lambda: False,
        lambda: None,
    )
    architecture = controller._assessment_architecture(scope, jobs, progress=lambda text: None)
    rid = {repo.root.name: repo.repository_id for repo in scope.repositories}
    leads = {
        ctx["repository_id"]: ctx["deterministic_inventory"]["model_integrations"]
        for role, ctx in host.calls
        if role == "architecture_analyst" and "deterministic_inventory" in ctx
    }
    assert leads[rid["edge"]] == []
    # The lead names the call (line 4), never the import the evidence rule rejects (line 3).
    assert [row["evidence"] for row in leads[rid["pay"]]] == [[{"file": "app.py", "line": 4}]]
    # The test host models no inference service, so the lead stays a reported gap.
    assert architecture["model_integration_gaps"] == ["Service"]


def test_inventories_at_their_bounds_leave_most_of_the_context_for_source(tmp_path):
    from runtime.assessment_host import MAX_CONTEXT_BYTES

    roots = _inventory_checkouts(tmp_path)
    segment = "/".join(f"segment{j:02d}" for j in range(60))
    (roots[0] / "server.js").write_text(
        "const express = require('express')\nconst app = express()\n"
        + "".join(f"app.post('/{segment}/{i}/:id', (req, res) => res.json({{}}))\n" for i in range(400))
    )
    scope = admit([str(r) for r in roots], str(tmp_path / "out"))
    inventories = controller._assessment_inventories(scope)
    edge = inventories[next(repo.repository_id for repo in scope.repositories if repo.root.name == "edge")]
    sent = {key: edge[key] for key in ("route_projection", "role_units", "egress", "topology")}
    assert all(len(r["path"]) <= 180 for r in edge["route_projection"]["routes"])
    assert len(json.dumps(sent).encode()) <= MAX_CONTEXT_BYTES // 4


def test_render_tail_gives_actor_resolution_the_source_auth_evidence(tmp_path, monkeypatch):
    """Registration evidence must exist before posture and actor resolution read it."""
    from orchestrator import assessment_declarations

    calls = []
    monkeypatch.setattr(controller, "_run_script", lambda name, args, **_: calls.append((name, list(args))))

    class Stop(Exception):
        pass

    def stop(*args, **kwargs):
        raise Stop

    monkeypatch.setattr(assessment_declarations, "related_register", stop)
    workspace, root = tmp_path / "workspace", tmp_path / "root"
    with pytest.raises(Stop):
        controller._assessment_render(None, None, None, {}, workspace, root, captured=None, progress=lambda text: None)
    names = [name for name, _ in calls]
    assert names.index("analyzers/route_inventory.py") < names.index("analyzers/source_auth_scanner.py")
    args = dict(zip(*[iter(calls[names.index("analyzers/source_auth_scanner.py")][1][:4])] * 2))
    assert args == {"--repo-root": str(root), "--output-dir": str(workspace)}


def test_scanner_findings_reach_the_merge_through_independent_review(tmp_path):
    class SourceReviewHost(Host):
        def invoke(self, role, prompt):
            reply = super().invoke(role, prompt)
            if role == "evidence_verifier" and reply.payload["action"] == "complete":
                for decision in reply.payload["artifact"]["decisions"]:
                    anchor = decision["evidence"][0]
                    if anchor["file"] == "lib/tool.py":
                        decision["evidence"].append(dict(anchor, line=5))
                        decision["input_source"] = dict(
                            kind="outside",
                            reason="The name comes from a request argument.",
                            evidence_indices=[1],
                            values=[
                                dict(
                                    name="name",
                                    kind="outside",
                                    safeguard="absent",
                                    flow="Request argument used directly.",
                                    evidence_indices=[1, 0],
                                )
                            ],
                        )
            return reply

    roots = [tmp_path / name for name in ("caller", "receiver")]
    for root in roots:
        checkout(root)
    tool = roots[1] / "lib/tool.py"
    tool.parent.mkdir()
    tool.write_text(
        "import subprocess\nfrom flask import request\n\ndef run():\n"
        '    name = request.args["name"]\n    return subprocess.call("ls " + name, shell=True)\n'
    )
    scope = admit([str(r) for r in roots], str(tmp_path / "out"))
    host = SourceReviewHost(scope)
    jobs = AssessmentJobs(
        scope,
        scope.output / ".assessment/jobs",
        AssessmentBudget(2, 0.05, 60, 120),
        host.factory,
        lambda: False,
        lambda: None,
    )
    architecture = controller._assessment_architecture(scope, jobs, progress=lambda text: None)
    controls = controller._assessment_controls(scope, jobs, architecture, progress=lambda text: None)
    messages = []
    _, reviews, merged = controller._assessment_stride(
        scope, jobs, architecture, controls, [], progress=messages.append
    )
    taint = [message for message in messages if message.startswith("Dataflow review · ")]
    assert len(taint) == 2
    assert "checking 1 injection candidate" in taint[0]
    # The end names how the review decided the candidate's inserted values.
    assert taint[1].endswith("reviewed 1 injection candidate · 1 from outside input")
    receiver = next(r.repository_id for r in scope.repositories if r.root.name == "receiver")
    [scanned] = [t for t in merged["threats"] if t["source"] == "source-scan"]
    assert scanned["evidence"]["repository_id"] == receiver
    assert scanned["evidence"]["file"] == "lib/tool.py"
    assert scanned["evidence_check"] == "verified"
    assert scanned["input_source"]["kind"] == "outside"
    assert scanned["input_source"]["evidence"] == [dict(scanned["evidence"], line=5)]
    reviewed = [row["local_id"] for review in reviews for row in review["decisions"]]
    assert reviewed.count("deterministic-scan-001") == 1


def test_controller_rejects_unknown_semantic_owner():
    with pytest.raises(controller.ControllerError):
        controller._assessment_role_instructions("model_selected_role", "execute anything")


def test_controller_analysis_sessions_hold_owned_state_and_resume_without_new_calls(tmp_path, monkeypatch):
    for name in ("caller", "receiver"):
        checkout(tmp_path / name)
    scope = admit([str(tmp_path / name) for name in ("caller", "receiver")], str(tmp_path / "out"))
    host = Host(scope)
    monkeypatch.setattr(controller, "_assessment_runtime_fingerprint", lambda: "a" * 64)
    models = []

    def factory(role, model, ceiling):
        models.append((role, model))
        return host.factory(role, ceiling)

    def analyze(resume):
        with controller._assessment_session(
            scope,
            ["--no-requirements"],
            budget=AssessmentBudget(2, 0.05, 60, 3600),
            host_factory=factory,
            resume=resume,
            model="haiku",
        ) as (cfg, state, jobs):
            assert cfg["assessment_scope"] == "multiple-repositories" and "repo_root" not in cfg
            architecture = controller._assessment_architecture(scope, jobs, progress=lambda text: None)
            controls = controller._assessment_controls(scope, jobs, architecture, progress=lambda text: None)
            _, _, merged = controller._assessment_stride(
                scope,
                jobs,
                architecture,
                controls,
                [],
                progress=lambda text: None,
                started_at=state.state["started_at"],
            )
            assert state.budget.calls == len(host.calls)
            return merged

    merged = analyze(False)
    calls = len(host.calls)
    assert analyze(True) == merged and len(host.calls) == calls
    assert models and {model for _, model in models} == {"haiku"}
    state = json.loads((scope.output / ".assessment-state.json").read_text())
    assert state["status"] == "interrupted" and state["deliverables"] == {}
    assert not (scope.output / ".appsec-lock").exists()


def test_a_runtime_change_during_the_session_is_disclosed_not_fatal(tmp_path, monkeypatch):
    for name in ("caller", "receiver"):
        checkout(tmp_path / name)
    scope = admit([str(tmp_path / name) for name in ("caller", "receiver")], str(tmp_path / "out"))
    current = ["a" * 64]
    monkeypatch.setattr(controller, "_assessment_runtime_fingerprint", lambda: current[0])
    with controller._assessment_session(
        scope, ["--no-requirements"], budget=AssessmentBudget(1, 0.05, 10, 60), host_factory=lambda *args: None
    ) as (_, state, _):
        assert controller._assessment_runtime_warning(state) is None
        current[0] = "b" * 64
        assert "--rebuild" in controller._assessment_runtime_warning(state)
        assert "Analyzer code or analysis resources changed" in controller._assessment_runtime_warning(state)
        assert "plugin" not in controller._assessment_runtime_warning(state)
        # Mid-run it says the run goes on, so it never reads as the run's end.
        assert "continues" not in controller._assessment_runtime_warning(state)
        assert "The assessment continues" in controller._assessment_runtime_warning(state, running=True)
    assert json.loads((scope.output / ".assessment-state.json").read_text())["status"] != "failed"


@pytest.mark.parametrize(
    "error",
    [
        FileNotFoundError("replaced by an editor"),
        controller.ControllerError("runtime must not contain directory links"),
    ],
)
def test_a_runtime_that_cannot_be_fingerprinted_mid_run_is_disclosed_not_fatal(tmp_path, monkeypatch, error):
    for name in ("caller", "receiver"):
        checkout(tmp_path / name)
    scope = admit([str(tmp_path / name) for name in ("caller", "receiver")], str(tmp_path / "out"))
    calls = []

    def fingerprint():
        calls.append(1)
        if len(calls) > 1:
            raise error
        return "a" * 64

    monkeypatch.setattr(controller, "_assessment_runtime_fingerprint", fingerprint)
    with controller._assessment_session(
        scope, ["--no-requirements"], budget=AssessmentBudget(1, 0.05, 10, 60), host_factory=lambda *args: None
    ) as (_, state, _):
        assert "--rebuild" in controller._assessment_runtime_warning(state)
        assert "could not be checked" in controller._assessment_runtime_warning(state)
        assert "resources changed" not in controller._assessment_runtime_warning(state)
    assert json.loads((scope.output / ".assessment-state.json").read_text())["status"] != "failed"


@pytest.mark.parametrize("change", ["code", "instruction", "schema", "data"])
def test_runtime_identity_binds_plugin_bytes_without_local_path_dependence(tmp_path, monkeypatch, change):
    plugin = tmp_path / "plugin"
    paths = {
        "code": "scripts/runtime.py",
        "instruction": "agents/role.md",
        "schema": "schemas/output.json",
        "data": "data/policy.yaml",
    }
    for path in (*paths.values(), "engine.json", "config.json", ".claude-plugin/plugin.json"):
        target = plugin / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("original")
    monkeypatch.setattr(controller, "PLUGIN_ROOT", plugin)
    before = controller._assessment_runtime_fingerprint()
    (plugin / paths[change]).write_text("changed")
    assert controller._assessment_runtime_fingerprint() != before


def test_runtime_identity_ignores_requirement_bindings_but_not_other_data(tmp_path, monkeypatch):
    plugin = tmp_path / "plugin"
    for path in ("data/policy.yaml", "data/requirement-bindings.yaml", "engine.json"):
        target = plugin / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("original")
    monkeypatch.setattr(controller, "PLUGIN_ROOT", plugin)
    before = controller._assessment_runtime_fingerprint()
    (plugin / "data/requirement-bindings.yaml").write_text("changed")
    assert controller._assessment_runtime_fingerprint() == before
    (plugin / "data/policy.yaml").write_text("changed")
    assert controller._assessment_runtime_fingerprint() != before


def test_runtime_identity_rejects_linked_code(tmp_path, monkeypatch):
    plugin = tmp_path / "plugin"
    (plugin / "scripts").mkdir(parents=True)
    (plugin / "scripts/linked").symlink_to(tmp_path, target_is_directory=True)
    monkeypatch.setattr(controller, "PLUGIN_ROOT", plugin)
    with pytest.raises(controller.ControllerError, match="directory links"):
        controller._assessment_runtime_fingerprint()


class BoundaryHost:
    def __init__(self, *, disposition="boundary", foreign=False):
        self.disposition, self.foreign, self.calls = disposition, foreign, 0

    def invoke(self, system, prompt, schema, timeout_s, should_stop):
        packet = json.loads(prompt.split(f"<<<{MARKER}\n")[1].split(f"\n{MARKER}>>>")[0])
        context, slices = packet["context"], packet["source_slices"]
        self.calls += 1
        if not slices:
            return HostReply(
                dict(
                    action="read",
                    artifact=None,
                    reads=[
                        dict(repository_id=row["repository_id"], path=row["path"], start_line=1, end_line=1)
                        for comp in context["components"]
                        for row in comp["paths"]
                    ],
                ),
                0.01,
            )
        candidates = []
        for index, signal in enumerate(context["signals"]):
            if self.disposition != "boundary":
                continue
            allowed = {
                (row["repository_id"], row["path"])
                for component in context["components"]
                if component["id"] in (signal["from"], signal["to"])
                for row in component["paths"]
            }
            candidates.append(
                dict(
                    candidate_key=f"candidate-request-{index}",
                    name="Request interpretation",
                    kind="network",
                    **{"from": signal["from"], "to": "foreign-component" if self.foreign else signal["to"]},
                    assumption="The receiver accepts only the expected request representation.",
                    confidence="inferred",
                    evidence=[
                        dict(repository_id=s["repository_id"], file=s["path"], line=1, sha256=s["sha256"])
                        for s in slices
                        if (s["repository_id"], s["path"]) in allowed
                    ],
                    covered_signal_ids=[signal["id"]],
                    covered_flow_ids=signal["flow_ids"],
                )
            )
        artifact = dict(
            schema_version=2,
            source_scope_sha256=context["source_scope_sha256"],
            component_inventory_fingerprint=context["component_inventory_fingerprint"],
            assessment_input_fingerprint=context["assessment_input_fingerprint"],
            candidates=candidates,
            dispositions=[
                dict(
                    signal_id=signal["id"],
                    disposition=self.disposition,
                    candidate_keys=[
                        row["candidate_key"] for row in candidates if signal["id"] in row["covered_signal_ids"]
                    ],
                    rationale="The retrieved receiver establishes an input interpretation point."
                    if candidates
                    else "The available implementation does not establish a separate enforcement condition.",
                )
                for signal in context["signals"]
            ],
        )
        return HostReply(dict(action="complete", reads=[], artifact=artifact), 0.01)


@pytest.mark.parametrize("names", [("edge", "service"), ("west", "east")])
def test_controller_accounts_for_crossings_and_namespaces_candidate_keys(tmp_path, names):
    from tests.test_multi_repo_boundaries import crossing_input

    scope, components, receipt, flows, context = crossing_input(tmp_path, names=names)
    inbound = copy.deepcopy(flows["data_flows"][0])
    inbound.update(id="df-002", **{"from": "external", "to": components["components"][0]["id"]})
    inbound.pop("connection_id")
    inbound["evidence"] = [inbound["evidence"][0]]
    flows["data_flows"].append(inbound)
    architecture = dict(components=components, finalization=receipt, data_flows=flows)
    host = BoundaryHost()
    jobs = AssessmentJobs(
        scope,
        scope.output / ".assessment/jobs",
        AssessmentBudget(1, 0.05, 20, 60),
        lambda role, ceiling: host,
        lambda: False,
        lambda: None,
    )
    assessment, candidates = controller._assessment_boundary_candidates(
        scope, jobs, architecture, context, "standard", progress=lambda text: None
    )
    assert len(assessment["signals"]) == len(candidates["dispositions"]) == 2
    assert host.calls == 1
    assert len({row["candidate_key"] for row in candidates["candidates"]}) == 2
    assert {row["signal_id"] for row in candidates["dispositions"]} == {row["id"] for row in assessment["signals"]}
    calls = host.calls
    assert controller._assessment_boundary_candidates(
        scope, jobs, architecture, context, "standard", progress=lambda text: None
    ) == (assessment, candidates)
    assert host.calls == calls
    from contexts.prepare_trust_boundary_context import promote_assessment_boundaries

    canonical, coverage, warnings = promote_assessment_boundaries(
        scope, components, assessment, candidates, output_dir=scope.output
    )
    assert len(canonical["trust_boundaries"]) == 2
    assert coverage["schema_version"] == 2 and len(coverage["signals"]) == 2
    assert all(row["boundary_ids"] for row in coverage["signals"])
    assert {row["evidence"][0]["repository_id"] for row in coverage["signals"]} <= {
        r.repository_id for r in scope.repositories
    }


@pytest.mark.parametrize("disposition", ["same-trust", "unresolved"])
def test_same_trust_and_unresolved_crossings_do_not_mint_boundary_candidates(tmp_path, disposition):
    from tests.test_multi_repo_boundaries import crossing_input

    scope, components, receipt, flows, context = crossing_input(tmp_path)
    host = BoundaryHost(disposition=disposition)
    jobs = AssessmentJobs(
        scope,
        scope.output / ".assessment/jobs",
        AssessmentBudget(1, 0.05, 10, 60),
        lambda role, ceiling: host,
        lambda: False,
        lambda: None,
    )
    _, candidates = controller._assessment_boundary_candidates(
        scope,
        jobs,
        dict(components=components, finalization=receipt, data_flows=flows),
        context,
        "standard",
        progress=lambda text: None,
    )
    assert candidates["candidates"] == []
    assert candidates["dispositions"][0]["disposition"] == disposition
    from contexts.prepare_trust_boundary_context import promote_assessment_boundaries

    canonical, coverage, _warnings = promote_assessment_boundaries(
        scope, components, _, candidates, output_dir=scope.output
    )
    assert canonical["trust_boundaries"] == []
    assert coverage["signals"][0]["disposition"] == disposition
    assert bool(coverage["issues"]) == (disposition == "unresolved")


def test_boundary_analyst_cannot_select_a_foreign_component(tmp_path):
    from runtime.assessment_host import ExchangeError

    from tests.test_multi_repo_boundaries import crossing_input

    scope, components, receipt, flows, context = crossing_input(tmp_path)
    jobs = AssessmentJobs(
        scope,
        scope.output / ".assessment/jobs",
        AssessmentBudget(1, 0.05, 10, 60),
        lambda role, ceiling: BoundaryHost(foreign=True),
        lambda: False,
        lambda: None,
    )
    with pytest.raises(ExchangeError):
        controller._assessment_boundary_candidates(
            scope,
            jobs,
            dict(components=components, finalization=receipt, data_flows=flows),
            context,
            "standard",
            progress=lambda text: None,
        )


def _many_boundary_crossings(tmp_path, count=17):
    from model.finalize_component_inventory import component_inventory_fingerprint

    from tests.test_multi_repo_boundaries import crossing_input

    scope, components, receipt, flows, context = crossing_input(tmp_path)
    bases = components["components"]
    components["components"] = [
        {**copy.deepcopy(bases[(i - 1) % len(bases)]), "id": f"component-{i}"} for i in range(1, count + 1)
    ]
    fingerprint = component_inventory_fingerprint(components["components"])
    receipt.update(
        component_inventory_fingerprint=fingerprint, component_ids=[c["id"] for c in components["components"]]
    )
    flow = flows["data_flows"][0]
    flows["component_inventory_fingerprint"] = fingerprint
    flows["data_flows"] = []
    for index, component in enumerate(components["components"], 1):
        row = copy.deepcopy(flow)
        row.update(id=f"df-{index:03}", **{"from": "external", "to": component["id"]})
        row.pop("connection_id")
        row["evidence"] = [e for e in row["evidence"] if e["repository_id"] in component["repository_ids"]]
        flows["data_flows"].append(row)
    return scope, dict(components=components, finalization=receipt, data_flows=flows), context


def test_boundary_batches_cover_seventeen_crossings_in_two_calls_and_resume(tmp_path):
    scope, architecture, context = _many_boundary_crossings(tmp_path)
    host = BoundaryHost()
    jobs = AssessmentJobs(
        scope,
        scope.output / ".assessment/jobs",
        AssessmentBudget(1, 0.05, 20, 60),
        lambda role, ceiling: host,
        lambda: False,
        lambda: None,
    )
    result = controller._assessment_boundary_candidates(
        scope, jobs, architecture, context, "standard", progress=lambda text: None
    )
    assessment, candidates = result
    assert host.calls == 2
    assert len(assessment["signals"]) == len(candidates["dispositions"]) == 17
    assert len({c["candidate_key"] for c in candidates["candidates"]}) == 17
    assert (
        controller._assessment_boundary_candidates(
            scope, jobs, architecture, context, "standard", progress=lambda text: None
        )
        == result
    )
    assert host.calls == 2
    batches = controller._assessment_boundary_batches(assessment, architecture["data_flows"]["data_flows"], 2)
    assert len(batches) == 17  # Oversized combined context splits without losing signals.
    assert {s["id"] for batch in batches for s in batch["signals"]} == {s["id"] for s in assessment["signals"]}


def test_a_crossing_whose_component_owns_more_files_than_the_packet_holds_folds_them(tmp_path):
    """One crossing to an application that owns a whole source tree still fits its packet."""
    from model.finalize_component_inventory import component_inventory_fingerprint

    from tests.test_multi_repo_boundaries import crossing_input

    names = [f"lib/area{i // 500}/group{i // 50:03d}/module_{i:05d}.py" for i in range(4_000)]
    scope, components, receipt, flows, context = crossing_input(
        tmp_path, files={"service": {name: "x = 1\n" for name in names}}
    )
    service = components["components"][1]
    repo = next(r for r in scope.repositories if r.repository_id == service["repository_ids"][0])
    service["paths"] += [
        dict(repository_id=repo.repository_id, path=name, sha256=hashlib.sha256(repo.files[name]).hexdigest())
        for name in names
    ]
    fingerprint = component_inventory_fingerprint(components["components"])
    receipt["component_inventory_fingerprint"] = flows["component_inventory_fingerprint"] = fingerprint
    architecture = dict(components=components, finalization=receipt, data_flows=flows)

    class Folded(BoundaryHost):
        packets = []

        def invoke(self, system, prompt, schema, timeout_s, should_stop):
            packet = json.loads(prompt.split(f"<<<{MARKER}\n")[1].split(f"\n{MARKER}>>>")[0])
            self.packets.append(packet)
            reply = super().invoke(system, prompt, schema, timeout_s, should_stop)
            if reply.payload["action"] == "read":
                reply.payload["reads"] = [row for row in reply.payload["reads"] if row["path"] == "app.py"]
            return reply

    host = Folded()
    jobs = AssessmentJobs(
        scope,
        scope.output / ".assessment/jobs",
        AssessmentBudget(1, 0.05, 20, 60),
        lambda role, ceiling: host,
        lambda: False,
        lambda: None,
    )
    assessment, candidates = controller._assessment_boundary_candidates(
        scope, jobs, architecture, context, "standard", progress=lambda text: None
    )
    assert len(assessment["signals"]) == len(candidates["dispositions"]) == 1
    (folded,) = [c for c in host.packets[0]["context"]["components"] if c["id"] == service["id"]]
    assert folded["omitted_paths"] == sum(row["files"] for row in folded["folded_paths"]) > 0
    assert {row["repository_id"] for row in folded["folded_paths"]} == {repo.repository_id}
    assert len(folded["paths"]) + folded["omitted_paths"] == len(service["paths"])
    # The assessment input itself keeps every file of the component.
    (full,) = [c for c in assessment["components"] if c["id"] == service["id"]]
    assert len(full["paths"]) == len(service["paths"])


def test_crossings_that_share_a_large_context_share_a_batch(monkeypatch):
    """A big component's context comes with each of its crossings; they share one batch, not one each."""
    from contexts import build_trust_boundary_assessment_input as inputs
    from contexts import multi_repo_analysis as analysis

    def project(assessment, ids, topology):
        shared = "x" * 70_000 if any(i.startswith("big") for i in ids) else ""
        own = "y" * ((1_000 if shared else 6_000) * len(ids))
        return {"signals": [{"id": i} for i in ids], "components": [], "shared": shared, "own": own}

    monkeypatch.setattr(inputs, "project_assessment_signals", project)
    monkeypatch.setattr(analysis, "model_components", lambda rows: rows)

    def sizes(prefix, count, context_limit):
        rows = [{"id": f"{prefix}-{n:02}", "from": prefix, "to": f"t{n:02}"} for n in range(count)]
        batches = controller._assessment_boundary_batches({"components": [], "signals": rows}, [], context_limit)
        assert [s["id"] for b in batches for s in b["signals"]] == [row["id"] for row in rows]
        return [len(b["signals"]) for b in batches]

    # Each crossing alone already exceeds 64 KiB, so its batch may fill half the host's capacity.
    assert sizes("big", 9, 262_144) == [9]
    # Half the capacity still bounds that batch; each split halves what is left.
    assert sizes("big", 9, 150_000) == [4, 2, 3]
    # Crossings without a large shared context keep the 64 KiB split.
    assert sizes("small", 12, 262_144) == [6, 6]


def test_boundary_batches_run_concurrently_within_the_limit(tmp_path):
    """Each batch's candidate share is reserved before any job starts, so no batch waits for another."""
    import threading

    scope, architecture, context = _many_boundary_crossings(tmp_path)
    inner, lock = BoundaryHost(), threading.Lock()
    running, peak = [0], [0]
    overlapped = threading.Event()

    class Overlapping:
        def invoke(self, *args):
            with lock:
                running[0] += 1
                peak[0] = max(peak[0], running[0])
                if running[0] == 2:
                    overlapped.set()
            # Hold the first call until a second one runs; give up once if none ever does.
            if not overlapped.wait(20):
                overlapped.set()
            try:
                return inner.invoke(*args)
            finally:
                with lock:
                    running[0] -= 1

    jobs = AssessmentJobs(
        scope,
        scope.output / ".assessment/jobs",
        AssessmentBudget(1, 0.05, 20, 60, max_parallel=2),
        lambda role, ceiling: Overlapping(),
        lambda: False,
        lambda: None,
    )
    assessment, candidates = controller._assessment_boundary_candidates(
        scope, jobs, architecture, context, "standard", progress=lambda text: None
    )
    assert peak[0] == 2
    assert len(assessment["signals"]) == len(candidates["dispositions"]) == 17


def test_boundary_batch_progress_counts_batches_without_claiming_completed_signals():
    console = controller._AssessmentConsole(False, write=lambda text: None, live=False)
    console.step("Reviewing trust crossing batch: 12 signals (1/2)")
    assert console.phase == "Trust boundaries"
    assert console.current == "batch 1/2 · 12 signals"
    assert console.fraction == 0
    console.step("Reviewing trust crossing batch: 5 signals (2/2)")
    assert console.current == "batch 2/2 · 5 signals"
    assert console.fraction == 0.5


def test_browser_and_external_signals_can_share_one_boundary_candidate(tmp_path):
    from model.finalize_component_inventory import component_inventory_fingerprint

    from tests.test_multi_repo_boundaries import crossing_input

    scope, components, receipt, flows, context = crossing_input(tmp_path)
    components["components"][0]["tier"] = "client"
    fingerprint = component_inventory_fingerprint(components["components"])
    receipt["component_inventory_fingerprint"] = flows["component_inventory_fingerprint"] = fingerprint
    flow = flows["data_flows"][0]
    flow.pop("connection_id")
    inbound = copy.deepcopy(flow)
    inbound.update(id="df-002", **{"from": "external"})
    inbound["evidence"] = [inbound["evidence"][1]]
    flows["data_flows"].append(inbound)

    class SharedHost(BoundaryHost):
        def invoke(self, *args):
            reply = super().invoke(*args)
            artifact = reply.payload["artifact"]
            rows = artifact["candidates"]
            shared = copy.deepcopy(next(c for c in rows if c["from"] == "external"))
            shared["covered_signal_ids"] = [sid for c in rows for sid in c["covered_signal_ids"]]
            shared["covered_flow_ids"] = [fid for c in rows for fid in c["covered_flow_ids"]]
            artifact["candidates"] = [shared]
            for disposition in artifact["dispositions"]:
                disposition["candidate_keys"] = [shared["candidate_key"]]
            return reply

    host = SharedHost()
    jobs = AssessmentJobs(
        scope,
        scope.output / ".assessment/jobs",
        AssessmentBudget(1, 0.05, 20, 60),
        lambda role, ceiling: host,
        lambda: False,
        lambda: None,
    )
    assessment, result = controller._assessment_boundary_candidates(
        scope,
        jobs,
        dict(components=components, finalization=receipt, data_flows=flows),
        context,
        "standard",
        progress=lambda text: None,
    )
    assert len(assessment["signals"]) == len(result["dispositions"]) == 2
    assert host.calls == len(result["candidates"]) == 1
    assert len(result["candidates"][0]["covered_signal_ids"]) == 2


@pytest.mark.parametrize("invalid", ["missing", "duplicate", "foreign", "other-endpoint", "other-source", "other-flow"])
def test_boundary_batch_rejects_incomplete_or_foreign_dispositions(tmp_path, invalid):
    scope, architecture, context = _many_boundary_crossings(tmp_path, count=3)

    class InvalidHost(BoundaryHost):
        def invoke(self, *args):
            reply = super().invoke(*args)
            artifact = reply.payload["artifact"]
            if artifact is not None:
                if invalid == "missing":
                    artifact["dispositions"].pop()
                elif invalid == "duplicate":
                    artifact["dispositions"][-1] = copy.deepcopy(artifact["dispositions"][0])
                elif invalid == "foreign":
                    artifact["dispositions"][-1]["signal_id"] = "signal-foreign"
                elif invalid == "other-endpoint":
                    artifact["candidates"][0]["to"] = artifact["candidates"][1]["to"]
                elif invalid == "other-source":
                    artifact["candidates"][0]["evidence"] = copy.deepcopy(artifact["candidates"][1]["evidence"])
                else:
                    artifact["candidates"][0]["covered_flow_ids"] = artifact["candidates"][1]["covered_flow_ids"]
            return reply

    host = InvalidHost()
    work = scope.output / ".assessment/jobs"
    jobs = AssessmentJobs(
        scope,
        work,
        AssessmentBudget(1, 0.05, 20, 60),
        lambda role, ceiling: host,
        lambda: False,
        lambda: None,
    )
    with pytest.raises(ExchangeError):
        controller._assessment_boundary_candidates(
            scope, jobs, architecture, context, "standard", progress=lambda text: None
        )
    assert host.calls <= 6
    assert not list(work.glob("*.receipt.json"))


def _guarded_routes(tmp_path):
    """One repository with routes, a guard owned by another component, and a second crossing's module."""
    from model.finalize_component_inventory import component_inventory_fingerprint

    from tests.test_multi_repo_boundaries import crossing_input

    files = {"guard.py": "require_login(request)\n", "reports.py": "report = render(request)\n"}
    scope, components, receipt, flows, context = crossing_input(tmp_path, files={"edge": files})
    repo = next(row for row in scope.repositories if row.root.name == "edge")
    routes, service = components["components"]
    if repo.repository_id not in routes["repository_ids"]:
        routes, service = service, routes
    routes["id"], service["id"] = "component-1", "component-4"

    def path(name):
        return dict(repository_id=repo.repository_id, path=name, sha256=hashlib.sha256(repo.files[name]).hexdigest())

    def cite(name):
        row = path(name)
        return dict(repository_id=row["repository_id"], file=name, line=1, sha256=row["sha256"])

    components["components"] = [
        routes,
        {**copy.deepcopy(routes), "id": "component-2", "name": "Guard", "paths": [path("guard.py")]},
        {**copy.deepcopy(routes), "id": "component-3", "name": "Reports", "paths": [path("reports.py")]},
        service,
    ]
    fingerprint = component_inventory_fingerprint(components["components"])
    receipt.update(
        component_inventory_fingerprint=fingerprint, component_ids=[c["id"] for c in components["components"]]
    )
    flow = flows["data_flows"][0]
    flow.pop("connection_id")
    flows["component_inventory_fingerprint"] = fingerprint
    # The routes' flow cites the guard that protects them; the second crossing is unrelated to it.
    flows["data_flows"] = [
        {
            **copy.deepcopy(flow),
            "from": "external",
            "to": "component-1",
            "evidence": [cite("app.py"), cite("guard.py")],
        },
        {
            **copy.deepcopy(flow),
            "id": "df-002",
            "from": "external",
            "to": "component-3",
            "evidence": [cite("reports.py")],
        },
    ]
    return scope, dict(components=components, finalization=receipt, data_flows=flows), context, cite


@pytest.mark.parametrize("cited, accepted", [("guard.py", True), ("reports.py", False)])
def test_boundary_candidate_cites_the_guard_its_flow_names_but_not_another_crossing(tmp_path, cited, accepted):
    """A guard of another component counts for the crossing whose flow cites it, and only for that one."""
    scope, architecture, context, cite = _guarded_routes(tmp_path)

    class GuardHost(BoundaryHost):
        def invoke(self, *args):
            reply = super().invoke(*args)
            artifact = reply.payload["artifact"]
            if artifact is not None:
                for row in artifact["candidates"]:
                    if row["to"] == "component-1":
                        row["evidence"].append(cite(cited))
            return reply

    host = GuardHost()
    jobs = AssessmentJobs(
        scope,
        scope.output / ".assessment/jobs",
        AssessmentBudget(1, 0.05, 20, 60),
        lambda role, ceiling: host,
        lambda: False,
        lambda: None,
    )
    if not accepted:
        with pytest.raises(ExchangeError, match="outside the sources of the signals") as raised:
            controller._assessment_boundary_candidates(
                scope, jobs, architecture, context, "standard", progress=lambda text: None
            )
        # The correction names the scope the candidate left, not the job's, and the way back.
        assert "this job's sources" not in str(raised.value)
        assert "mark the crossing unresolved" in str(raised.value)
        return
    _, candidates = controller._assessment_boundary_candidates(
        scope, jobs, architecture, context, "standard", progress=lambda text: None
    )
    assert host.calls == 1
    [routes] = [row for row in candidates["candidates"] if row["to"] == "component-1"]
    assert {row["file"] for row in routes["evidence"]} == {"app.py", "guard.py"}


def test_each_model_call_reports_progress_without_echoing_model_text(monkeypatch):
    import time as clock

    from orchestrator.orchestration_controller import _ReportedTransport
    from runtime.analyst_host import HostReply, HostTimeout

    class Inner:
        on_event = None

        def __init__(self, replies):
            self.replies = iter(replies)

        def invoke(self, *args):
            reply = next(self.replies)
            if isinstance(reply, Exception):
                raise reply
            for event in reply.payload.pop("events", []):
                self.on_event(event)
                clock.sleep(0.15)
            return reply

    lines = []
    monkeypatch.setattr(_ReportedTransport, "HEARTBEAT_SECONDS", 0.1)
    thinking = {"type": "system", "subtype": "thinking_tokens", "estimated_tokens": 4800}
    writing = {"type": "stream_event", "event": {"delta": {"partial_json": '{"threats": [\x1b[2J injected'}}}
    reads = [{"repository_id": "repo-1", "path": "app.py\x1b", "start_line": 1, "end_line": 159}]
    inner = Inner(
        [
            HostReply({"action": "read", "reads": reads, "artifact": None}, 0.01),
            HostReply(
                {"action": "complete", "reads": [], "artifact": {"threats": [{}] * 9}, "events": [thinking, writing]},
                0.21,
            ),
            HostTimeout("host call exceeded its time limit"),
        ]
    )
    running = {}
    transport = _ReportedTransport(inner, lines.append, {"repo-1": "user-service"}, running, "STRIDE")
    transport.invoke("s", "p", {}, 30, lambda: False)
    # A finished call leaves the console's registry of calls in flight.
    assert running == {}
    transport.invoke("s", "p", {}, 30, lambda: False)
    with pytest.raises(HostTimeout):
        transport.invoke("s", "p", {}, 30, lambda: False)
    assert lines[0].startswith("reads user-service/app.py?:1-159 (") and lines[0].endswith(" s)")
    assert any(line.endswith(": thinking (~4,800 tokens)") for line in lines)
    assert any(": writing (~" in line for line in lines)
    assert any(line.startswith("result: 9 threats (") and line.endswith(" s)") for line in lines)
    # Cost is reported only at the end of the run, never per call.
    assert not any("$" in line for line in lines)
    assert lines[-1].startswith("model call stopped after") and lines[-1].endswith("its time limit")
    assert not any("injected" in line or "\x1b" in line for line in lines)


def test_a_silent_model_call_reports_missing_updates_without_inventing_a_cause(monkeypatch):
    import time as clock

    from orchestrator.orchestration_controller import _ReportedTransport
    from runtime.analyst_host import HostReply

    class Silent:
        on_event = None

        def invoke(self, *args):
            clock.sleep(0.35)
            return HostReply({"action": "complete", "reads": [], "artifact": {}}, None)

    lines = []
    monkeypatch.setattr(_ReportedTransport, "HEARTBEAT_SECONDS", 0.1)
    monkeypatch.setattr(_ReportedTransport, "SILENT_SECONDS", 0)
    _ReportedTransport(Silent(), lines.append).invoke("s", "p", {}, 30, lambda: False)
    assert any("no progress update for" in line and "model call is still running" in line for line in lines)
    assert not any("API" in line or "no model activity" in line for line in lines)


@pytest.mark.parametrize(
    "event, expected",
    [
        (
            {
                "subtype": "model_refusal_fallback",
                "original_model": "claude-test",
                "fallback_model": "claude-other",
                "api_refusal_category": "cyber",
            },
            "claude-test declined the request under its usage policy (category: cyber); "
            "the host's fallback model claude-other answered instead",
        ),
        (
            {
                "subtype": "model_refusal_no_fallback",
                "original_model": "bad model\x1b[31m",
                "api_refusal_category": "INJECTED text",
                "content": "INJECTED",
            },
            "unknown model declined the request under its usage policy",
        ),
    ],
)
def test_a_declined_turn_is_reported_while_the_call_runs_without_host_text(event, expected):
    from orchestrator.orchestration_controller import _AssessmentConsole, _ReportedTransport

    lines = []
    transport = _ReportedTransport(type("Host", (), {"on_event": None})(), lines.append)
    transport._observe({"type": "system", **event})
    assert lines == [expected]
    records = []
    console = _AssessmentConsole(False, write=lambda text: None, live=False)
    console.record = lambda mark, text, *args: records.append(mark)
    console.call(expected)
    assert records == ["⚠"]


def test_a_host_without_activity_events_reports_that_limit():
    from orchestrator.orchestration_controller import _ReportedTransport

    status = _ReportedTransport(object(), lambda text: None).state()
    assert status == "model call is running; intermediate activity is unavailable"


def test_missing_updates_are_information_and_timeouts_remain_warnings(monkeypatch):
    from orchestrator.orchestration_controller import _AssessmentConsole

    records = []
    monkeypatch.setattr(_AssessmentConsole, "record", lambda self, event, text: records.append((event, text)))
    console = _AssessmentConsole(False, write=lambda text: None, live=False)
    console.call("2 min: no progress update for 120 s; model call is still running")
    console.call("1 min: model call is running; intermediate activity is unavailable")
    console.call("model call stopped after 300 s: it exceeded its time limit")
    assert [event for event, _ in records] == ["·", "·", "⚠"]


@pytest.mark.parametrize("verbose", [False, True])
def test_live_missing_updates_refresh_one_row_without_permanent_heartbeat_lines(monkeypatch, verbose):
    from orchestrator.orchestration_controller import _AssessmentConsole, _ReportedTransport

    records, status = [], []
    console = _AssessmentConsole(verbose, write=lambda text: None, live=True)
    console.phase = "Reconnaissance"
    console.started = console.clock()
    call = _ReportedTransport(type("Host", (), {"on_event": None})(), lambda text: None, name="discovery")
    call.active -= 120
    console.running[1] = call
    monkeypatch.setattr(console, "record", lambda event, text, *args: records.append((event, text)))
    monkeypatch.setattr(console, "_status", status.append)
    for minute in range(2, 11):
        console.call(
            f"{minute} min: no progress update for {minute * 60} s; model call is still running",
            "recon_scanner",
            "gpt-6-luna",
        )
        console.tick()
    assert records == []
    assert len(status) == 9 and all("no progress update for" in row for row in status)
    console.call("host connection interrupted; reconnecting", "recon_scanner", "gpt-6-luna")
    console.call("model call stopped after 300 s: it exceeded its time limit")
    assert [event for event, _ in records] == ["⚠", "⚠"]


def test_plain_missing_updates_are_logged_once_until_the_call_changes_state(monkeypatch):
    from orchestrator.orchestration_controller import _AssessmentConsole

    records = []
    console = _AssessmentConsole(False, write=lambda text: None, live=False)
    monkeypatch.setattr(console, "record", lambda event, text, *args: records.append((event, text)))
    for minute in range(2, 11):
        console.call(
            f"{minute} min: no progress update for {minute * 60} s; model call is still running",
            "recon_scanner",
            "gpt-6-luna",
        )
    assert len(records) == 1
    console.call("result: 1 artifact (650 s)", "recon_scanner", "gpt-6-luna")
    console.call("2 min: no progress update for 120 s; model call is still running", "recon_scanner", "gpt-6-luna")
    assert len(records) == 2
    # Concurrent jobs of the same role retain their own notice even when IDs
    # are hidden in normal output.
    for job in ("job-first", "job-second", "job-first"):
        console.call(
            f"[{job}] 2 min: no progress update for 120 s; model call is still running", "recon_scanner", "gpt-6-luna"
        )
    assert len(records) == 4
    assert not any("job-" in text for _, text in records)


def test_each_cli_host_call_records_its_events_in_its_own_file(tmp_path):
    from orchestrator.orchestration_controller import _assessment_cli_host_factory

    factory = _assessment_cli_host_factory(tmp_path / "hosts", tmp_path / "events")
    assert not (tmp_path / "events").exists(), "selecting a host must not populate an unadmitted output directory"
    (tmp_path / "hosts").mkdir()
    first, second = factory("stride_analyzer", "sonnet", 1.0), factory("control_analyst", "sonnet", 1.0)
    assert first.events_path.parent.parent == tmp_path / "events"
    assert first.events_path.parent.name.startswith("attempt-")
    assert first.events_path.name == "0001-stride_analyzer.jsonl"
    assert second.events_path.parent == first.events_path.parent
    assert second.events_path.name == "0002-control_analyst.jsonl"
    resumed = _assessment_cli_host_factory(tmp_path / "hosts", tmp_path / "events")("stride_analyzer", "sonnet", 1.0)
    assert resumed.events_path != first.events_path and resumed.events_path.name == first.events_path.name
    assert first.max_thinking_tokens == 20_000
    unrecorded = _assessment_cli_host_factory(tmp_path / "hosts")("x", "sonnet", 1.0)
    assert unrecorded.events_path is None and unrecorded.max_thinking_tokens is None


def test_controller_host_calls_write_the_short_lived_prompt_cache(tmp_path, monkeypatch):
    """MD-11: a unique exchange prompt is not paid at the one-hour cache-write rate."""
    from orchestrator.orchestration_controller import _assessment_cli_host_factory
    from runtime.analyst_host import ClaudeCliTransport

    monkeypatch.delenv("FORCE_PROMPT_CACHING_5M", raising=False)
    (tmp_path / "hosts").mkdir()
    for events in (tmp_path / "events", None):
        transport = _assessment_cli_host_factory(tmp_path / "hosts", events)("stride_analyzer", "sonnet", 1.0)
        assert transport.environment()["FORCE_PROMPT_CACHING_5M"] == "1"
        # Exchange prompts mark their own cache positions.
        assert transport.cache_blocks
    # Other hosts keep the login's default TTL and the host's own cache markers.
    other = ClaudeCliTransport(tmp_path / "work")
    assert "FORCE_PROMPT_CACHING_5M" not in other.environment() and not other.cache_blocks


class _MergerJobs:
    """Answers each merger exchange with one decision per supplied group, as the merger would."""

    def __init__(self, action="keep", reply=None):
        self.action, self.reply, self.requests = action, reply, []

    def execute(self, **request):
        self.requests.append(request)
        groups = request["context"]["candidate_groups"]
        decisions = [
            {"group_id": group["group_id"], "action": self.action, "member_indices": [0, 1], "rationale": "Same sink."}
            | ({"merge_target_index": 0} if self.action == "merge" else {})
            for group in groups
        ]
        artifact = self.reply or {"version": 2, "generated_at": "now", "model": "test", "decisions": decisions}
        request["validate"](artifact, [])
        return artifact


def _merge_groups(count):
    member = {"component_id": "edge", "title": "Unvalidated input"}
    return [
        {"group_id": f"G-{index:08x}", "member_count": 2, "members": [member, dict(member)]} for index in range(count)
    ]


@pytest.mark.parametrize("count, exchanges", [(1, 1), (controller.MERGE_REVIEW_GROUPS + 1, 2)])
def test_merge_review_decides_every_group_in_bounded_tool_less_exchanges(count, exchanges):
    jobs = _MergerJobs(action="merge")
    progress = []
    decisions = controller._assessment_merge_review(jobs, "verified", _merge_groups(count), progress=progress.append)
    assert len(jobs.requests) == exchanges
    assert all(r["role"] == "threat_merger" and r["allowed_sources"] == frozenset() for r in jobs.requests)
    assert sorted(d["group_id"] for d in decisions) == [g["group_id"] for g in _merge_groups(count)]
    assert all(line.startswith("Reviewing merge candidates (verified,") for line in progress)


def test_each_merge_review_stage_has_its_own_job_selector():
    """Two reviews of one run with the same selector would share one stored answer."""
    selectors, group = set(), {**_merge_groups(1)[0], "group_id": "GV-0a1b2c3d"}
    for stage in ("merge", "repeat-merge", "late-merge"):
        jobs = _MergerJobs(action="merge")
        controller._assessment_merge_review(jobs, "verified", [group], progress=lambda line: None, stage=stage)
        selectors.add(jobs.requests[0]["selector"])
    assert len(selectors) == 3


def test_merge_review_rejects_a_decision_set_that_omits_a_group():
    """The rejection is a correction the exchange returns to the merger, not the end of the run."""
    from runtime.assessment_host import Rejection

    reply = {"version": 2, "generated_at": "now", "model": "test", "decisions": []}
    with pytest.raises(Rejection, match="omits candidate groups") as raised:
        controller._assessment_merge_review(_MergerJobs(reply=reply), "verified", _merge_groups(2), progress=print)
    assert isinstance(raised.value, ValueError)


@pytest.mark.parametrize(
    "asset, name, description",
    [
        ({"name": "Customer order history", "description": None}, "Customer order history", "Customer order history."),
        ({"name": "Signing keys", "description": "  "}, "Signing keys", "Signing keys."),
        (
            {"name": "Payment " + "authorization records of every merchant account " * 3, "description": "Kept."},
            None,
            "Kept.",
        ),
        ({"name": "Session tokens", "description": "Bearer tokens."}, "Session tokens", "Bearer tokens."),
    ],
)
def test_architecture_assets_fit_the_legacy_asset_fragment(asset, name, description):
    fitted = controller._assessment_asset_fields(dict(asset, id="asset-a", classification="Internal"))
    assert len(fitted["name"]) <= controller.ASSET_NAME_CHARS
    assert fitted["name"] == (name or fitted["name"]) and not fitted["name"].endswith(" of")
    assert fitted["description"] == description


@pytest.mark.parametrize("repositories, keep, kept", [(1, False, True), (2, False, False), (2, True, True)])
def test_a_sole_repository_keeps_its_run_files(tmp_path, repositories, keep, kept):
    workspace = tmp_path / "render"
    workspace.mkdir()
    (workspace / ".threats-merged.json").write_text("{}", encoding="utf-8")
    controller._assessment_discard_workspace(workspace, repositories, {"keep_runtime_files": keep})
    assert workspace.is_dir() is kept


def test_an_interrupted_assessment_exits_without_a_traceback(monkeypatch, capsys):
    def interrupted(argv):
        raise KeyboardInterrupt

    monkeypatch.setattr(controller, "assess_repositories", interrupted)
    assert controller.assess_main(["--repo", "x", "--output", "y"]) == 130
    captured = capsys.readouterr()
    assert "⏸ Assessment interrupted" in captured.err and "Traceback" not in captured.err


@pytest.mark.parametrize("reason, wording", [("citation", "cites a different source"), ("unread", "was not read")])
def test_rejected_analysis_explains_component_file_and_recovery(monkeypatch, capsys, tmp_path, reason, wording):
    from runtime.assessment_host import ModelAnswerFailure, Rejection

    rejection = Rejection(
        "STRIDE investigation is incomplete",
        [],
        surface_issues=[
            {"file": "routes/dataExport.ts", "line": 26, "reason": reason},
        ],
    )
    error = ModelAnswerFailure(
        "job-private stride:component-private:10/24: technical detail", attempts=3, rejection=rejection
    )
    error.assessment_job = {
        "role": "stride_analyzer",
        "selector": "stride:component-private:10/24",
        "label": "HTTP server\n\x1b[31m",
    }
    error.diagnostic_path = tmp_path / "events.jsonl"

    def rejected(argv):
        raise error

    monkeypatch.setattr(controller, "assess_repositories", rejected)
    assert controller.assess_main(["--repo", "x", "--output", str(tmp_path / "out")]) == 1
    output = capsys.readouterr().err
    assert "Threat analysis" in output and "component HTTP server" in output
    assert "batch 10 of 24" in output and "after 3 attempts" in output
    assert "routes/dataExport.ts:26" in output and wording in output
    assert "--resume" in output and "read the diagnostics first" in output
    assert str(error.diagnostic_path) in output
    assert all(value not in output for value in ("job-private", "component-private", "Traceback", "\x1b"))


def test_interrupted_rate_limit_reports_cause_and_resume_action(monkeypatch, capsys):
    def interrupted(argv):
        controller._AssessmentProgress.note_retry("model call failed (rate_limit); repeating it in 15 s (attempt 2)")
        raise KeyboardInterrupt

    monkeypatch.setattr(controller, "assess_repositories", interrupted)
    assert controller.assess_main(["--repo", "x", "--output", "y"]) == 130
    error = capsys.readouterr().err
    assert "provider rate limit" in error
    assert "--resume" in error


def test_architecture_failure_names_repository_without_exchange_counters(monkeypatch, capsys):
    from runtime.assessment_host import ModelAnswerFailure, Rejection

    error = ModelAnswerFailure(
        "A rejected draft",
        attempts=1,
        rejection=Rejection("Invalid flow group", ["different receiving endpoints"]),
        calls_used=6,
        read_rounds=5,
    )
    error.assessment_job = {
        "role": "architecture_analyst",
        "subject": "Repository",
        "label": "shop",
        "selector": "local-architecture:repo-private",
    }

    def rejected(argv):
        raise error

    monkeypatch.setattr(controller, "assess_repositories", rejected)
    assert controller.assess_main(["--repo", "x", "--output", "y"]) == 1
    output = capsys.readouterr().err
    assert "Architecture could not produce" in output
    assert "repository shop" in output and "component" not in output
    assert "after 1 attempt" in output and "1 attempts" not in output
    assert "exchanges" not in output and "source-read rounds" not in output
    assert "different receiving endpoints" in output and "repo-private" not in output


def test_a_schema_violation_stop_names_the_location_rule_and_check(monkeypatch, capsys):
    """The stop shows the failing field and the Analyzer check, not the schema and instance dump."""
    import jsonschema
    from runtime import assessment_host as host

    schema = {"type": "object", "additionalProperties": False, "properties": {"scheme": {"type": "string"}}}

    def violated(argv):
        jsonschema.validate({"scheme": "none", "public": True}, schema)

    monkeypatch.setattr(controller, "assess_repositories", violated)
    assert controller.assess_main(["--repo", "x", "--output", "y"]) == 1
    output = " ".join(capsys.readouterr().err.split())
    assert (
        "a result violates its schema at $: Additional properties are not allowed ('public' was unexpected)"
        " (schema rule additionalProperties)" in output
    )
    assert "Failed validating" not in output and "On instance" not in output

    def refused(argv):
        host._prompt({"context": {}, "source_slices": []}, max_context_bytes=1)

    monkeypatch.setattr(controller, "assess_repositories", refused)
    assert controller.assess_main(["--repo", "x", "--output", "y"]) == 1
    output = " ".join(capsys.readouterr().err.split())
    assert "Check render (scripts/runtime/assessment_host.py:" in output


def test_exhausted_usage_window_is_not_reported_as_rate_limit(monkeypatch, capsys, tmp_path):
    from runtime.analyst_host import TransportError

    def exhausted(argv):
        raise TransportError("untrusted host diagnostic", reason="rate_limit", retry_after_s=3600, usage_window=True)

    monkeypatch.setattr(controller._AssessmentProgress, "path", tmp_path / "progress.jsonl")
    monkeypatch.setattr(controller._AssessmentProgress, "max_parallel", 4)
    monkeypatch.setattr(controller, "assess_repositories", exhausted)
    assert controller.assess_main(["--repo", "x", "--output", "y"]) == controller.ASSESS_PAUSED_EXIT
    error = capsys.readouterr().err
    assert "usage limit reached" in error and re.search(r"after \d\d:\d\d", error) and "--resume" in error
    assert "rate limit" not in error and "--max-parallel" not in error
    assert "untrusted host diagnostic" not in error


@pytest.mark.parametrize("reset", [None, 3600])
def test_persistent_rate_limit_reports_action_without_raw_host_text(monkeypatch, capsys, tmp_path, reset):
    from runtime.analyst_host import TransportError

    def rate_limited(argv):
        raise TransportError("untrusted host diagnostic", reason="rate_limit", usd=0.0, retry_after_s=reset)

    path = tmp_path / "progress.jsonl"
    monkeypatch.setattr(controller._AssessmentProgress, "path", path)
    monkeypatch.setattr(controller, "assess_repositories", rate_limited)
    assert controller.assess_main(["--repo", "x", "--output", "y"]) == controller.ASSESS_PAUSED_EXIT
    error = capsys.readouterr().err
    assert "provider rate limit" in error and "--resume" in error
    assert "untrusted host diagnostic" not in error
    assert "finished steps are kept" in error
    assert bool(re.search(r"after \d\d:\d\d", error)) is (reset is not None)
    record = json.loads(path.read_text().splitlines()[-1])
    assert record["status"] == "paused" and record["resumable"] is True


@pytest.mark.parametrize(
    ("parallel", "advice"), [(4, "--max-parallel 2 (this run used 4)"), (3, "--max-parallel 1"), (1, None)]
)
def test_a_rate_limit_stop_advises_fewer_parallel_jobs_in_a_new_run(monkeypatch, capsys, parallel, advice):
    """The setting is part of the run's identity, so the advice is a new run, not --resume."""
    from runtime.analyst_host import TransportError

    def rate_limited(argv):
        controller._AssessmentProgress.max_parallel = parallel
        raise TransportError("host text", reason="rate_limit", usd=0.0)

    monkeypatch.setattr(controller, "assess_repositories", rate_limited)
    assert controller.assess_main(["--repo", "x", "--output", "y"]) == controller.ASSESS_PAUSED_EXIT
    error = capsys.readouterr().err
    if advice is None:
        assert "--max-parallel" not in error
    else:
        assert advice in error and "without --resume" in error and "finished steps are reused" in error


@pytest.mark.parametrize("names", [("edge", "service"), ("west", "east")])
def test_boundary_jobs_answer_from_their_preloaded_cited_source(tmp_path, names):
    """A crossing's cited source reaches the first packet, so no call only requests it."""
    from tests.test_multi_repo_boundaries import crossing_input

    scope, components, receipt, flows, context = crossing_input(tmp_path, names=names)
    architecture = dict(components=components, finalization=receipt, data_flows=flows)
    host = BoundaryHost()
    jobs = AssessmentJobs(
        scope,
        scope.output / ".assessment/jobs",
        AssessmentBudget(1, 0.05, 20, 60),
        lambda role, ceiling: host,
        lambda: False,
        lambda: None,
    )
    assessment, candidates = controller._assessment_boundary_candidates(
        scope, jobs, architecture, context, "standard", progress=lambda text: None
    )
    assert assessment["signals"] and host.calls == len(assessment["signals"])
    assert len(candidates["dispositions"]) == len(assessment["signals"])


@pytest.mark.parametrize("line", [900, 1500])
def test_stride_and_review_jobs_receive_the_source_their_context_cites(tmp_path, line):
    """A cited control line and every finding anchor arrive with the first packet, never through a read-only call."""
    roots = [tmp_path / "edge", tmp_path / "service"]
    for root in roots:
        checkout(root)
    path = roots[1] / "app.py"
    path.write_text(path.read_text() + "value = request.args['input']\n" * 1600)
    scope = admit([str(r) for r in roots], str(tmp_path / "out"))
    host = Host(scope)
    jobs = AssessmentJobs(
        scope,
        scope.output / ".assessment/jobs",
        AssessmentBudget(2, 0.05, 60, 120),
        host.factory,
        lambda: False,
        lambda: None,
    )
    architecture = controller._assessment_architecture(scope, jobs, progress=lambda text: None)
    rid = next(r.repository_id for r in scope.repositories if r.root == roots[1])
    component = next(c for c in architecture["components"]["components"] if c["repository_ids"] == [rid])
    # A control cites a line far from every investigation target window.
    controls = [
        dict(
            domain="Input Boundary Validation Controls",
            control="Request Validation",
            effectiveness="Partial",
            assessment="The handler reads a request parameter directly.",
            component_ids=[component["id"]],
            evidence=[
                dict(repository_id=rid, file="app.py", line=line, sha256=hashlib.sha256(path.read_bytes()).hexdigest())
            ],
        )
    ]
    calls = len(host.calls)
    controller._assessment_stride(scope, jobs, architecture, controls, [], progress=lambda text: None)
    packets = list(zip(host.calls[calls:], host.packets[calls:]))
    stride = [
        slices
        for (role, ctx), slices in packets
        if role == "stride_analyzer" and ctx["component"]["id"] == component["id"]
    ]
    assert stride and all(any(key[:2] == (rid, "app.py") and key[2] <= line <= key[3] for key in s) for s in stride)
    reviews = [slices for (role, _), slices in packets if role == "evidence_verifier"]
    assert reviews and all(reviews)


def test_stride_batches_reserve_the_full_codex_request(tmp_path, monkeypatch):
    from contexts import multi_repo_analysis as analysis
    from runtime.assessment_host import _prompt, host_schema, instructions_with_rules, read_slice, response_schema

    from appsec_analyzer import codex_cli

    roots = [tmp_path / "edge", tmp_path / "service"]
    for root in roots:
        checkout(root)
        source = root / "app.py"
        source.write_text(source.read_text() + "value = request.args['input']\n" * 1600)
    scope = admit([str(r) for r in roots], str(tmp_path / "out"))
    host = Host(scope)
    jobs = AssessmentJobs(
        scope,
        scope.output / ".assessment/jobs",
        AssessmentBudget(2, 0.05, 60, 120),
        host.factory,
        lambda: False,
        lambda: None,
    )
    architecture = controller._assessment_architecture(scope, jobs, progress=lambda text: None)
    jobs.prompt_capacity = codex_cli.prompt_capacity
    # Keep the same pressure on packet space after adding the native output
    # schema to admission. A fixed instruction count would now leave less
    # room than the mandatory context itself, before batching any sources.
    output_schema = codex_cli.CodexSchema(
        host_schema(response_schema(analysis.contract("multi-repo-stride.schema.json")))
    )
    output_bytes = len(json.dumps(output_schema.schema, separators=(",", ":")).encode())
    lens_policy = "policy " * ((codex_cli.MAX_REQUEST_BYTES - 44_000) // 7 - (output_bytes + 6) // 7)
    monkeypatch.setattr(analysis, "analysis_lenses", lambda *args: ([], lens_policy))
    observed = []

    class Captured(Exception):
        pass

    def capture(**job):
        assert job["role"] == "stride_analyzer"
        system = instructions_with_rules(job["instructions"], job["schema"])
        schema = host_schema(response_schema(job["schema"]))
        slices = [read_slice(scope, *key) for key in job["preload"]]
        prompt = _prompt({"context": job["context"], "source_slices": slices, "source_reads_remaining": 12})
        assert len(prompt.encode()) <= codex_cli.prompt_capacity(system, schema)
        capacity = codex_cli.prompt_capacity(system, schema)
        assert 15_000 < capacity < 45_000
        total = len(prompt.encode()) + len(codex_cli._instructions(system).encode())
        total += len(json.dumps(codex_cli.CodexSchema(schema).schema, separators=(",", ":")).encode())
        assert total <= codex_cli.MAX_REQUEST_BYTES
        assert slices  # The request must still contain real source windows.
        assert "Selected analysis lenses:" in system and lens_policy in system
        observed.append(job)
        raise Captured

    monkeypatch.setattr(jobs, "execute", capture)
    with pytest.raises(Captured):
        controller._assessment_stride(scope, jobs, architecture, [], [], progress=lambda text: None)
    assert observed and observed[0]["context"]["investigation_targets"]


def test_api_hosts_bound_packets_by_their_request_limit():
    from runtime.assessment_host import MAX_CONTEXT_BYTES, context_capacity

    from appsec_analyzer import codex_cli
    from appsec_analyzer.profiles import api_profile

    def settings(model, **changes):
        values = dict(
            adapter="openai",
            model=model,
            input_usd_per_million=1.0,
            output_usd_per_million=2.0,
            price_revision="2026-10-17",
            model_output_limit=4096,
        )
        return {**values, **changes}

    run_profile = {"adapter": "openai", "models": {"stride_analyzer": settings("a"), "threat_merger": settings("b")}}
    capacity = controller._host_prompt_capacity(run_profile, api_profile(run_profile["models"]["stride_analyzer"]))
    # The shared packet limit alone exceeds the API body limit after instructions.
    assert context_capacity("x" * 20_000, {"type": "object"}, capacity) < MAX_CONTEXT_BYTES
    assert capacity("x" * 20_000, {}) < 240_000 - 20_000
    assert controller._host_prompt_capacity({"adapter": "codex-cli"}, None) is codex_cli.prompt_capacity
    assert controller._host_prompt_capacity(None, None) is None


def _control_scope(tmp_path, names, count=6):
    roots = [tmp_path / name for name in names[:2]]
    for root in roots:
        checkout(root)
    for index in range(count):
        (roots[index % 2] / f"{names[2]}_{index}.py").write_text("value = 1\nassert value > 0\n")
    scope = admit([str(root) for root in roots], str(tmp_path / "out"))
    components = []
    for index in range(count):
        repo = next(repo for repo in scope.repositories if repo.root == roots[index % 2])
        path = f"{names[2]}_{index}.py"
        components.append(
            dict(
                id="component-" + hashlib.sha256(path.encode()).hexdigest()[:16],
                name=f"Service {index}",
                description="A service with its own source file.",
                tier="application",
                repository_ids=[repo.repository_id],
                paths=[
                    dict(
                        repository_id=repo.repository_id, path=path, sha256=hashlib.sha256(repo.files[path]).hexdigest()
                    )
                ],
            )
        )
    return scope, dict(
        components=dict(components=components),
        finalization=dict(
            component_inventory_fingerprint="sha256:" + hashlib.sha256(json.dumps(components).encode()).hexdigest()
        ),
        data_flows=dict(data_flows=[]),
    )


def test_a_control_job_for_a_component_that_owns_more_files_than_the_packet_holds_folds_them(tmp_path):
    """An application that owns a whole source tree still gets its control job within the packet."""
    roots = [tmp_path / "core", tmp_path / "other"]
    for root in roots:
        checkout(root)
    names = [f"lib/area{i // 500}/group{i // 50:03d}/module_{i:05d}.py" for i in range(4_000)]
    for name in names:
        (roots[0] / name).parent.mkdir(parents=True, exist_ok=True)
        (roots[0] / name).write_text("value = 1\nassert value > 0\n")
    scope = admit([str(root) for root in roots], str(tmp_path / "out"))
    repo = next(repo for repo in scope.repositories if repo.root == roots[0])
    paths = [
        dict(repository_id=repo.repository_id, path=name, sha256=hashlib.sha256(repo.files[name]).hexdigest())
        for name in ["app.py", *names]
    ]
    component = dict(
        id="component-" + "c" * 16,
        name="Core",
        description="An application that owns its whole source tree.",
        tier="application",
        repository_ids=[repo.repository_id],
        paths=paths,
    )
    architecture = dict(
        components=dict(components=[component]),
        finalization=dict(
            component_inventory_fingerprint="sha256:" + hashlib.sha256(json.dumps([component]).encode()).hexdigest()
        ),
        data_flows=dict(data_flows=[]),
    )

    class OneRead(Host):
        def invoke(self, role, prompt):
            reply = super().invoke(role, prompt)
            if reply.payload["action"] == "read":
                reply.payload["reads"] = [row for row in reply.payload["reads"] if row["path"] == "app.py"]
            return reply

    host = OneRead(scope)
    budget = AssessmentBudget(2, 0.05, 60, 6000)
    budget.plan_completion()
    jobs = AssessmentJobs(scope, scope.output / ".assessment/jobs", budget, host.factory, lambda: False, lambda: None)
    controls = controller._assessment_controls(scope, jobs, architecture, progress=lambda text: None)
    assert [row["component_ids"] for row in controls] == [[component["id"]]]
    shown = host.calls[0][1]["component"]
    assert shown["omitted_paths"] == sum(row["files"] for row in shown["folded_paths"]) > 0
    assert {row["repository_id"] for row in shown["folded_paths"]} == {repo.repository_id}
    assert len(shown["paths"]) + shown["omitted_paths"] == len(paths)


@pytest.mark.parametrize("names", [("edge", "service", "unit"), ("gateway", "worker", "handler")])
@pytest.mark.parametrize("parallel", [2, 4])
def test_controls_overlap_within_the_limit_keep_order_and_reuse_receipts(tmp_path, names, parallel):
    import threading

    scope, architecture = _control_scope(tmp_path, names)
    components = architecture["components"]["components"]
    positions = {component["id"]: index for index, component in enumerate(components)}
    barrier = threading.Barrier(parallel)
    second_finished = threading.Event()
    lock = threading.Lock()
    started, finished = set(), []
    running, peak = [0], [0]

    class ParallelHost(Host):
        def invoke(self, role, prompt):
            packet = json.loads(prompt.split(f"<<<{MARKER}\n")[1].split(f"\n{MARKER}>>>")[0])
            component = packet["context"]["component"]
            index = positions[component["id"]]
            with lock:
                first = index not in started
                started.add(index)
                running[0] += 1
                peak[0] = max(peak[0], running[0])
            try:
                if first and index < parallel:
                    barrier.wait(5)
                if index == 0:
                    assert second_finished.wait(5), "Control jobs must overlap"
                with lock:
                    reply = super().invoke(role, prompt)
                    if reply.payload["action"] == "complete":
                        finished.append(index)
                        if index == 1:
                            second_finished.set()
                    # Every supplied slice stays inside this component's source selection.
                    allowed = {(p["repository_id"], p["path"]) for p in component["paths"]}
                    assert all((s["repository_id"], s["path"]) in allowed for s in packet["source_slices"])
                    return reply
            finally:
                with lock:
                    running[0] -= 1

    host = ParallelHost(scope)
    budget = AssessmentBudget(2, 0.05, 60, 6000, max_parallel=parallel)
    budget.plan_completion()
    jobs = AssessmentJobs(scope, scope.output / ".assessment/jobs", budget, host.factory, lambda: False, lambda: None)
    controls = controller._assessment_controls(scope, jobs, architecture, progress=lambda text: None)
    assert peak[0] == parallel and finished.index(1) < finished.index(0)
    assert [row["component_ids"] for row in controls] == [[component["id"]] for component in components]
    assert len(list(jobs.directory.glob("*.receipt.json"))) == len(components)
    assert budget.calls == len(host.calls) == 2 * len(components)
    assert budget.spent_usd == pytest.approx(0.01 * budget.calls) and not budget.failed

    def no_new_host(role, ceiling):
        pytest.fail("Accepted control jobs must be reused")

    resumed = AssessmentJobs(scope, jobs.directory, budget, no_new_host, lambda: False, lambda: None)
    assert controller._assessment_controls(scope, resumed, architecture, progress=lambda text: None) == controls
    assert resumed.timing["control_analyst"]["reused"] == len(components)
    assert budget.calls == len(host.calls)


@pytest.mark.parametrize("outcome", ["empty", "foreign_evidence", "cancelled", "budget"])
def test_parallel_controls_preserve_empty_results_and_fail_closed(tmp_path, outcome):
    from runtime.analyst_host import HostCancelled
    from runtime.multi_repo_discovery import BudgetExhausted

    scope, architecture = _control_scope(tmp_path, ("front", "back", "check"))
    components = architecture["components"]["components"]

    class ControlledHost(Host):
        def invoke(self, role, prompt):
            reply = super().invoke(role, prompt)
            if reply.payload["action"] == "complete":
                if outcome == "empty":
                    reply.payload["artifact"]["security_controls"] = []
                elif outcome == "foreign_evidence":
                    control = reply.payload["artifact"]["security_controls"][0]
                    other = next(c for c in components if c["id"] not in control["component_ids"])
                    row = other["paths"][0]
                    control["evidence"] = [
                        dict(repository_id=row["repository_id"], file=row["path"], line=2, sha256=row["sha256"])
                    ]
            return reply

    host = ControlledHost(scope)
    budget = AssessmentBudget(2, 0.05, 60, 6000)
    budget.plan_completion()
    if outcome == "budget":
        budget.spent_usd = budget.max_usd
    jobs = AssessmentJobs(
        scope, scope.output / ".assessment/jobs", budget, host.factory, lambda: outcome == "cancelled", lambda: None
    )
    if outcome == "empty":
        assert controller._assessment_controls(scope, jobs, architecture, progress=lambda text: None) == []
        assert len(list(jobs.directory.glob("*.receipt.json"))) == len(components)
    else:
        error = {"foreign_evidence": ExchangeError, "cancelled": HostCancelled, "budget": BudgetExhausted}[outcome]
        with pytest.raises(error):
            controller._assessment_controls(scope, jobs, architecture, progress=lambda text: None)
        assert not list(jobs.directory.glob("*.receipt.json"))
        if outcome != "foreign_evidence":
            assert host.calls == []
    assert not budget.failed and jobs.gaps == []


def test_interrupted_parallel_controls_reuse_accepted_jobs(tmp_path):
    import threading

    from runtime.analyst_host import HostCancelled

    scope, architecture = _control_scope(tmp_path, ("public", "internal", "route"))
    interrupted = architecture["components"]["components"][1]["id"]
    accepted = threading.Event()
    directory = scope.output / ".assessment/jobs"

    def checkpoint():
        if any(directory.glob("*.receipt.json")):
            accepted.set()

    class InterruptedHost(Host):
        def invoke(self, role, prompt):
            packet = json.loads(prompt.split(f"<<<{MARKER}\n")[1].split(f"\n{MARKER}>>>")[0])
            if packet["context"]["component"]["id"] == interrupted:
                assert accepted.wait(5), "Another control job must finish before the interruption"
                raise HostCancelled("Control assessment interrupted")
            return super().invoke(role, prompt)

    budget = AssessmentBudget(2, 0.05, 60, 6000)
    budget.plan_completion()
    jobs = AssessmentJobs(scope, directory, budget, InterruptedHost(scope).factory, lambda: False, checkpoint)
    with pytest.raises(HostCancelled):
        controller._assessment_controls(scope, jobs, architecture, progress=lambda text: None)
    receipts = {path.name: path.read_bytes() for path in directory.glob("*.receipt.json")}
    assert 0 < len(receipts) < 6 and not budget.failed
    calls = budget.calls
    host = Host(scope)
    resumed = AssessmentJobs(scope, directory, budget, host.factory, lambda: False, checkpoint)
    controls = controller._assessment_controls(scope, resumed, architecture, progress=lambda text: None)
    assert [row["component_ids"] for row in controls] == [[c["id"]] for c in architecture["components"]["components"]]
    assert budget.calls - calls == len(host.calls) == 2 * (6 - len(receipts))
    assert all((directory / name).read_bytes() == content for name, content in receipts.items())
    assert resumed.timing["control_analyst"]["reused"] == len(receipts)


def test_control_and_stride_contexts_omit_path_hashes_and_controls_answer_in_one_call(tmp_path):
    roots = [tmp_path / "edge", tmp_path / "service"]
    for root in roots:
        checkout(root)
    scope = admit([str(r) for r in roots], str(tmp_path / "out"))
    host = Host(scope)
    jobs = AssessmentJobs(
        scope,
        scope.output / ".assessment/jobs",
        AssessmentBudget(2, 0.05, 60, 120),
        host.factory,
        lambda: False,
        lambda: None,
    )
    architecture = controller._assessment_architecture(scope, jobs, progress=lambda text: None)
    controls = controller._assessment_controls(scope, jobs, architecture, progress=lambda text: None)
    controller._assessment_stride(scope, jobs, architecture, controls, [], progress=lambda text: None)
    roles = [role for role, _ in host.calls]
    assert roles.count("control_analyst") == len(architecture["components"]["components"])
    model_components = [
        component
        for role, ctx in host.calls
        if role in ("control_analyst", "evidence_verifier")
        for component in [ctx["component"], *ctx.get("incident_components", [])]
    ]
    assert model_components and all("sha256" not in row for c in model_components for row in c["paths"])
    # The survey lists each path once, by owner, in readable_sources instead.
    surveyed = [ctx for role, ctx in host.calls if role == "stride_analyzer"]
    assert surveyed and not any(
        "paths" in c for ctx in surveyed for c in [ctx["component"], *ctx["incident_components"]]
    )
    # Acceptance still sees the full inventory: the controller's own components keep their hashes.
    assert all(row["sha256"] for c in architecture["components"]["components"] for row in c["paths"])


@pytest.mark.parametrize("count", [6, 9])
@pytest.mark.parametrize("max_parallel", [1, 2, 4])
def test_components_run_concurrently_within_the_limit_and_keep_order(tmp_path, count, max_parallel):
    """Configured parallel work preserves the order of results and warnings."""
    import threading
    import time

    roots = [tmp_path / "edge", tmp_path / "service"]
    for root in roots:
        checkout(root)
    scope = admit([str(r) for r in roots], str(tmp_path / "out"))
    jobs = AssessmentJobs(
        scope,
        scope.output / ".assessment/jobs",
        AssessmentBudget(2, 0.05, 60, 120, max_parallel=max_parallel),
        Host(scope).factory,
        lambda: False,
        lambda: None,
    )
    lock = threading.Lock()
    running, peak = [0], [0]

    def analyze(position, component, view):
        with lock:
            running[0] += 1
            peak[0] = max(peak[0], running[0])
        # Later components finish first.
        time.sleep(0.02 * (count - position))
        view.notes.append(f"note {component}")
        with lock:
            running[0] -= 1
        return f"document {component}", f"review {component}"

    names = [f"c{n}" for n in range(count)]
    results = controller._assessment_components_concurrently(jobs, names, analyze)
    assert peak[0] == max_parallel
    assert results == [(f"document {n}", f"review {n}") for n in names]
    assert jobs.notes == [f"note {n}" for n in names]


def test_deferred_reviews_retry_in_queue_order_and_update_only_their_own_batches(tmp_path):
    roots = [tmp_path / "edge", tmp_path / "service"]
    for root in roots:
        checkout(root)
    scope = admit([str(root) for root in roots], str(tmp_path / "out"))
    jobs = AssessmentJobs(
        scope,
        scope.output / ".assessment/jobs",
        AssessmentBudget(2, 0.05, 60, 120, max_parallel=1),
        Host(scope).factory,
        lambda: False,
        lambda: None,
    )
    jobs.gaps.extend(
        [
            {"selector": "a", "budget": True},
            {"selector": "b", "budget": True},
            {"selector": "other", "budget": True},
            {"selector": "a", "budget": False},
        ]
    )

    def result(order, position, batch, name):
        def retry(view):
            view.notes.append(name)
            return {"decisions": [name]}

        parts = ({"decisions": ["first"]}, {"decisions": ["second"]})
        deferred = controller._DeferredReview(order, position, batch, name, name, retry)
        return controller._ComponentSurveyResult({}, {}, None, parts, (deferred,), None)

    results = [result(1, 1, 1, "a"), result(0, 2, 0, "b")]
    controller._retry_deferred_reviews(jobs, results, lambda _: None)
    assert jobs.notes == ["b", "a"]
    assert jobs.gaps == [{"selector": "other", "budget": True}, {"selector": "a", "budget": False}]
    assert results[0].review["decisions"] == ["first", "a"]
    assert results[1].review["decisions"] == ["b", "second"]


def test_a_components_review_batches_run_side_by_side_and_keep_their_order(tmp_path):
    import threading
    import time

    roots = [tmp_path / "edge", tmp_path / "service"]
    for root in roots:
        checkout(root)
    scope = admit([str(r) for r in roots], str(tmp_path / "out"))
    jobs = AssessmentJobs(
        scope,
        scope.output / ".assessment/jobs",
        AssessmentBudget(2, 0.05, 60, 120, max_parallel=3),
        Host(scope).factory,
        lambda: False,
        lambda: None,
    )
    lock, running, peak = threading.Lock(), [0], [0]

    def reviewer(number):
        def run(view):
            with lock:
                running[0] += 1
                peak[0] = max(peak[0], running[0])
            # Later batches finish first.
            time.sleep(0.02 * (5 - number))
            view.notes.append(f"note {number}")
            with lock:
                running[0] -= 1
            return f"part {number}"

        return run

    assert controller._assessment_review_batches(jobs, [reviewer(n) for n in range(5)]) == [
        f"part {n}" for n in range(5)
    ]
    assert peak[0] == 3 and jobs.notes == [f"note {n}" for n in range(5)]
    # A single batch needs no pool.
    assert controller._assessment_review_batches(jobs, [reviewer(0)]) == ["part 0"]


def test_a_failed_component_admits_no_further_job_and_is_raised(tmp_path):
    import threading

    roots = [tmp_path / "edge", tmp_path / "service"]
    for root in roots:
        checkout(root)
    scope = admit([str(r) for r in roots], str(tmp_path / "out"))
    jobs = AssessmentJobs(
        scope,
        scope.output / ".assessment/jobs",
        AssessmentBudget(2, 0.05, 60, 120),
        Host(scope).factory,
        lambda: False,
        lambda: None,
    )
    failed = threading.Event()
    started = []

    def analyze(position, component, view):
        if position == 1:
            failed.set()
            raise ExchangeError("first component failed")
        failed.wait(5)
        # A job requested after the failure never starts.
        view.execute(
            role="r",
            selector=component,
            instructions="",
            context={},
            schema={},
            allowed_sources=frozenset(),
            validate=None,
        )
        started.append(component)

    with pytest.raises(ExchangeError, match="first component failed"):
        controller._assessment_components_concurrently(jobs, ["a", "b", "c", "d", "e"], analyze)
    assert started == []
