"""Offline contracts for depth, evidence and publication of reviewed injection inputs."""

import hashlib
import json
import subprocess
import sys
from dataclasses import replace

import pytest
import yaml
from contexts import multi_repo_analysis as analysis
from exporters.export_sarif import _build_result, build_sarif
from model.build_threat_model_yaml import build_threats
from model.case_outcomes import exclude_fixed_inputs
from model.finalize_component_inventory import component_inventory_fingerprint
from orchestrator import orchestration_controller as controller
from orchestrator.assessment_workspace import Namespaces
from renderers.compose_threat_model import _code_check_card, _injection_card, _test_case_result
from runtime import assessment_host as host
from shared._injection import INJECTION_CWES, is_injection

from tests.test_assessment_host import REPO, read, view
from tests.test_assessment_jobs import setup
from tests.test_build_threat_model_yaml import ROOT, SCRIPT, _write_min_intermediates
from tests.test_multi_repo_assessment import _component
from tests.test_multi_repo_builder import (
    _assembly,
    build_assessment_model,
    crossing_input,
    merge_assessment,
    stride,
    validate_threat_model_output,
)
from tests.test_promote_verified_abuse_cases import _sidecars, mod
from tests.test_source_auth_scanner import _scan


@pytest.mark.parametrize("depth,rounds,budget", [("quick", 1, 12), ("standard", 3, 24), ("thorough", 6, 48)])
def test_job_depth_and_receipt(tmp_path, depth, rounds, budget):
    requests = []
    for i in range(rounds):
        batch = read()
        batch["reads"] = [
            dict(batch["reads"][0], start_line=j, end_line=j)
            for j in range(2 + i * (budget // rounds), 2 + (i + 1) * (budget // rounds))
        ]
        requests.append(batch)
    jobs, transport, kwargs, _ = setup(
        tmp_path, replies=[*requests, dict(action="complete", reads=[], artifact={"result": "done"})]
    )
    repo = replace(jobs.scope.repositories[0], files={"app.py": b"value = 1\n" * 55})
    jobs.scope = replace(jobs.scope, repositories=(repo,))
    jobs.scope_sha256 = jobs.scope.inventory()["scope_sha256"]
    packets = []
    invoke = transport.invoke

    def capture(*args):
        packets.append(json.loads(args[1].split(host.MARKER)[1]))
        return invoke(*args)

    transport.invoke = capture
    kwargs.update(
        role="evidence_verifier",
        context={"assessment_depth": depth, "findings": [{"cwe": "CWE-089"}]},
        preload=[(REPO, "app.py", 1, 1)],
    )
    result = jobs.exchange(**kwargs)
    assert result.calls == rounds + 1
    assert len(result.source_slices) == budget + 1
    assert [p["source_read_rounds_remaining"] for p in packets] == list(range(rounds, -1, -1))
    assert packets[0]["source_reads_remaining"] == budget
    assert packets[-1]["source_reads_remaining"] == 0 and packets[-1]["completion_required"]
    assert jobs.exchange(**kwargs).artifact == result.artifact and transport.calls == rounds + 1


@pytest.mark.parametrize(
    "role,cwe,expected",
    [("evidence_verifier", "CWE-79", 48), ("evidence_verifier", "CWE-284", 12), ("stride_analyzer", "CWE-79", 12)],
)
def test_completed_job_never_spends_another_call(tmp_path, role, cwe, expected):
    jobs, transport, kwargs, _ = setup(tmp_path)
    kwargs.update(role=role, context={"assessment_depth": "thorough", "findings": [{"cwe": cwe}]})
    invoke = transport.invoke

    def capture(*args):
        assert json.loads(args[1].split(host.MARKER)[1])["source_reads_remaining"] == expected
        return invoke(*args)

    transport.invoke = capture
    jobs.execute(**kwargs)
    assert transport.calls == 1


def test_bad_depth_and_cross_repo_reads_have_no_authority(tmp_path):
    jobs, transport, kwargs, _ = setup(
        tmp_path,
        replies=[
            read("peer.py", "repo-abcdef0123456789"),
            dict(action="complete", reads=[], artifact={"result": "unresolved"}),
        ],
    )
    kwargs.update(role="evidence_verifier", context={"assessment_depth": "unbounded", "findings": [{"cwe": "CWE-79"}]})
    with pytest.raises(host.ExchangeError, match="depth"):
        jobs.exchange(**kwargs)
    assert not transport.calls
    kwargs["context"]["assessment_depth"] = "thorough"
    assert not jobs.exchange(**kwargs).source_slices
    assert transport.calls == 2


def test_caller_hints_respect_depth_and_authority(tmp_path):
    scope = view(tmp_path)
    files = {
        "app.py": b"def fetch(item):\n return lookup(item.order)\n",
        "api.py": b"def service(item):\n return fetch(item)\n",
        "entry.py": b"def route(req):\n return service(req.item)\n",
        "other.py": b"def other(req):\n return fetch(clean(req.item))\n",
        "store.py": b"item.order = message.order\n",
        "clean.py": b"def clean(value):\n return validate(value)\n",
        "private.py": b"return fetch(hidden)\n",
        "test_api.py": b"return fetch(example)\n",
    }
    scope = replace(scope, repositories=(replace(scope.repositories[0], files=files),))
    allowed = frozenset((REPO, f) for f in files if f != "private.py")
    findings = [dict(cwe="CWE-089", evidence=dict(repository_id=REPO, file="app.py", line=2))]

    def paths(depth):
        return {key[1] for key in analysis.injection_leads(scope, findings, allowed, depth)}

    assert paths("quick") == {"api.py"}
    assert paths("standard") == {"api.py", "entry.py", "store.py"}
    assert paths("thorough") == {"api.py", "entry.py", "store.py", "clean.py", "other.py", "app.py"}
    assert is_injection({"cwe": ["CWE-00089"]}) and not is_injection({"cwe": "CWE-089extra"})
    assert not is_injection({"title": "SQL injection"})


@pytest.mark.parametrize("ext,rule", [("kt", "MOBILE-AND-001"), ("dart", "MOBILE-DART-001")])
def test_mobile_sql_is_a_practice(tmp_path, ext, rule):
    (tmp_path / f"Local.{ext}").write_text('db.rawQuery("SELECT * FROM users WHERE id=" + id, null)\n')
    finding = next(f for f in _scan(tmp_path) if f.check_id == rule)
    assert finding.evidence_tier == "insecure-practice"
    schema = yaml.safe_load((ROOT / "schemas/source-auth-findings.schema.yaml").read_text())
    from analyzers.source_auth_scanner import emit_sidecar
    from jsonschema import Draft202012Validator

    sidecar = json.loads(emit_sidecar(tmp_path, [finding], 1).read_text())
    Draft202012Validator(schema).validate(sidecar)


_CITED = {"file": "a.py", "line": 3, "repository_id": "repo-" + "0" * 16, "sha256": "0" * 64}


@pytest.mark.parametrize(
    "source,valid",
    [
        ({"kind": "outside", "reason": "Request body.", "basis": "review", "evidence": [_CITED]}, True),
        ({"kind": "constant", "reason": "Literal.", "evidence": [{"file": "a.py", "line": 3}]}, True),
        ({"kind": "unknown", "reason": "Not established."}, True),
        ({"kind": "untrusted", "reason": "Typo."}, False),
        ({"knd": "unknown", "kind": "unknown", "reason": "Typo."}, False),
        ({"kind": "outside", "reason": "x", "basis": "review", "evidence": [{"file": "a.py", "line": 3}]}, False),
    ],
)
def test_final_yaml_types_the_input_source_of_findings(source, valid):
    from jsonschema import Draft202012Validator

    for name in ("threat-model.output.schema.yaml", "threat-model.output-v2.schema.yaml"):
        schema = yaml.safe_load((ROOT / "schemas" / name).read_text())["properties"]["threats"]["items"]
        errors = list(Draft202012Validator(schema["properties"]["input_source"]).iter_errors(source))
        # v1 keeps older, unqualified citations readable.
        expected = valid or (name.startswith("threat-model.output.") and source.get("basis") == "review")
        assert (not errors) == expected, (name, errors)


@pytest.mark.parametrize("kind", ["unknown", "outside", "constant", "refuted"])
def test_new_abuse_injection_review_before_binding(tmp_path, kind):
    _sidecars(tmp_path)
    scope = view(tmp_path)
    scope = replace(
        scope, repositories=(replace(scope.repositories[0], files={"src/template.ts": b"render(value)\n" * 18}),)
    )
    component = _component(scope, "src/template.ts")
    component["id"] = "backend-api"
    architecture = {
        "components": {"components": [component]},
        "data_flows": {"data_flows": []},
        "finalization": {"component_inventory_fingerprint": component_inventory_fingerprint([component])},
    }

    class Jobs:
        def context_limit(self, *args):
            return host.MAX_CONTEXT_BYTES

        def execute(self, **kw):
            context = kw["context"]
            assert kw["role"] == "evidence_verifier" and context["assessment_depth"] == "thorough"
            assert kw["allowed_sources"] == {(REPO, "src/template.ts")}
            (finding,) = context["findings"]
            decision = dict(
                local_id=finding["local_id"],
                evidence=[finding["evidence"]],
                reason="Reviewed the caller.",
                verdict="verified" if kind == "outside" else "refuted" if kind == "refuted" else "ambiguous",
            )
            if kind != "refuted":
                decision["input_source"] = dict(
                    kind=kind,
                    reason="The review checked each supplied caller.",
                    evidence_indices=[0],
                    values=[
                        dict(
                            name="value", kind=kind, safeguard="absent", flow="Passed to render.", evidence_indices=[0]
                        )
                    ],
                )
            if kind == "outside":
                decision["exploit_conditions"] = {
                    k: dict(reason="The caller shows the condition.", evidence_indices=[0])
                    for k in ("access", "effect", "controls")
                }
            artifact = dict(
                schema_version=2,
                source_scope_sha256=context["source_scope_sha256"],
                component_inventory_fingerprint=context["component_inventory_fingerprint"],
                decisions=[decision],
            )
            kw["validate"](artifact, [dict(component["paths"][0], start_line=1, end_line=18)])
            return artifact

    def review(threat):
        return controller._review_abuse_injection(
            scope, Jobs(), Namespaces(scope), architecture, threat, "thorough", None
        )

    count, _ = mod.promote(tmp_path, review_injection=review)
    merged = json.loads((tmp_path / ".threats-merged.json").read_text())
    verdict = json.loads((tmp_path / ".abuse-case-verdicts.json").read_text())["verdicts"][0]
    assert (verdict["chain_verdict"] == "fully_viable") == (kind == "outside")
    assert count == int(kind != "constant")
    if kind == "refuted":
        t = merged["threats"][-1]
        assert t["evidence_review_contradicted"] == {"reason": "Reviewed the caller."}
        assert t["evidence_tier"] == "insecure-practice" and "evidence_review_unproven" not in t
        assert verdict["step_verdicts"][0]["verdict"] == "refuted"
    elif count:
        t = merged["threats"][-1]
        assert t["input_source"]["kind"] == kind
        assert t["risk"] == ("High" if kind == "outside" else "Medium")
        assert (t["evidence_tier"] == "confirmed-exploitable") == (kind == "outside")
    else:
        assert not verdict["step_verdicts"][0]["matched_finding_id"]
        assert bool(merged.get("untainted_injection_sites")) == (kind == "constant")


def test_low_unknown_and_contradiction_stay_visible(tmp_path):
    _sidecars(tmp_path)
    mod.promote(tmp_path)
    t = json.loads((tmp_path / ".threats-merged.json").read_text())["threats"][-1]
    assert t["risk"] == "Medium" and t["input_source"]["kind"] == "unknown"
    t.update(risk="Low", evidence_check="ambiguous", evidence_basis="ambiguous")
    assert build_threats(dict(threats=[t]))[0]
    t.pop("input_source")
    t["evidence_review_contradicted"] = {"reason": "Every caller checks the value."}
    assert build_threats(dict(threats=[t]))[0]
    assert "contradicts" in _code_check_card(t)
    t.update(risk="High", mitigation_ids=["M-001"])
    result = _build_result(t, {"M-001": {"title": "Change"}}, {})
    assert result["level"] == "none" and result["kind"] == "informational" and "fixes" not in result
    assert result["properties"]["evidenceReviewContradicted"]
    assert not _injection_card(t)
    from exporters.export_sarif import _build_rule

    rule = _build_rule(dict(t, cvss_v4={"base_score": 9.0}), {})
    assert rule["defaultConfiguration"]["level"] == "none"
    assert not {"security-severity", "risk"} & rule["properties"].keys()


@pytest.mark.parametrize("remaining", [False, True])
def test_excluded_verification_locations_leave_the_appendix_counts(remaining):
    ids = ["TCF-001", "TCF-002", "TCF-003"]
    row = dict(
        component_id="api",
        aspect="InputVal",
        test_case_id="TC-INPUT-01",
        finding_ids=ids,
        outcome="finding",
        reason="weakness at 2 of 2 candidate locations",
        candidates=dict(applicable=2, weaknesses=2, rejected=0, evidenced=0, undecidable=0, unexamined=0),
    )
    pilot = dict(
        results=[row],
        findings=[dict(id=k) for k in ids],
        outcome_inputs={
            "api": {
                "TC-INPUT-01": [
                    dict(status="weakness", origin="model", confirmed=False, finding_ids=links)
                    for links in [ids[:2], ids[1:]]
                ]
            }
        },
    )
    exclude_fixed_inputs(pilot, set(ids[:2] if remaining else ids))
    assert row["finding_ids"] == (ids[2:] if remaining else [])
    assert row["candidates"]["weaknesses"] == int(remaining)
    assert row["outcome"] == ("finding" if remaining else "no_finding")
    assert ("Fails at" in _test_case_result(row)) == remaining


def test_excluded_sites_reach_cli_yaml(tmp_path):
    repo = tmp_path / "repo"
    out = tmp_path / "out"
    repo.mkdir()
    out.mkdir()
    _write_min_intermediates(out)
    target = out / ".threats-merged.json"
    merged = json.loads(target.read_text())
    ref = dict(file="app.py", line=1)
    source = dict(
        kind="constant",
        basis="review",
        reason="Only hardcoded values are used here.",
        evidence=[ref],
        values=[dict(name="id", kind="constant", flow="Literal.", safeguard="absent", evidence=[ref])],
    )
    merged["untainted_injection_sites"] = [dict(title="Query", cwe="CWE-89", evidence=ref, input_source=source)]
    target.write_text(json.dumps(merged))
    res = subprocess.run(
        [sys.executable, str(SCRIPT), str(out), "--repo-root", str(repo), "--plugin-root", str(ROOT)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert res.returncode == 0, res.stderr
    assert (
        yaml.safe_load((out / "threat-model.yaml").read_text())["untainted_injection_sites"]
        == merged["untainted_injection_sites"]
    )


@pytest.mark.parametrize("cwe", sorted(INJECTION_CWES))
@pytest.mark.parametrize("method", ["survey", "scanners"])
def test_two_callers_preserve_access_and_separate_protection(tmp_path, cwe, method):
    """Exercise reviewed decisions through the merge, not scanner coverage of each language."""
    from model.finding_intake import apply_intake

    files = {
        "edge": {
            "db/handler.py": "return select(sort=allowed(request.args['sort']))\n",
            "db/service.py": "return select(sort=sort)\n",
            "app.py": "return store.select(sort=sort)\n",
        }
    }
    scope, components, receipt, flows, _ = crossing_input(tmp_path, files=files)
    for c, r in zip(components["components"], scope.repositories):
        for f in r.files:
            if f.startswith("db/"):
                c["paths"].append(
                    dict(repository_id=r.repository_id, path=f, sha256=hashlib.sha256(r.files[f]).hexdigest())
                )
    fp = component_inventory_fingerprint(components["components"])
    receipt["component_inventory_fingerprint"] = flows["component_inventory_fingerprint"] = fp
    identity = dict(
        schema_version=2, source_scope_sha256=components["source_scope_sha256"], component_inventory_fingerprint=fp
    )
    docs = []
    reviews = []
    verification = {}
    scanned = {}
    for c, ev in zip(components["components"], flows["data_flows"][0]["evidence"]):
        doc = stride(c, ev, identity)
        docs.append(doc)
        t = doc["threats"][0]
        dec = dict(local_id=t["local_id"], verdict="verified", reason="Source confirms the practice.", evidence=[ev])
        if len(c["paths"]) > 1:
            t["cwe"] = cwe
            dec["evidence"].extend(
                dict(file=p["path"], repository_id=p["repository_id"], sha256=p["sha256"], line=1)
                for p in sorted(c["paths"][1:], key=lambda p: p["path"])
            )
            dec["input_source"] = dict(
                kind="unknown",
                reason="Source of second caller unknown.",
                evidence_indices=[1],
                values=[
                    dict(
                        name="sort/handler",
                        kind="outside",
                        flow="Allowed stored sort name.",
                        safeguard="effective",
                        evidence_indices=[1, 0],
                    ),
                    dict(
                        name="sort/service",
                        kind="unknown",
                        flow="Source of second caller unknown.",
                        safeguard="unknown",
                        evidence_indices=[2, 0],
                    ),
                ],
            )
            dec["exploit_conditions"] = {
                part: dict(
                    shown=part == "access",
                    reason="The request handler passes sort."
                    if part == "access"
                    else "The source does not establish this.",
                    evidence_indices=[1] if part == "access" else [],
                )
                for part in ("access", "effect", "controls")
            }
            verification[c["id"]] = [
                dict(
                    {k: v for k, v in t.items() if k != "local_id"},
                    id="TCF-001",
                    component_id=c["id"],
                    aspect="InputVal",
                    test_case_ids=["TC-INPUT-01"],
                    risk="High",
                    impact="High",
                    likelihood="High",
                    route_ids=[],
                    post_check_confirmed=True,
                )
            ]
            if method == "scanners":
                hit = doc["threats"].pop()
                hit.update(source="source-scan", source_check_id="INJ-001", architectural_violation=False)
                apply_intake(
                    hit, dispatch_component=c["id"], component_name=c["name"], claimed_tier="insecure-practice"
                )
                scanned[c["id"]] = [hit]
                for coverage in doc["coverage"]:
                    coverage.update(disposition="no-evidence", finding_ids=[])
        review = dict(**identity, decisions=[dec])
        reviews.append(review)
        for depth in ("quick", "standard", "thorough"):
            analysis.validate_evidence_review(
                scope,
                [t],
                fp,
                review,
                [dict(p, start_line=1, end_line=1) for p in c["paths"]],
                analysis.source_selection([c]),
                depth=depth,
            )
    for v in ({}, verification):
        merged = merge_assessment(
            scope, components, docs, reviews, boundaries=[], verification_threats=v, scanner_threats=scanned
        )
        model, _ = build_assessment_model(scope, **_assembly(components, receipt, flows, merged))
        t = next(t for t in model["threats"] if t.get("cwe") == cwe and method in t["found_by"])
        assert set(t["found_by"]) == ({method, "verification"} if v else {method})
        assert validate_threat_model_output(model)[0]
        assert t["risk"] == "Medium" and not t.get("cvss_v4")
        assert t["exploit_path"]["access"]["shown"]
        assert [p["safeguard"] for p in t["input_source"]["values"]] == ["effective", "unknown"]
        assert "sort/service" in _injection_card(t) and "sort/handler" in _injection_card(t)
        assert any(r["properties"].get("inputSource") == "unknown" for r in build_sarif(model)["runs"][0]["results"])


@pytest.mark.parametrize("cwe", [*sorted(INJECTION_CWES), "CWE-089"])
def test_postchecked_duplicates_exclude_every_verification_id(cwe):
    from model.merge_threats import _join_verification

    from tests.test_merge_threats import _threat

    rows = [
        _threat(
            cwe=cwe,
            component_id="api",
            post_check_confirmed=True,
            found_by=["verification"],
            verification={"finding_ids": [key], "test_case_ids": ["TC-INPUT-01"]},
        )
        for key in ["TCF-001", "TCF-002"]
    ]

    def review(ids):
        assert len(ids) == 1
        return {
            ids[0]: dict(
                verdict="ambiguous",
                evidence=[rows[0]["evidence"]],
                input_source=dict(
                    kind="constant",
                    reason="Only fixed input at this use.",
                    evidence_indices=[0],
                    values=[
                        dict(
                            name="value",
                            kind="constant",
                            safeguard="absent",
                            flow="Only fixed text.",
                            evidence_indices=[0],
                        )
                    ],
                ),
            )
        }

    sites, excluded = [], set()
    assert not _join_verification([], rows, review, untainted=sites, excluded_verification=excluded)
    assert len(sites) == 1 and excluded == {"TCF-001", "TCF-002"}


@pytest.mark.parametrize("depth,rounds", [("quick", 1), ("standard", 3), ("thorough", 6)])
def test_read_requests_cannot_extend_the_last_round(tmp_path, depth, rounds):
    jobs, transport, kwargs, _ = setup(tmp_path, replies=[read() for _ in range(rounds + 1)])
    kwargs.update(role="evidence_verifier", context={"assessment_depth": depth, "findings": [{"cwe": "CWE-79"}]})
    with pytest.raises(host.ModelAnswerFailure) as failure:
        jobs.exchange(**kwargs)
    assert failure.value.read_rounds == rounds
    assert transport.calls == rounds + 1
    assert not list((tmp_path / "out/jobs").glob("*.receipt.json"))


@pytest.mark.parametrize("key", ["source_ranges", "calls"])
def test_resume_cannot_use_another_depths_allowance(tmp_path, key):
    jobs, transport, kwargs, _ = setup(
        tmp_path, replies=[read(), dict(action="complete", reads=[], artifact={"result": "done"})]
    )
    kwargs.update(role="evidence_verifier", context={"assessment_depth": "quick", "findings": [{"cwe": "CWE-79"}]})
    jobs.exchange(**kwargs)
    (path,) = (tmp_path / "out/jobs").glob("*.receipt.json")
    receipt = json.loads(path.read_text())
    receipt[key] = 7 if key == "calls" else receipt[key] * 13
    path.write_text(json.dumps(receipt))
    with pytest.raises(host.ExchangeError, match="stale"):
        jobs.exchange(**kwargs)
    assert transport.calls == 2


@pytest.mark.parametrize(
    "ext,anchor,caller,writer",
    [
        (
            "java",
            "public void find(Item item) {\n  query(item.getOrder());\n}",
            "public void serve(Item selected) {\n repo.find(selected);\n}",
            "item.setOrder(value);",
        ),
        (
            "ts",
            "export const find = (item) => {\n return query(item.order);\n}",
            "export function serve(request) {\n  return store.find(request.item);\n}",
            "item.order = value;",
        ),
    ],
)
def test_preload_includes_caller_and_only_deeper_write_hints(tmp_path, ext, anchor, caller, writer):
    scope = view(tmp_path)
    files = {f"{key}.{ext}": value.encode() for key, value in (("app", anchor), ("service", caller), ("store", writer))}
    scope = replace(scope, repositories=(replace(scope.repositories[0], files=files),))
    allowed = frozenset((REPO, f) for f in files)
    evidence = dict(repository_id=REPO, file=f"app.{ext}", line=2)
    for depth in ("quick", "standard", "thorough"):
        context = dict(assessment_depth=depth, findings=[dict(cwe="CWE-89", evidence=evidence)])
        preload = analysis.supporting_preload(
            scope, [{"evidence": evidence}], [(REPO, evidence["file"], 1, 3)], allowed, context=context
        )
        assert any(p == f"service.{ext}" for _, p, _, _ in preload)
        assert any(p == f"store.{ext}" for _, p, _, _ in preload) == (depth != "quick")
