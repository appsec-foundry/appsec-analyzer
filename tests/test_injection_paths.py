"""Injection review from bounded source selection through the published paths."""

import json
from types import SimpleNamespace

import pytest
import yaml
from analyzers.injection_flow import inserted_names
from contexts import multi_repo_analysis as analysis
from exporters.export_sarif import _build_result, build_sarif
from jsonschema import Draft202012Validator
from model.assessment_scanner_findings import scan
from model.build_threat_model_yaml import build_attack_surface
from model.merge_threats import _join_verification
from runtime.assessment_host import Rejection

from tests.test_compose_threat_model import _LOGIN_TRACE, CONTRACT, _prepare_output_dir, _with_model, compose
from tests.test_merge_threats import _threat
from tests.test_multi_repo_builder import (
    _assembly,
    build_assessment_model,
    crossing_input,
    merge_assessment,
    stride,
    validate_threat_model_output,
)
from tests.test_source_auth_scanner import SCHEMA, S, _injection_hits, _scan


@pytest.mark.parametrize(
    "ext,definition,caller",
    [
        ("py", "def lookup(sort: str) -> None:", "lookup(order)"),
        ("ts", "export const lookup = (sort: string): void => {", "await repo.lookup(order)"),
        ("js", "export async function lookup(sort) {", "repo.lookup(order)"),
        ("go", "func (r *Repo) lookup(sort string) {", "r.lookup(order)"),
        ("kt", "suspend fun lookup(sort: String) {", "repo.lookup(order)"),
        ("java", "public List<Row> lookup(String sort) {", "repo.lookup(order);"),
        ("cs", "public static void lookup(string sort) {", "Repo.lookup(order);"),
        ("php", "public function lookup($sort) {", "$repo->lookup($order);"),
        ("rb", "def lookup(sort)", "repo.lookup(order)"),
        ("dart", "void lookup(String sort) {", "repo.lookup(order);"),
        ("scala", "def lookup(sort: String) = {", "repo.lookup(order)"),
        ("swift", "func lookup(_ sort: String) {", "repo.lookup(order)"),
        ("rs", "pub fn lookup(sort: String) {", "lookup(order);"),
        ("cpp", "void lookup(string sort) {", "lookup(order);"),
        ("c", "void lookup(int sort) {", "lookup(order);"),
    ],
)
def test_language_paths(ext, definition, caller):
    """Call statements are not declarations. Same-name matches need source authority."""
    comment = "#" if ext in ("py", "rb") else "//"
    files = {
        f"store.{ext}": f"{definition}\n  query(sort)\n".encode(),
        f"client.{ext}": caller.encode(),
        f"alternative.{ext}": caller.encode(),
        f"private.{ext}": caller.encode(),
        f"example.{ext}": f'{comment} lookup(noise)\nprint("lookup(noise)")'.encode(),
    }
    scope = SimpleNamespace(repositories=[SimpleNamespace(repository_id=rid, files=files) for rid in ("edge", "other")])
    allowed = frozenset((rid, p) for rid in ("edge", "other") for p in files if not p.startswith("private"))
    anchor = dict(repository_id="edge", file=f"store.{ext}", line=2)
    findings = [dict(cwe="CWE-89", evidence=anchor)]
    leads = analysis.injection_leads(scope, findings, allowed, "thorough")
    assert set(leads) == {("edge", f"{p}.{ext}", 1) for p in ("client", "alternative", "store")}
    assert analysis.injection_leads(scope, findings, allowed, "quick") == [("edge", f"alternative.{ext}", 1)]


@pytest.mark.parametrize(
    "ext,read,write",
    [
        ("py", "order = record.sort", "record.sort = request.form['field']"),
        ("ts", "const order = record.sort", "record.sort = req.body.field"),
        ("java", "String order = record.getSort();", "record.setSort(form.field);"),
        ("go", "order := record.Sort", "record.Sort = input.Field"),
    ],
)
def test_assignment_to_stored_input(ext, read, write):
    path = f"query.{ext}"
    files = {path: (read + "\n" * 9 + "query(order)").encode(), f"write.{ext}": write.encode()}
    scope = SimpleNamespace(repositories=[SimpleNamespace(repository_id="edge", files=files)])
    allowed = frozenset(("edge", p) for p in files)
    findings = [dict(cwe="CWE-89", evidence=dict(repository_id="edge", file=path, line=10))]
    assert analysis.injection_leads(scope, findings, allowed, "standard") == [
        ("edge", path, 1),
        ("edge", f"write.{ext}", 1),
    ]


@pytest.mark.parametrize(
    "ext,db", [(ext, "db.execute") for ext in ("js", "ts", "jsx", "tsx", "mjs", "cjs")] + [("java", "jdbc.query")]
)
def test_sql_candidates(tmp_path, ext, db):
    hits = _injection_hits(
        tmp_path,
        f"Query.{ext}",
        f'{db}("SELECT * FROM accounts WHERE id=" + id);\n{db}("SELECT * FROM accounts WHERE id=?", id);',
    )
    assert set(hits) == {1}
    assert hits[1].evidence_tier == "insecure-practice"


def _scanned_reviews(tmp_path, text, source, *, lines, verdict):
    scope, components, receipt, flows, _ = crossing_input(tmp_path, files={"edge": {"app.py": text}})
    identity = dict(
        schema_version=2,
        source_scope_sha256=components["source_scope_sha256"],
        component_inventory_fingerprint=receipt["component_inventory_fingerprint"],
    )
    scanned = scan(scope, components)
    docs, reviews = [], []
    for component, ev in zip(components["components"], flows["data_flows"][0]["evidence"], strict=True):
        doc = stride(component, ev, identity)
        docs.append(doc)
        findings = doc["threats"] + scanned[component["id"]]
        decisions = []
        for finding in findings:
            anchor = finding["evidence"]
            decision = dict(
                local_id=finding["local_id"],
                verdict="verified",
                reason="The cited lines show the operation.",
                evidence=[anchor],
            )
            if finding.get("source_check_id"):
                decision.update(verdict=verdict, evidence=[dict(anchor, line=n) for n in lines], input_source=source)
            decisions.append(decision)
        review = dict(**identity, decisions=decisions)
        for depth in ("quick", "standard", "thorough"):
            analysis.validate_evidence_review(
                scope,
                findings,
                identity["component_inventory_fingerprint"],
                review,
                [dict(p, start_line=1, end_line=len(text.splitlines())) for p in component["paths"]],
                analysis.source_selection([component]),
                depth=depth,
            )
        reviews.append(review)
    merged = merge_assessment(scope, components, docs, reviews, boundaries=[], scanner_threats=scanned)
    model, _ = build_assessment_model(scope, **_assembly(components, receipt, flows, merged))
    valid, errors = validate_threat_model_output(model)
    assert valid, errors
    return model


@pytest.mark.parametrize("omitted", ["use", "sort", "path-use", "source", None])
def test_fixed_inputs_need_complete_evidence(tmp_path, omitted):
    text = 'TABLE="accounts"\nsort = request.args["sort"]\ncursor.execute(f"SELECT * FROM {TABLE} ORDER BY {sort}")\n'
    values = [dict(kind="constant", name="TABLE", flow="The table is fixed.", safeguard="absent", evidence_indices=[0])]
    source = dict(kind="constant", reason="The table name is fixed in the module.", evidence_indices=[0], values=values)
    lines = [1] if omitted == "use" else [1, 2, 3]
    if omitted not in ("path-use", "use"):
        values[0]["evidence_indices"].append(2)
    if omitted in ("path-use", "source", None):
        text = text.replace('request.args["sort"]', '"name"')
        values.append(
            dict(
                kind="constant",
                name="sort",
                flow="The sort field is fixed.",
                safeguard="absent",
                evidence_indices=[1, 2],
            )
        )
        source["evidence_indices"].append(1)
    if omitted == "source":
        values[1]["evidence_indices"] = [2]
        source["evidence_indices"] = [0, 2]
    if omitted:
        with pytest.raises(Rejection, match="source") as exc:
            _scanned_reviews(tmp_path, text, source, lines=lines, verdict="ambiguous")
        expected = {"sort": "inserted identifier", "source": "separate source"}.get(omitted, "affected operation")
        assert expected in exc.value.errors[0]
    else:
        model = _scanned_reviews(tmp_path, text, source, lines=lines, verdict="ambiguous")
        (site,) = model["untainted_injection_sites"]
        assert [v["name"] for v in site["input_source"]["values"]] == ["TABLE", "sort"]


def test_protected_llm_output_stays_unconfirmed(tmp_path):
    text = (
        "from openai import OpenAI\ncompletion = client.chat.completions.create(messages=messages)\n"
        "modelText = completion.choices[0].message.content\ncursor.execute(modelText)\n"
    )
    source = dict(
        kind="outside",
        reason="Output from external service",
        evidence_indices=[0],
        values=[
            dict(
                kind="outside",
                name="modelText",
                flow="The returned value is checked.",
                safeguard="effective",
                evidence_indices=[0, 1],
            )
        ],
    )
    model = _scanned_reviews(tmp_path, text, source, lines=[3, 4], verdict="verified")
    (finding,) = [t for t in model["threats"] if t.get("input_source")]
    assert finding["evidence_tier"] == "insecure-practice" and "cvss_v4" not in finding
    assert "Verified" not in compose._code_check_card(finding)
    (result,) = [r for r in build_sarif(model)["runs"][0]["results"] if "inputSource" in r["properties"]]
    assert result["properties"]["evidenceTier"] == "insecure-practice"
    assert len(result["codeFlows"][0]["threadFlows"][0]["locations"]) == 2


@pytest.mark.parametrize(
    "other", [dict(cwe="CWE-78"), dict(scenario="A second query on this line."), dict(affected_parameter="sort")]
)
def test_injection_review_identity(other):
    rows = [
        _threat(
            cwe="CWE-89",
            component_id="api",
            found_by=["verification"],
            evidence_tier="insecure-practice",
            verification={"finding_ids": [key], "test_case_ids": ["TC-INPUT-01"]},
        )
        for key in ["TCF-001", "TCF-002"]
    ]
    rows[1].update(other)

    def review(ids):
        assert ids == ["TCF-001", "TCF-002"]
        return {
            ids[0]: dict(
                verdict="ambiguous",
                evidence=[rows[0]["evidence"]],
                input_source=dict(
                    kind="constant",
                    reason="Fixed table.",
                    evidence_indices=[0],
                    values=[
                        dict(
                            name="TABLE",
                            kind="constant",
                            flow="Constant name.",
                            safeguard="absent",
                            evidence_indices=[0],
                        )
                    ],
                ),
            )
        }

    sites, excluded = [], set()
    (retained,) = _join_verification([], rows, review, untainted=sites, excluded_verification=excluded)
    assert len(sites) == 1 and excluded == {"TCF-001"}
    assert retained["input_source"]["kind"] == "unknown"
    assert retained["verification"]["finding_ids"] == ["TCF-002"]


def _traced(wording, *, input_line=40, **fields):
    """An injection finding at the default location whose trace is worded freely."""
    at = {"file": "src/auth/login.py"}
    trace = {"connection": wording, "input": {**at, "line": input_line}, "sink": {**at, "line": 42}}
    return _threat(**{**dict(component_id="api", scenario=wording, mechanism_trace=trace), **fields})


def _traced_verification(wording, **fields):
    block = {"finding_ids": ["TCF-001"], "test_case_ids": ["TC-INPUT-01"]}
    return _traced(wording, found_by=["verification"], verification=block, route_ids=["R-1"], **fields)


def _confirm(ids):
    return {key: dict(verdict="verified") for key in ids}


@pytest.mark.parametrize("survey_check", ["verified", "ambiguous"])
def test_reworded_injection_at_one_operation_is_one_finding_with_its_own_review(survey_check):
    survey = _traced("The email is concatenated.", found_by=["survey"], evidence_check=survey_check, risk="Critical")
    asked = []

    def review(ids):
        asked.extend(ids)
        return _confirm(ids)

    (merged,) = _join_verification([survey], [_traced_verification("Email reaches the SQL text.")], review)
    assert asked == ["TCF-001"]
    assert merged["found_by"] == ["survey", "verification"]
    assert merged["verification"]["finding_ids"] == ["TCF-001"] and merged["route_ids"] == ["R-1"]
    assert merged["evidence_check"] == "verified"
    # Equal verdicts keep the riskier finding; otherwise the one whose review established the evidence.
    assert merged["risk"] == ("Critical" if survey_check == "verified" else "High")


@pytest.mark.parametrize(
    "survey",
    [
        dict(route_ids=["R-2"]),
        dict(affected_parameter="sort"),
        dict(cwe="CWE-78"),
        dict(component_id="worker"),
        dict(evidence=dict(file="src/auth/login.py", line=43), mechanism_trace=None),
        dict(systemic=True, mechanism_trace=None),
        dict(evidence_check="refuted", evidence_basis="refuted"),
    ],
)
def test_reworded_injection_stays_apart_without_the_same_operation(survey):
    survey = {**_traced("The email is concatenated.", found_by=["survey"], evidence_check="verified"), **survey}
    assert len(_join_verification([survey], [_traced_verification("Email reaches the SQL text.")], _confirm)) == 2


_OTHER_INPUT = _traced("", input_line=7)["mechanism_trace"]


@pytest.mark.parametrize(
    "survey, verified",
    [
        (dict(mechanism_trace=None), {}),
        (dict(mechanism_trace=_OTHER_INPUT), {}),
        (dict(cwe="CWE-95"), dict(cwe="CWE-94")),
        (dict(cwe="CWE-94", mechanism_trace=None), dict(cwe="CWE-95")),
        (dict(cwe="CWE-22", mechanism_trace=None), dict(cwe="CWE-22", mechanism_trace=None)),
    ],
)
def test_an_injection_that_is_alone_at_its_sink_on_both_sides_is_one_finding(survey, verified):
    survey = {**_traced("Scanner rule.", found_by=["scanners"], evidence_check="verified", risk="Critical"), **survey}
    (merged,) = _join_verification([survey], [_traced_verification("Email reaches it.", **verified)], _confirm)
    assert merged["found_by"] == ["scanners", "verification"] and merged["risk"] == "Critical"
    assert merged["verification"]["finding_ids"] == ["TCF-001"]


@pytest.mark.parametrize("side", ["survey", "verification"])
def test_two_injections_at_one_sink_without_the_same_input_stay_apart(side):
    """One line can hold two calls, so nothing tells which of them the finding on the other side repeats."""
    survey = _traced("Name.", found_by=["survey"], evidence_check="verified", mechanism_trace=None)
    found = _traced_verification("Email.")
    second = {**(survey if side == "survey" else found), "scenario": "Other.", "mechanism_trace": _OTHER_INPUT}
    if side == "survey":
        merged = _join_verification([survey, second], [found], _confirm)
    else:
        second["verification"] = {"finding_ids": ["TCF-002"], "test_case_ids": ["TC-INPUT-01"]}
        merged = _join_verification([survey], [found, second], _confirm)
    assert len(merged) == 3


def test_reworded_injection_keeps_a_second_route_on_the_line_apart():
    survey = _traced("The email is concatenated.", found_by=["survey"], evidence_check="verified")
    second = _traced_verification("Another route reaches it.")
    second.update(route_ids=["R-2"], verification={"finding_ids": ["TCF-002"], "test_case_ids": ["TC-INPUT-01"]})
    merged = _join_verification([survey], [_traced_verification("Email reaches the SQL text."), second], _confirm)
    assert [t["verification"]["finding_ids"] for t in merged] == [["TCF-001"], ["TCF-002"]]


def test_reworded_injection_review_that_rejects_it_leaves_the_survey_finding_alone():
    survey = _traced("The email is concatenated.", found_by=["survey"], evidence_check="verified")

    def review(ids):
        return {ids[0]: dict(verdict="refuted", reason="The value is bound.")}

    (merged,) = _join_verification([survey], [_traced_verification("Email reaches the SQL text.")], review)
    assert merged["evidence_check"] == "verified" and "evidence_review_contradicted" not in merged
    assert merged["found_by"] == ["survey", "verification"]


def _place(file, line, kind="outside", **fields):
    """One location of a systemic finding, as the consolidation records it."""
    values = [dict(name=f"{file}:{line}", kind=kind, safeguard="absent", flow="Bound.", evidence=[])]
    source = dict(kind=kind, reason="Review.", evidence=[], values=values)
    instance = dict(file=file, line=line, cwe="CWE-79", component_id="ui", found_by=["survey"], route_ids=[])
    return {**instance, "source_ref": f"ref-{line}", "input_source": source, **fields}


def _group(*places, **fields):
    first = places[0]
    return _threat(
        **{
            **dict(cwe="CWE-79", component_id="ui", found_by=["survey"], systemic=True, instances=list(places)),
            **dict(evidence=dict(file=first["file"], line=first["line"]), instance_count=len(places)),
            **dict(evidence_check="verified", evidence_tier="insecure-practice", risk="Medium"),
            **dict(consolidated_refs=[i["source_ref"] for i in places], input_source=dict(places[-1]["input_source"])),
            **fields,
        }
    )


def _single(file, line, n=1, **fields):
    block = {"finding_ids": [f"TCF-{n:03}"], "test_case_ids": ["TC-INPUT-04"]}
    spot = dict(file=file, line=line)
    trace = dict(connection="Bound.", input=dict(file=file, line=line - 2), sink=spot)
    base = dict(cwe="CWE-79", component_id="ui", found_by=["verification"], verification=block, risk="Medium")
    return _threat(**{**base, "evidence": spot, "mechanism_trace": trace, "route_ids": [], **fields})


def _spots(finding):
    return [(i["file"], i["line"]) for i in finding["instances"]]


@pytest.mark.parametrize("file, line", [("about.ts", 120), ("admin.ts", 92)])
def test_an_injection_at_a_group_location_joins_it_after_its_own_review(file, line):
    group = _group(_place("about.ts", 120), _place("admin.ts", 92), _place("captcha.ts", 58, "unknown"))
    asked = []

    def review(ids):
        asked.extend(ids)
        return _confirm(ids)

    (merged,) = _join_verification([group], [_single(file, line)], review)
    assert asked == ["TCF-001"]
    # Each location stands once, so no later step tests or counts it twice.
    assert _spots(merged) == [("about.ts", 120), ("admin.ts", 92), ("captcha.ts", 58)]
    assert merged["instance_count"] == 3 and merged["systemic"]
    assert merged["found_by"] == ["survey", "verification"]
    assert merged["verification"]["finding_ids"] == ["TCF-001"]
    joined = {(i["file"], i["line"]): i["found_by"] for i in merged["instances"]}
    assert joined.pop((file, line)) == ["survey", "verification"] and set(map(tuple, joined.values())) == {("survey",)}
    assert {"ref-120", "ref-92", "ref-58"} <= set(merged["consolidated_refs"])


def test_a_higher_rated_injection_takes_its_location_out_of_the_group():
    group = _group(_place("about.ts", 120), _place("search.ts", 146), _place("captcha.ts", 58, "unknown"), risk="High")
    outside = dict(name="q", kind="outside", flow="q is bound.", safeguard="absent", evidence_indices=[0])

    def review(ids):
        evidence = [dict(file="search.ts", line=146)]
        source = dict(kind="outside", reason="Query.", evidence_indices=[0], values=[outside])
        return {ids[0]: dict(verdict="verified", evidence=evidence, input_source=source)}

    # The group is capped at Medium by its unknown source, whatever its own rating says.
    kept, own = _join_verification([group], [_single("search.ts", 146, risk="High")], review)
    assert _spots(kept) == [("about.ts", 120), ("captcha.ts", 58)] and kept["instance_count"] == 2
    assert kept["affected_files"] == ["about.ts", "captcha.ts"] and kept["found_by"] == ["survey"]
    assert [v["name"] for v in kept["input_source"]["values"]] == ["about.ts:120", "captcha.ts:58"]
    assert kept["input_source"]["kind"] == "unknown" and kept["consolidated_refs"] == ["ref-120", "ref-58"]
    assert own["risk"] == "High" and own["input_source"]["kind"] == "outside"
    assert own["found_by"] == ["survey", "verification"] and own["consolidated_refs"] == ["ref-146"]


@pytest.mark.parametrize(
    "other",
    [
        dict(cwe="CWE-89"),
        dict(component_id="worker"),
        dict(route_ids=["R-2"]),
        dict(affected_parameter="sort"),
        dict(evidence=dict(file="admin.ts", line=93)),
        dict(mechanism_trace=dict(sink=dict(file="admin.ts", line=74))),
    ],
)
def test_an_injection_that_is_no_group_location_stays_apart(other):
    group = _group(_place("about.ts", 120), _place("admin.ts", 92, route_ids=["R-1"]))
    merged = _join_verification([group], [_single("admin.ts", 92, **other)], _confirm)
    assert len(merged) == 2 and _spots(merged[0]) == [("about.ts", 120), ("admin.ts", 92)]


def test_a_contradicted_injection_at_a_group_location_stays_visible():
    group = _group(_place("about.ts", 120), _place("admin.ts", 92))
    rejected = {"TCF-001": dict(verdict="refuted", reason="The value is encoded.")}
    merged = _join_verification([group], [_single("admin.ts", 92)], lambda ids: rejected)
    assert len(merged) == 2 and merged[1]["evidence_review_contradicted"]
    assert merged[0]["found_by"] == ["survey"]


def _shared_routes():
    surface, _ = build_attack_surface(
        routes=dict(
            routes=[
                dict(
                    route_id=ident, method="GET", path="/search", handler_file=file, handler_line=10, authn_signal=auth
                )
                for ident, file, auth in [
                    ("R-001", "public.ts", "absent"),
                    ("R-002", "internal.ts", "middleware_present"),
                ]
            ]
        )
    )
    return surface


def test_shared_entry_point_keeps_registration():
    surface = _shared_routes()
    assert len(surface) == 1 and surface[0]["auth_required"] is False
    finding = dict(route_ids=["R-002"], mechanism_trace=_LOGIN_TRACE)
    card = compose._data_flow_card(finding, surface)
    assert "login required" in card and "no login required" not in card
    assert "internal.ts:10" in card and "public.ts" not in card
    public = compose._data_flow_card(dict(finding, route_ids=["R-001"]), surface)
    assert "no login required" in public and "public.ts:10" in public and "internal.ts" not in public
    del surface[0]["registrations"]
    legacy = compose._data_flow_card(finding, surface)
    assert "was not determined" in legacy and "registration not recorded" in legacy
    assert "public.ts" not in legacy and "internal.ts" not in legacy


def _paths(first, second):
    return dict(
        kind="unknown",
        basis="review",
        reason="The second caller was missing.",
        values=[
            dict(
                name="email from login",
                kind="outside",
                safeguard="effective",
                flow="The first caller binds the value.",
                evidence=[first, second],
            ),
            dict(
                name="email from import",
                kind="unknown",
                safeguard="unknown",
                flow="Missing [link](https://bad) <script>.",
                evidence=[second],
            ),
        ],
    )


def test_injection_summary_and_paths(tmp_path):
    out = _prepare_output_dir(tmp_path)
    data = yaml.safe_load((out / "threat-model.yaml").read_text())
    first = dict(file="internal.ts", line=10)
    second = dict(file="routes/login.ts", line=34)
    finding = data["threats"][0]
    finding.update(
        cwe="CWE-89",
        mechanism_trace=_LOGIN_TRACE,
        route_ids=["R-002"],
        affected_parameter="email",
        input_source=_paths(first, second),
        evidence_tier="insecure-practice",
        evidence_basis="ambiguous",
        exploit_path={
            part: dict(shown=True, reason="A protected endpoint.", evidence=[first])
            for part in ("access", "effect", "controls")
        },
    )
    _with_model(out, threats=[finding], attack_surface=_shared_routes())
    report, _ = compose.render(CONTRACT, out)
    assert "**Injection review** · 1 finding · 1 with unknown source" in report
    assert report.count("- Entry: ") == 1 and report.count("- Parameter: ") == 1
    assert "internal.ts:10" in report and "login required" in report
    table = report.split("Value and caller", 1)[1].split("</table>", 1)[0]
    assert (
        table.index("email from login")
        < table.index("effective")
        < table.index("internal.ts:10")
        < table.index("routes/login.ts:34")
        < table.index("email from import")
    )
    assert "<script>" not in table and "[link](" not in table
    assert "did not record" in compose._injection_card({"cwe": "CWE-89"})
    assert "did not record" not in compose._injection_card(finding)
    sites = [dict(evidence=dict(first, repository_id=rid)) for rid in ("edge", "edge", "store")]
    assert "0 findings · 2 excluded sites" in compose._injection_summary([], sites)[0]


@pytest.mark.parametrize("qualified", [False, True])
def test_sarif_injection_paths(qualified):
    first = dict(file="app.py", line=19, repository_id="repo-" + "1" * 16, sha256="b" * 64)
    second = dict(first, line=4, repository_id="repo-" + "2" * 16, sha256="a" * 64)
    source = _paths(first, second)
    finding = dict(id="T-001", cwe="CWE-89", input_source=source, evidence=[second])

    def export():
        return _build_result(finding, {}, {}, qualified=qualified)

    result = export()
    one, two = result["codeFlows"]
    assert "effective" in one["message"]["text"] and "unknown" in two["message"]["text"]
    steps = [step["location"]["physicalLocation"] for step in one["threadFlows"][0]["locations"]]
    assert [s["region"]["startLine"] for s in steps] == [19, 4]
    assert [s["artifactLocation"]["uriBaseId"] for s in steps] == (
        [first["repository_id"], second["repository_id"]] if qualified else ["%SRCROOT%"] * 2
    )
    if qualified:
        assert [s["properties"]["sourceSha256"] for s in steps] == [first["sha256"], second["sha256"]]
    assert two["threadFlows"][0]["locations"] == [{"location": result["locations"][0]}]
    finding["evidence_review_contradicted"] = dict(reason="The call is absent.")
    assert "codeFlows" not in export()
    del finding["evidence_review_contradicted"]
    source["values"][1]["evidence"] = [
        dict(second, line=None),
        dict(second, file="https://invalid.example/file"),
        dict(second, file="//remote/path"),
        dict(second, file="../other.py"),
        dict(second, file=r"..\other.py"),
    ]
    assert len(export()["codeFlows"]) == 1
    source["values"][1]["evidence"] = [dict(second, file="src/a #.py")]
    location = export()["codeFlows"][1]["threadFlows"][0]["locations"][0]["location"]
    assert location["physicalLocation"]["artifactLocation"]["uri"] == "src/a%20%23.py"
    source["basis"] = "scanner"
    assert "codeFlows" not in export()
    del source["values"]
    source["basis"] = "review"
    assert "codeFlows" not in export()


@pytest.mark.parametrize(
    "ext,source",
    [
        ("py", "cursor.execute(\n f\"SELECT * FROM {table} ORDER BY {request.args['sort']}\"\n)"),
        ("py", 'cursor.execute("SELECT * FROM %s ORDER BY %s" % (table,sort))'),
        ("py", 'cursor.execute("SELECT * FROM {} ORDER BY {key}".format(table,key=sort))'),
        ("js", "db.query(`SELECT * FROM ${table} ORDER BY ${req.query.sort}`)"),
        ("ts", 'db.execute("SELECT * FROM " + table + " ORDER BY " + sort)'),
        ("java", 'jdbc.query("SELECT * FROM " + table + " ORDER BY " + sort, mapper)'),
        ("cs", 'cmd.CommandText = $"SELECT * FROM {table} ORDER BY {sort}";'),
        ("kt", 'db.rawQuery("SELECT * FROM $table ORDER BY $sort", null)'),
        ("dart", "db.rawQuery('SELECT * FROM $table ORDER BY $sort')"),
        ("go", 'db.Query(fmt.Sprintf("SELECT * FROM %s ORDER BY %s", table, sort))'),
        ("php", '$db->query("SELECT * FROM " . $table . " ORDER BY " . $sort);'),
        ("rb", 'db.execute("SELECT * FROM #{table} ORDER BY #{sort}")'),
    ],
)
def test_distinct_inputs_at_use(ext, source):
    assert inserted_names(source.splitlines(), f".{ext}", 0) == {"table", "sort"}


def test_bounded_input_checks():
    assert inserted_names(['sql = f"SELECT * FROM {table} ORDER BY {sort}"', "cursor.execute(sql)"], ".py", 1) == {
        "table",
        "sort",
    }
    assert inserted_names(['db.query("SELECT ${literal} FROM users WHERE id=?", [id])'], ".js", 0) == set()
    assert inserted_names(['db.query("SELECT * FROM users WHERE id=?",', "  id,"], ".js", 0) is None
    assert inserted_names(["cursor.execute(" + "x" * 2049], ".py", 0) is None
    assert inserted_names(['cursor.execute(f"SELECT * FROM {table}" + )'], ".py", 0) is None


@pytest.mark.parametrize("ext", ["cjs", "mjs"])
def test_scanner_template_and_adjacent_query(tmp_path, ext):
    hits = _injection_hits(
        tmp_path,
        f"store.{ext}",
        'const TABLE = process.env.TABLE;\ndb.query(`SELECT * FROM ${TABLE}`);\nconst sql = "SELECT * FROM events ORDER BY " + sort;\ndb.execute(sql);\n',
    )
    assert set(hits) == {2, 4}
    assert hits[2].input_source["kind"] == "configuration"
    assert not hits[4].input_source


def test_abuse_step_requires_the_same_operation():
    from model.promote_verified_abuse_cases import _same_object_finding

    original = dict(
        t_id="T-001", evidence=dict(file="app.py", line=4), component_id="api", scenario="Query names", cwe="CWE-89"
    )

    def lookup(**changed):
        return _same_object_finding([original], dict(original, **changed), source_review=True)

    assert lookup(cwe="CWE-089") == "T-001"
    assert lookup(cwe="CWE-78") is None
    assert lookup(component_id="other") is None
    assert lookup(scenario="Query dates") is None
    assert lookup(route_ids=["R-001"]) is None


def test_scanner_reports_injection_languages(tmp_path):
    examples = {
        "query.go": ('db.Query("SELECT * FROM accounts ORDER BY " + sort)', "go_source"),
        "query.cs": ('db.FromSqlRaw($"SELECT * FROM accounts ORDER BY {sort}");', "csharp_source"),
        "query.rb": ('db.execute("SELECT * FROM accounts ORDER BY #{sort}")', "ruby_source"),
        "query.kt": ('db.rawQuery("SELECT * FROM accounts ORDER BY " + sort, null)', "kotlin_source"),
        "query.dart": ('db.rawQuery("SELECT * FROM accounts ORDER BY $sort");', "dart_source"),
        "query.cjs": ('db.execute("SELECT * FROM accounts ORDER BY " + sort);', "nodejs_source"),
    }
    for file, (source, _) in examples.items():
        (tmp_path / file).write_text(source, encoding="utf-8")
    findings = _scan(tmp_path)
    document = json.loads(S.emit_sidecar(tmp_path, findings, checks_run=1).read_text())
    Draft202012Validator(yaml.safe_load(SCHEMA.read_text())).validate(document)
    locations = {row["file"]: row["source_type"] for row in document["findings"] if "CWE-89" in row["cwe"]}
    assert locations == {file: language for file, (_, language) in examples.items()}
