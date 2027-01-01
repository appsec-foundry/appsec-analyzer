"""The requests a finding names, read from the assessment, and what a run needs to test it (VER-005, VER-008)."""

from __future__ import annotations

from dataclasses import replace
from types import SimpleNamespace

import pytest

from appsec_verifier import cli
from appsec_verifier.endpoints import BRIEF_CAP, MAX_ENDPOINTS, Endpoint, finding_brief, finding_endpoints
from appsec_verifier.loader import FindingPlan, plans_from

SURFACE = [
    {"entry_point": "GET /rest/basket/:id", "auth_required": True, "notes": "handler: server.ts:603"},
    {"entry_point": "PUT /api/Addresss/:id", "auth_required": True, "notes": "handler: server.ts:450"},
    {"entry_point": "GET /rest/products/search", "auth_required": None, "notes": "handler: server.ts:602"},
    {"entry_point": "ALL /ftp(?!/quarantine)/:file", "auth_required": None},
    "not an entry", {"entry_point": 7}, {"entry_point": "no path"},
]


def test_a_request_named_in_the_text_takes_the_attack_surface_template_and_its_login():
    threat = {"scenario": "GET /rest/basket/2 returns another user's basket.",
              "attack_steps": ["I send PUT /api/Addresss/<victimAddressId> with my token.",
                               "Then GET /rest/basket/7 again."]}
    assert finding_endpoints(threat, SURFACE) == (Endpoint("GET", "/rest/basket/:id", True),
                                                  Endpoint("PUT", "/api/Addresss/:id", True))


def test_a_request_without_a_matching_entry_is_kept_once_without_a_login_claim():
    threat = {"scenario": "PUT /api/Products/:id and PUT /api/Products/1. Also GET /ftp/legal.md."}
    assert finding_endpoints(threat, SURFACE) == (Endpoint("PUT", "/api/Products/:id", None),
                                                  Endpoint("GET", "/ftp/:file", None))


BASKET = ["GET /rest/basket/:id (login)", "PUT /rest/basket/7", "PATCH /rest/basket/7"]


@pytest.mark.parametrize(("text", "expected"), [
    ("GET and DELETE /api/BasketItems/:id need only a login.",
     ["GET /api/BasketItems/:id", "DELETE /api/BasketItems/:id"]),
    ("GET, PUT or PATCH /rest/basket/7.", BASKET),
    ("GET, PUT, and PATCH /rest/basket/7", BASKET),
    ("GET/POST /ftp/a.md", ["GET /ftp/:file", "POST /ftp/:file"]),
    ("GET the list, then DELETE /api/Products/1.", ["DELETE /api/Products/1"]),        # a method without its path
    ("GET or the like /x", []),
])
def test_methods_that_share_one_path_each_name_a_request(text, expected):
    assert [str(e) for e in finding_endpoints({"scenario": text}, SURFACE)] == expected


def test_an_entry_whose_handler_is_at_a_finding_location_and_a_browser_route_count():
    threat = {"instances": [{"file": "server.ts", "line": 602, "scenario": "Open /#/search?q=<img src=x>."}]}
    assert finding_endpoints(threat, SURFACE) == (Endpoint("GET", "/rest/products/search", None),
                                                  Endpoint("PAGE", "/#/search", None))
    assert [str(e) for e in finding_endpoints({"evidence": [{"file": "server.ts", "line": 603}]}, SURFACE)] == [
        "GET /rest/basket/:id (login)"]


# The Analyzer's attack surface since it publishes route IDs: an imported handler is named where it is defined,
# its registration as `registered:`.
ROUTED = [
    {"entry_point": "POST /profile/image/url", "auth_required": True, "route_ids": ["R-008"],
     "notes": "authorization-review-required; registered: server.ts:311; handler: routes/profileImageUrlUpload.ts:16"},
    {"entry_point": "POST /rest/user/data-export", "route_ids": ["R-070", "R-071"], "notes": "handler: server.ts:620"},
    {"entry_point": "GET /redirect", "route_ids": ["R-090", "not-an-id", 7], "notes": "handler: server.ts:659"},
]


def test_a_route_id_of_the_finding_or_an_instance_names_the_entry_point_that_lists_it():
    ssrf = {"instances": [{"file": "routes/profileImageUrlUpload.ts", "line": 24, "route_ids": []},
                          {"file": "routes/profileImageUrlUpload.ts", "line": 24, "route_ids": ["R-008"]}]}
    assert [str(e) for e in finding_endpoints(ssrf, ROUTED)] == ["POST /profile/image/url (login)"]
    export = {"route_ids": ["R-071"], "evidence": {"file": "routes/dataExport.ts", "line": 33}}
    assert [str(e) for e in finding_endpoints(export, ROUTED)] == ["POST /rest/user/data-export"]
    # A named request comes first; the same route by ID is not added twice.
    both = {"scenario": "POST /rest/user/data-export with a crafted email.", "route_ids": ["R-070", "R-090"]}
    assert [str(e) for e in finding_endpoints(both, ROUTED)] == ["POST /rest/user/data-export", "GET /redirect"]


@pytest.mark.parametrize("refs", [["R-999"], ["r-008"], ["R-8"], ["R-008 "], "R-008", [8], None])
def test_a_route_id_the_attack_surface_does_not_list_or_a_malformed_one_names_nothing(refs):
    assert finding_endpoints({"route_ids": refs, "instances": [{"route_ids": refs}]}, ROUTED) == ()


def test_route_ids_without_published_ones_in_the_attack_surface_name_nothing():
    """Assessments written before the attack surface listed route IDs carry them on instances only."""
    assert finding_endpoints({"instances": [{"file": "routes/a.ts", "line": 1, "route_ids": ["R-008"]}]},
                             SURFACE) == ()


def test_a_finding_at_the_registration_or_at_the_handler_definition_names_the_entry_point():
    at_registration = {"evidence": [{"file": "server.ts", "line": 311}]}
    at_handler = {"evidence": [{"file": "routes/profileImageUrlUpload.ts", "line": 16}]}
    for threat in (at_registration, at_handler):
        assert [str(e) for e in finding_endpoints(threat, ROUTED)] == ["POST /profile/image/url (login)"]
    assert finding_endpoints({"evidence": [{"file": "routes/profileImageUrlUpload.ts", "line": 24}]}, ROUTED) == ()


@pytest.mark.parametrize("source", ["finding-id", "instance-id", "scenario", "attack-step", "context"])
def test_explicit_requests_do_not_pick_up_other_resources_at_the_same_generator_line(source):
    from appsec_verifier.endpoints import preparation_endpoints

    surface = [
        {"entry_point": f"GET /api/Unrelated{n}", "route_ids": [f"R-{n:03d}"],
         "notes": "registered: server.ts:501; handler: generator.ts:10"}
        for n in range(1, MAX_ENDPOINTS + 2)
    ] + [
        {"entry_point": "PUT /api/Products/:id", "route_ids": ["R-130"],
         "notes": "registered: server.ts:501; handler: generator.ts:10"},
        {"entry_point": "POST /api/Products", "route_ids": ["R-131"],
         "notes": "registered: server.ts:501; handler: generator.ts:10"},
    ]
    threat = {"cwe": "CWE-639", "evidence": {"file": "server.ts", "line": 501}}
    if source == "finding-id":
        threat["route_ids"] = ["R-130"]
    elif source == "instance-id":
        threat["instances"] = [{"file": "generator.ts", "line": 10, "route_ids": ["R-130"]}]
    elif source == "scenario":
        threat["scenario"] = "PUT /api/Products/:id changes another user's product."
    elif source == "attack-step":
        threat["attack_steps"] = ["Send PUT /api/Products/:id."]
    else:
        threat["verification_context"] = {"version": 1, "variants": [
            {"request": {"method": "PUT", "path": "/api/Products/:id"}}
        ]}
    endpoints = finding_endpoints(threat, surface)
    assert endpoints == (Endpoint("PUT", "/api/Products/:id", None),)
    assert preparation_endpoints(threat, surface, endpoints) == (Endpoint("POST", "/api/Products", None),)


def test_unresolved_route_reference_still_allows_location_fallback():
    threat = {"route_ids": ["R-999"], "evidence": {"file": "server.ts", "line": 311}}
    assert finding_endpoints(threat, ROUTED) == (Endpoint("POST", "/profile/image/url", True),)


def test_multiple_explicit_routes_keep_their_scope_without_location_additions():
    threat = {"route_ids": ["R-008", "R-090"], "evidence": {"file": "server.ts", "line": 620}}
    assert finding_endpoints(threat, ROUTED) == (Endpoint("POST", "/profile/image/url", True),
                                               Endpoint("GET", "/redirect", None))


def test_a_url_with_a_query_named_without_a_method_is_its_get():
    threat = {"scenario": "An attacker sends a victim a link such as /vulnerabilities/xss_r/?name=<script>.",
              "attack_steps": ["The caller requests /rest/basket/7?fields=all and reads it."]}
    assert finding_endpoints(threat, SURFACE) == (Endpoint("GET", "/vulnerabilities/xss_r/", None),
                                                  Endpoint("GET", "/rest/basket/:id", True))


@pytest.mark.parametrize("text", [
    "The victim follows https://evil.example/steal?c=1 and //evil.example/x?c=2.",   # another host's path
    "A crafted /#/search?q=<img> link runs in the browser.",                        # a browser route's query
    "The handler reads vulnerabilities/xss_r/source/low.php and /etc/passwd.",       # paths without a query
])
def test_a_path_that_is_not_the_targets_request_is_not_taken_for_one(text):
    endpoints = finding_endpoints({"scenario": text}, SURFACE)
    assert all(e.method == "PAGE" for e in endpoints)


def test_a_url_named_without_a_method_does_not_widen_a_resolved_request():
    threat = {"scenario": "GET /rest/products/search?q=x leaks data; a link to /redirect?to=x helps."}
    assert finding_endpoints(threat, SURFACE) == (Endpoint("GET", "/rest/products/search", None),)


def test_odd_input_yields_nothing_and_the_list_is_bounded():
    assert finding_endpoints({"scenario": 7, "attack_steps": "GET /a", "instances": "x"}, "not a list") == ()
    many = {"scenario": " ".join(f"GET /p{n}" for n in range(10))}
    assert len(finding_endpoints(many, [])) == MAX_ENDPOINTS
    late = {"route_ids": [f"R-{n}" for n in range(100, 140)] + ["R-008"]}       # only the first 40 IDs are read
    assert finding_endpoints(late, ROUTED) == ()


def test_the_brief_joins_scenario_and_steps_on_one_line_and_is_capped():
    assert finding_brief({"scenario": "A\n  B", "attack_steps": ["one", 7, "two"]}) == "A B Attack steps: 1. one 2. two"
    assert finding_brief({"instances": [{"scenario": "from the instance"}]}) == "from the instance"
    assert len(finding_brief({"scenario": "x " * 5000})) == BRIEF_CAP
    assert finding_brief({}) == ""


def test_plans_carry_the_endpoints_and_the_brief():
    doc = {"attack_surface": SURFACE, "threats": [
        {"id": "T-1", "cwe": "CWE-89", "severity": "high", "title": "sqli", "scenario": "GET /rest/products/search?q='",
         "evidence": {"file": "routes/search.ts", "line": 23}}]}
    plan = plans_from(doc)[0]
    assert plan.endpoints == (Endpoint("GET", "/rest/products/search", None),) and plan.brief.startswith("GET /rest")


@pytest.mark.parametrize(("cwe", "cls"), [("CWE-285", "access-control"), ("CWE-23", "path-traversal"),
                                          ("CWE-73", "path-traversal"), ("CWE-77", None), ("CWE-917", None)])
def test_cwes_the_analyzer_gives_the_same_weaknesses_take_their_class(cwe, cls):
    """VER-006: the Analyzer labels one weakness 285 or 862, 73 or 22 in different runs; each gets its class and
    proof. A CWE without a runtime proof here stays unsupported."""
    doc = {"threats": [{"id": "T-1", "cwe": cwe, "severity": "high", "title": "t",
                        "evidence": {"file": "routes/x.ts", "line": 3}}]}
    plan = plans_from(doc)[0]
    assert (plan.status, plan.cls) == (("dynamic", cls) if cls else ("unsupported", None))


def test_improper_authorization_gets_the_owner_s_preparation_like_idor():
    from appsec_verifier.endpoints import preparation_endpoints

    surface = [{"entry_point": "PUT /api/Products/:id"}, {"entry_point": "POST /api/Products"}]
    threat = {"cwe": "CWE-285", "scenario": "PUT /api/Products/:id changes another user's product."}
    endpoints = finding_endpoints(threat, surface)
    assert preparation_endpoints(threat, surface, endpoints) == (Endpoint("POST", "/api/Products", None),)
    assert preparation_endpoints({**threat, "cwe": "CWE-306"}, surface, endpoints) == ()


# ── what a run needs to test a finding ───────────────────────────────────────

def _plan(cls, *endpoints):
    return FindingPlan(id="T-1", cwe="CWE-1", severity="high", title="t", match_key="k", instance="a.ts:1",
                       status="dynamic", cls=cls, reason="", endpoints=tuple(endpoints))


def _blocker(plan, identities=(), browser=None, listener=None, scope=None, safe=True, source=True):
    """With `source` a finding that names no request can still find its route, so the other rules decide."""
    return cli._blocker(plan, identities=list(identities), browser=browser, listener=listener, scope=scope or {},
                        safe=safe, source=source)


GET_LOGIN, POST = Endpoint("GET", "/a", True), Endpoint("POST", "/b", None)
ALICE = [{"role": "alice"}]
CONTRACT = {"injection_inputs": [{"finding_id": "T-1", "path": "/a", "input_location": "params", "input_name": "q",
                                  "semantics": "literal"}]}


def test_a_class_without_its_proof_prerequisite_is_not_tested():
    assert _blocker(_plan("access-control")) == ("identity", "no test identity; the proof compares two identities")
    assert _blocker(_plan("access-control"), identities=ALICE) is None     # the comparison without credentials
    assert _blocker(replace(_plan("access-control"), cwe="CWE-639"), identities=ALICE)[0] == "resource"
    assert _blocker(_plan("xss"))[0] == "browser"
    assert _blocker(_plan("xss"), browser=object()) is None
    assert _blocker(_plan("path-traversal")) == ("marker", "no marker_file in the scope")
    assert _blocker(_plan("path-traversal"), scope={"marker_file": {"path": "/m"}}) is None
    assert _blocker(_plan("ssrf")) == ("callback", "no callback in the scope")
    assert _blocker(_plan("ssrf"), listener=object()) is None


def test_the_requests_a_finding_names_decide_whether_safe_mode_or_a_missing_login_rule_it_out():
    blocker = _blocker                                       # open redirect: no proof prerequisite of its own

    assert blocker(_plan("open-redirect", POST)) == ("intrusive", "safe mode; every request the assessment names "
                                                                  "writes")
    assert blocker(_plan("open-redirect", POST), safe=False) is None
    assert blocker(_plan("open-redirect", GET_LOGIN)) == ("identity", "no test identity; every request the "
                                                                      "assessment names requires a login")
    assert blocker(_plan("open-redirect", GET_LOGIN), identities=ALICE) is None
    assert blocker(_plan("open-redirect", GET_LOGIN, Endpoint("GET", "/c", None))) is None     # one needs no login
    assert blocker(_plan("open-redirect", POST, Endpoint("PAGE", "/#/x", None)))[0] == "intrusive"
    assert blocker(_plan("open-redirect")) is None                                             # nothing named: tried


def test_an_injection_finding_with_a_read_request_is_tested_without_a_scope_contract():
    """VER-011: the agent picks the input from a read request the finding names; a scope entry only pins it."""
    get = Endpoint("GET", "/a", None)
    assert _blocker(_plan("injection", get)) is None                                      # no contract needed
    elsewhere = {"injection_inputs": [{**CONTRACT["injection_inputs"][0], "finding_id": "T-9"}]}
    assert _blocker(_plan("injection", get), scope=elsewhere) is None                     # another finding's pin
    assert _blocker(_plan("injection", get), scope=CONTRACT) is None                      # this finding's pin
    # A write-only finding needs --allow-intrusive: the agent sends each control itself.
    assert _blocker(_plan("injection", POST)) == ("intrusive", "safe mode; every request the finding names "
                                                                "writes, and the proof sends each control twice")
    assert _blocker(_plan("injection", POST), safe=False) is None                         # intrusive unlocks it
    written = _plan("injection")
    written.verification_context = {"variants": [{"id": "v", "request": {"method": "PATCH", "path": "/b"}}]}
    assert _blocker(written)[0] == "intrusive"
    assert _blocker(written, safe=False) is None
    assert _blocker(_plan("injection", POST, get)) is None                                # a read can carry it
    # Without a request or contract, source can supply evidence for a route, never an invented request.
    assert _blocker(_plan("injection"), source=True) is None
    assert _blocker(_plan("injection"), source=False) == (
        "contract", "no read request to run controls on, and no injection_inputs entry")


def test_a_read_variant_that_lists_state_change_is_not_tested_in_safe_mode():
    """VER-052: the write such a variant needs is known before the run, so the test plan lists it under intrusive
    mode instead of the test agent asking for it mid-run, whatever a read request or the source could add."""
    stored = _plan("injection", Endpoint("GET", "/profile", None))
    stored.verification_context = {"variants": [{"id": "v", "required_capabilities": ["state-change"],
                                                 "request": {"method": "GET", "path": "/profile"}}]}
    for source in (True, False):
        assert _blocker(stored, source=source) == ("intrusive", "safe mode; every declared variant needs a state "
                                                                "change")
        assert _blocker(stored, safe=False, source=source) is None


def test_a_contract_declares_how_the_proof_reaches_the_input():
    """A JSON or form field travels in the body of the write the finding names; a query parameter the
    contract declares travels in a GET on its path, which the proof may repeat even in safe mode. A write-only
    body contract still needs --allow-intrusive because the proof sends each control twice."""
    body = {"injection_inputs": [{**CONTRACT["injection_inputs"][0], "path": "/b", "input_location": "json",
                                  "input_name": "email"}]}
    assert _blocker(_plan("injection", POST), scope=body)[0] == "intrusive"
    assert _blocker(_plan("injection", POST), scope=body, safe=False) is None
    form = {"injection_inputs": [{**body["injection_inputs"][0], "input_location": "form"}]}
    assert _blocker(_plan("injection", POST), scope=form)[0] == "intrusive"
    assert _blocker(_plan("injection", POST), scope=form, safe=False) is None
    query = {"injection_inputs": [{**body["injection_inputs"][0], "input_location": "params"}]}
    for safe in (True, False):
        assert _blocker(_plan("injection", POST), scope=query, safe=safe) is None
    assert _blocker(_plan("injection", GET_LOGIN), scope=body)[0] == "identity"            # the read needs a login
    assert _blocker(_plan("injection"), scope=body) is None                    # nothing named: the contract's path


def test_a_finding_without_any_route_is_tested_only_with_the_source():
    reason = ("route", "the assessment names no request for this finding, and without --source none can be read")
    assert _blocker(_plan("ssrf"), listener=object(), source=False) == reason
    assert _blocker(_plan("open-redirect"), source=False) == reason
    assert _blocker(_plan("ssrf"), listener=object()) is None                              # the source may name it
    assert _blocker(_plan("ssrf", POST), listener=object(), safe=False, source=False) is None
    assert _blocker(_plan("xss", Endpoint("PAGE", "/#/x", None)), browser=object(), source=False) is None
    assert _blocker(_plan("injection"), scope=CONTRACT, source=False) is None              # the contract names it
    session = {"session_checks": [{"finding_id": "T-1", "path": "/", "cookie": "sid"}]}
    assert _blocker(_plan("session"), scope=session, source=False) is None
    with_variant = _plan("open-redirect")
    with_variant.verification_context = {"variants": [{"id": "v", "request": {"method": "GET", "path": "/r"}}]}
    assert _blocker(with_variant, source=False) is None


# ── verify lists the test cases first and does not test what it cannot confirm ─

BASE = "https://app.example.com"
SCOPE = {"schema_version": 1, "base_url": BASE, "owner": {"name": "tester"},
         "window": {"from": "2026-01-01T00:00:00Z", "until": "2099-12-31T23:59:59Z"},
         "injection_inputs": [
             {"finding_id": f, "path": p, "input_location": loc, "input_name": n, "semantics": "literal"}
             for f, p, loc, n in (("T-1", "/rest/products/search", "params", "q"),
                                  ("T-2", "/rest/user/login", "json", "email"))]}
THREATS = [
    {"id": "T-1", "cwe": "CWE-89", "severity": "critical", "title": "sqli in search",
     "scenario": "GET /rest/products/search?q=' breaks the query.",
     "evidence": {"file": "routes/search.ts", "line": 23}},
    {"id": "T-2", "cwe": "CWE-89", "severity": "high", "title": "sqli in login",
     "attack_steps": ["I send POST /rest/user/login with ' OR 1=1--."],
     "evidence": {"file": "routes/login.ts", "line": 3}},
    {"id": "T-3", "cwe": "CWE-639", "severity": "high", "title": "idor",
     "evidence": {"file": "routes/b.ts", "line": 1}},
]


def _verify(tmp_path, monkeypatch, *extra):
    import yaml

    from appsec_verifier.tools import httpx_transport

    asked, sent = [], []

    class Planner:
        def next_step(self, ctx, history):
            asked.append(ctx.plan.id)
            return {"verdict": {"verdict": "not-reproducible", "rationale": "checked"}}

    def transport(method, url, headers, **kw):
        sent.append((method, url))
        return SimpleNamespace(status_code=200, headers={}, text="ok", content=b"ok", url=url)

    for name, doc in (("a.yaml", {"threats": THREATS}), ("s.yaml", SCOPE)):
        (tmp_path / name).write_text(yaml.safe_dump(doc))
    info = {"profile": "anthropic-api", "model": "m", "runtime": "fake", "auth": "none"}
    monkeypatch.setattr(cli, "_build_planner_factory", lambda args: (Planner, info))
    monkeypatch.setattr(httpx_transport, "transport_from_scope", lambda scope: transport)
    rc = cli.main(["verify", "--assessment", str(tmp_path / "a.yaml"), "--scope", str(tmp_path / "s.yaml"),
                   "--output", str(tmp_path / "out"), "--yes", "--rate", "0", "--screenshots", "none", *extra])
    path = tmp_path / "out" / "verification.yaml"
    report = yaml.safe_load(path.read_text()) if path.exists() else {"results": []}
    return rc, asked, sent, {r["finding_ref"]["id"]: (r["verdict"], r["rationale"]) for r in report["results"]}


def test_verify_shows_the_test_plan_and_does_not_test_what_this_run_cannot_confirm(tmp_path, monkeypatch, capsys):
    rc, asked, _, results = _verify(tmp_path, monkeypatch, "--verbose")
    out = capsys.readouterr().out
    assert rc == cli.EXIT_OK and asked == ["T-1"]
    assert out.index("Test plan     1 of 3 findings will be tested") < out.index("Preflight")   # before contact
    assert "  T-1  critical  sqli in search · GET /rest/products/search\n" in out
    assert "Not testable  2 findings need what this run does not have (--test-all tries anyway)" in out
    assert "test identity" in out and "→ test accounts: --account, or --identities FILE" in " ".join(out.split())
    # T-2 names only a POST; the proof sends each control twice, so --allow-intrusive is required.
    assert "intrusive mode" in out
    assert "→ run with --allow-intrusive" in " ".join(out.split())
    # verify gives a few words per need; preflight shows how to provide it
    assert "how to provide each, with lines to copy: appsec-verifier preflight" in out
    assert "create an identities file" not in out and "the injection proof sends every control twice" not in out
    assert "Identities  :" not in out            # what is missing is said once, in the test plan
    assert "Parallel  " not in out               # one finding to test, so none is tested beside it (VER-065)
    listed = out[out.index("\nResults\n"):]
    assert "T-1  critical  injection       not attempted (low)" in listed
    assert "no answered target request" in listed
    assert "· T-2 high injection needs intrusive mode sqli in login run with --allow-intrusive" in " ".join(
        listed.split())
    assert ("· T-3 high access-control needs test identity idor test accounts: --account, or --identities FILE"
            in " ".join(listed.split()))
    assert "Verdicts   : 3 not tested\n" in out
    assert results["T-1"][0] == "not-attempted"
    assert results["T-2"] == ("not-attempted", "not tested: safe mode; every request the finding names writes, "
                                               "and the proof sends each control twice")
    assert results["T-3"] == ("not-attempted", "not tested: no test identity; the proof compares two identities")


def test_without_the_proof_browser_the_settings_say_what_the_run_loses(tmp_path, monkeypatch, capsys):
    """The test plan names what the browser lacks for the XSS finding; the Browser line still says what the run
    loses, also for the findings it tests, without repeating the reason."""
    from appsec_verifier.tools.browser import BrowserUnavailable, ProofBrowser

    def missing():
        raise BrowserUnavailable("Chrome is missing here")

    monkeypatch.setattr(ProofBrowser, "check_available", staticmethod(missing))
    monkeypatch.setitem(globals(), "THREATS", [*THREATS, {
        "id": "T-4", "cwe": "CWE-79", "severity": "high", "title": "xss in search",
        "scenario": "GET /rest/products/search?q=<img> shows the input unescaped.",
        "evidence": {"file": "routes/search.ts", "line": 30}}])
    _verify(tmp_path, monkeypatch, "--verbose", "--screenshots", "xss,injection")
    before, results = (" ".join(part.split()) for part in capsys.readouterr().out.split("\nResults\n", 1))
    assert ("Browser : unavailable; XSS findings cannot be confirmed and no finding gets screenshots or HTTP images"
            in before)
    assert "proof browser T-4 → Chrome is missing here" in before and before.count("Chrome is missing here") == 1
    assert "needs proof browser xss in search Chrome is missing here" in results    # not the install text


def test_test_all_tests_them_anyway(tmp_path, monkeypatch, capsys):
    assert sorted(_verify(tmp_path, monkeypatch, "--test-all")[1]) == ["T-1", "T-2", "T-3"]   # tested together
    out = capsys.readouterr().out
    assert "Test plan     3 of 3 findings will be tested" in out and "cannot be confirmed" in out
    assert "Parallel   : 3 findings at the same time" in out


def test_when_nothing_can_be_tested_nothing_is_contacted_or_written(tmp_path, monkeypatch, capsys):
    rc, asked, sent, results = _verify(tmp_path, monkeypatch, "--only", "T-2,T-3")
    assert rc == cli.EXIT_BLOCKED and asked == [] and sent == [] and results == {}
    captured = capsys.readouterr()
    assert "Test plan     this run can test none of them" in captured.out
    assert "✗ Nothing to test in this run; no report was written" in captured.err
    assert "→ provide what the findings above need, or use --test-all" in captured.err
    assert "Nothing was contacted." in captured.err and "The same run without questions" not in captured.out


def test_the_test_plan_gives_lines_to_copy_and_the_browser_s_actual_cause(monkeypatch):
    monkeypatch.setenv("COLUMNS", "200")
    plans = [_plan("ssrf"), _plan("xss")]
    plans[1].id = "T-2"
    blocked = {"T-1": ("callback", "no callback in the scope"), "T-2": ("browser", "no proof browser")}
    lines = cli._test_cases(cli.Style(False), plans, blocked, {"browser": ["Playwright is not installed; run `x`"]})
    text = "\n".join(lines)
    assert '  callback: {host: 127.0.0.1, port: 8099, base_url: "http://127.0.0.1:8099"}\n' in text
    assert "→ Playwright is not installed; run `x`" in text and "install Playwright and Google Chrome" not in text
    brief = "\n".join(cli._test_cases(cli.Style(False), plans, blocked, {"browser": ["Playwright is not installed"]},
                                      full=False))
    assert "→ a callback in a scope file\n" in brief and "callback: {host" not in brief
    assert "→ Playwright is not installed\n" in brief and "appsec-verifier preflight" in brief


def test_on_a_terminal_a_test_plan_line_wraps_under_its_title_and_keeps_a_path_whole(monkeypatch):
    """Cut at the terminal's width, a line lost the requests it names; it wraps instead, in verify and preflight."""
    monkeypatch.setenv("COLUMNS", "80")
    plan = _plan("access-control", GET_LOGIN, Endpoint("GET", "/a/very/long/path/to/a/record/:id", True))
    plan.title = "Missing ownership check on records"
    sgr = __import__("re").compile(r"\x1b\[[0-9;]*m")
    st = cli.Style(True)
    for full in (False, True):
        lines = cli._test_cases(st, [plan], {}, full=full)[-2:]
        assert [sgr.sub("", line) for line in lines] == [
            "  T-1  high  Missing ownership check on records",
            " " * 13 + "GET /a, GET /a/very/long/path/to/a/record/:id"]      # the requests on a row of their own
        assert lines[1].endswith(st("GET /a, GET /a/very/long/path/to/a/record/:id", "muted"))
    assert cli._test_cases(cli.Style(False), [plan], {}, full=False)[-1].endswith("/record/:id")   # not a terminal


def test_a_long_title_and_long_requests_wrap_each_on_rows_of_their_own(monkeypatch):
    monkeypatch.setenv("COLUMNS", "60")
    plan = _plan("access-control", *(Endpoint("GET", f"/some/longer/path/number/{n}", True) for n in range(2)))
    plan.title = "Missing ownership check on the records of every other account"
    sgr = __import__("re").compile(r"\x1b\[[0-9;]*m")
    rows = [sgr.sub("", line) for line in cli._test_cases(cli.Style(True), [plan], {}, full=False)][-4:]
    assert all(len(row) <= 59 for row in rows)
    assert " ".join(row.strip() for row in rows[:2]).endswith(plan.title)
    assert " ".join(row.strip() for row in rows[2:]) == "GET /some/longer/path/number/0, GET /some/longer/path/number/1"


def test_a_finding_with_declared_variants_groups_them_under_one_header(monkeypatch):
    """Varianten erscheinen nicht als Duplikate; unterscheiden sie sich, steht darunter je eine eingerueckte
    Zeile mit `variant_id  METHOD path` in Ausfuehrungsreihenfolge, und die Finding-Zeile nennt keine Anfragen."""
    from dataclasses import replace
    monkeypatch.setenv("COLUMNS", "200")
    base = _plan("xss", Endpoint("POST", "/api/Feedbacks", True))
    base.title = "Angular sanitizer bypass"
    variants = [
        {"id": "v-html", "request": {"method": "POST", "path": "/api/Feedbacks"}},
        {"id": "v-svg",  "request": {"method": "POST", "path": "/api/Feedbacks"}},
        {"id": "v-page", "request": {"method": "GET",  "path": "/#/about"}},
    ]
    plans = [replace(base, variant_id=v["id"], variant_digest="d" * (i + 1),
                     verification_context={"version": 1, "variants": [v]}) for i, v in enumerate(variants)]
    out = cli._test_cases(cli.Style(False), plans, {})
    text = "\n".join(out)
    assert sum(1 for line in out if line.lstrip().startswith("T-1 ")) == 1     # eine Kopfzeile, keine drei
    assert out[2:5] == ["", "  Cross-Site Scripting (XSS) · 1 finding", "  T-1  high  Angular sanitizer bypass"]
    assert "3 variants" not in text
    assert "v-html  POST /api/Feedbacks" in text
    assert "v-svg  POST /api/Feedbacks" in text
    assert "v-page  GET /#/about" in text
    # Ohne Varianten bleibt alles beim Alten.
    one = cli._test_cases(cli.Style(False), [base], {})
    assert "variants" not in "\n".join(one) and sum(1 for line in one if line.lstrip().startswith("T-1 ")) == 1


def test_variants_alike_in_request_and_inputs_share_the_finding_s_line(monkeypatch):
    """Variants with the same request and inputs get no rows: the finding's line names the request they share and
    their count. Inputs alone set two variants of one request apart. A finding without a request says so."""
    from dataclasses import replace

    monkeypatch.setenv("COLUMNS", "200")
    base = _plan("injection", Endpoint("GET", "/rest/products/search", None), Endpoint("GET", "/rest/other", None))
    base.title = "SQL injection in product search"
    search = {"method": "GET", "path": "/rest/products/search", "inputs": [{"location": "query", "name": "q"}]}

    def variants(*declared):
        return [replace(base, variant_id=v["id"], variant_digest=str(i) * 16,
                        verification_context={"version": 1, "variants": [v]}) for i, v in enumerate(declared)]

    alike = cli._test_cases(cli.Style(False), variants({"id": "variant-001", "request": search, "hypothesis": "a"},
                                                       {"id": "variant-002", "request": search, "hypothesis": "b"}), {})
    assert alike[-1] == ("  T-1  high  SQL injection in product search · GET /rest/products/search"
                         " · 2 variants")
    assert "variant-00" not in "\n".join(alike)
    header = {**search, "inputs": [{"location": "header", "name": "X-Search"}]}
    rows = cli._test_cases(cli.Style(False), variants({"id": "variant-001", "request": search},
                                                      {"id": "variant-002", "request": header}), {})
    assert rows[4] == "  T-1  high  SQL injection in product search"
    assert rows[5].endswith("  variant-001  GET /rest/products/search  q (query)")
    assert rows[6].endswith("  variant-002  GET /rest/products/search  X-Search (header)")
    assert "custom header" in " ".join(rows[7:])
    nothing = cli._test_cases(cli.Style(False), [_plan("xss")], {})
    assert nothing[-1] == "  T-1  high  t · no request in the assessment"


def test_the_request_hint_names_a_scope_entry_only_where_one_can_name_the_request(monkeypatch):
    """--source helps only when the finding's file declares its route; a test_resources entry names the request
    of an access-control finding, and no scope entry does that for SSRF and the other classes."""
    monkeypatch.setenv("COLUMNS", "200")
    reason = ("route", "the assessment names no request for this finding, and without --source none can be read")
    ssrf, access = _plan("ssrf"), _plan("access-control")
    access.id = "T-2"
    for full, source, scope in ((True, "with --source, a route declared in the finding's file", "access-control "
                                 "finding can name its request in a test_resources entry"),
                                (False, "→ --source, if the finding's file declares its route",
                                 "for access control a test_resources entry")):
        alone = "\n".join(cli._test_cases(cli.Style(False), [ssrf], {"T-1": reason}, full=full))
        assert source in alone and "test_resources" not in alone and "scope entry" not in alone
        both = "\n".join(cli._test_cases(cli.Style(False), [ssrf, access], {"T-1": reason, "T-2": reason}, full=full))
        assert source in both and scope in both and "injection_inputs" not in both


def test_the_identity_hint_names_the_login_the_assessment_lists_and_an_example():
    hints = cli._run_hints({"attack_surface": [{"entry_point": "POST /rest/user/login"}]}, "http://127.0.0.1:3000/",
                           None)
    assert "login the assessment names: POST http://127.0.0.1:3000/rest/user/login" in hints["identity"]
    assert hints["identity"][-1].startswith("example: ") and "browser" not in hints
    assert cli._run_hints({}, "http://x", "Playwright is not installed")["browser"] == ["Playwright is not installed"]
    assert not any(line.startswith("login") for line in cli._run_hints({}, "http://x", None)["identity"])


def test_the_settings_name_the_report_and_only_overwrite_replaces_it(tmp_path, monkeypatch, capsys):
    _verify(tmp_path, monkeypatch)
    out = capsys.readouterr().out
    assert f"Report     : {tmp_path / 'out' / 'verification.html'}\n" in out
    assert f"Report     : {tmp_path / 'out' / 'verification.html'} (HTML; Markdown: verification.md)\n" in out  # Done
    before = (tmp_path / "out" / "verification.md").read_text()
    for removed in (None, "verification.yaml", "verification.html"):    # the Markdown report alone counts too
        if removed:
            (tmp_path / "out" / removed).unlink()
        rc, asked, sent, _ = _verify(tmp_path, monkeypatch)
        captured = capsys.readouterr()
        assert rc == cli.EXIT_BLOCKED and asked == [] and sent == []
        assert f"There is already a report in {tmp_path / 'out'}" in captured.err
        assert "replace it with --overwrite, continue it with --resume" in captured.err
        assert "Nothing was contacted." in captured.err and "Report     :" not in captured.out
    assert (tmp_path / "out" / "verification.md").read_text() == before
    rc, asked, _, _ = _verify(tmp_path, monkeypatch, "--overwrite")
    assert rc == cli.EXIT_OK and asked == ["T-1"]
    assert f"Report     : replaces {tmp_path / 'out' / 'verification.html'}" in capsys.readouterr().out


def test_verify_writes_the_guide_last_and_keeps_a_readme_of_the_directorys_own(tmp_path, monkeypatch, capsys):
    """VER-080: the guide lists the run's files; a README.md that is not the Verifier's stays, as in the Analyzer."""
    rc, _, _, _ = _verify(tmp_path, monkeypatch)
    guide = tmp_path / "out" / "README.md"
    assert rc == cli.EXIT_OK and guide.read_text().startswith("---\nguide_version: ")
    assert "- `verification.yaml`:" in guide.read_text() and "- `agent-log.jsonl`:" in guide.read_text()
    assert f"{guide}" in capsys.readouterr().out
    guide.write_text("# Project notes\n")
    rc, _, _, _ = _verify(tmp_path, monkeypatch, "--overwrite")
    assert rc == cli.EXIT_OK and guide.read_text() == "# Project notes\n"
    assert "holds a README.md of its own" in capsys.readouterr().out


def test_resume_and_overwrite_together_are_a_usage_error(tmp_path, monkeypatch, capsys):
    with pytest.raises(SystemExit) as stop:
        cli.main(["verify", "--assessment", "a.yaml", "--url", "http://x", "--resume", "--overwrite"])
    assert stop.value.code == cli.EXIT_BLOCKED
    assert "argument --overwrite: not allowed with argument --resume" in capsys.readouterr().err


def test_the_test_plan_counts_findings_not_their_variants(monkeypatch):
    """The head names how many findings this run verifies, with the runs their variants add; Not testable
    counts each blocked finding once, however many variants it has."""
    from dataclasses import replace

    from appsec_verifier.planning import evidence_id

    monkeypatch.setenv("COLUMNS", "200")
    get = Endpoint("GET", "/x", None)
    tested = [replace(_plan("injection", get), variant_id=v, variant_digest=d) for v, d in (("a", "aa"), ("b", "bb"))]
    blocked_plans = [replace(_plan("ssrf", get), id="T-2", variant_id=v, variant_digest=d)
                     for v, d in (("c", "cc"), ("d", "dd"))]
    blocked = {evidence_id(p): ("callback", "no callback in the scope") for p in blocked_plans}
    text = "\n".join(cli._test_cases(cli.Style(False), [*tested, *blocked_plans], blocked))
    assert "Test plan     1 of 2 findings will be tested (2 runs with their variants)" in text
    assert "Not testable  1 finding needs what this run does not have" in text
    assert text.count("T-2") == 1


def test_not_testable_does_not_count_a_finding_the_run_tests_through_another_variant(monkeypatch):
    """Run 136: 8 findings tested and 27 not testable of 32, as T-001, T-033 and T-034 ran one variant and could
    not run the others. Such a finding is named with its blocked variants' number and not counted as not
    testable, so the two counts add up to the selection."""
    from dataclasses import replace

    from appsec_verifier.planning import evidence_id

    monkeypatch.setenv("COLUMNS", "200")
    get = Endpoint("GET", "/x", None)
    runs = replace(_plan("injection", get), variant_id="a", variant_digest="aa")
    partly = [replace(_plan("injection", get), variant_id=v, variant_digest=d) for v, d in (("b", "bb"), ("c", "cc"))]
    whole = replace(_plan("ssrf", get), id="T-2", variant_id="d", variant_digest="dd")
    blocked = {evidence_id(p): ("intrusive", "safe mode") for p in (*partly, whole)}
    text = "\n".join(cli._test_cases(cli.Style(False), [runs, *partly, whole], blocked))
    assert "Test plan     1 of 2 findings will be tested" in text
    assert ("Not testable  1 finding, and variants of 1 finding it tests, need what this run does not have "
            "(--test-all tries anyway)") in text
    assert f"intrusive mode   2  {runs.id} (2 variants), T-2\n" in text
    only = "\n".join(cli._test_cases(cli.Style(False), [runs, *partly], {evidence_id(p): ("intrusive", "x")
                                                                          for p in partly}))
    assert "Not testable  variants of 1 finding it tests need what this run does not have" in only


def test_the_settings_count_findings_and_name_the_quick_ones_added():
    """The selection line counts findings, not variants, and says how many quick ones were added below."""
    from dataclasses import replace

    from appsec_verifier.limits import Limits
    from appsec_verifier.planning import QUICK_REASON

    get = Endpoint("GET", "/x", None)
    high = [replace(_plan("injection", get), severity="high", variant_id=v, variant_digest=v) for v in ("a", "b")]
    added = replace(_plan("xss", get), id="T-2", severity="medium", selection_reason=QUICK_REASON)
    info = {"profile": "anthropic-api", "model": "m", "runtime": "fake", "auth": "none"}
    rows = cli._verify_settings(cli.Style(False), "a.yaml", "http://t", {}, [*high, added], Limits(), True, True,
                                info, floor="high")
    line = next(row for row in rows if "Selection" in row)
    assert "2 findings, severity high and above, with 1 quick below it" in line
    categories = next(row for row in rows if "Categories" in row)        # the findings of each category (VER-026)
    assert categories.endswith(": Injection 1 · Cross-Site Scripting (XSS) 1")


def test_the_settings_explain_the_colours_of_the_results_before_the_first_finding():
    """VER-013: each result's colour is explained in that colour, and not verified is not read as absent."""
    from appsec_verifier.limits import Limits

    st = cli.Style(True)
    info = {"profile": "anthropic-api", "model": "m", "runtime": "fake", "auth": "none"}
    plans = [_plan("xss", Endpoint("GET", "/x", None))]
    rows = cli._verify_settings(st, "a.yaml", "http://t", {}, plans, Limits(), True, True, info)
    legend = "\n".join(rows[next(i for i, row in enumerate(rows) if "Results" in row):])    # may take two rows
    plain = cli._verify_settings(cli.Style(False), "a.yaml", "http://t", {}, plans, Limits(), True, True, info)[-1]
    assert plain.split(":", 1)[0].strip() == "Results"
    for text, role in (("verified: a weakness to fix", "critical"), ("undecided: check again", "warn"),
                       ("not verified: not shown by the tests, may still exist", "muted")):
        assert st(text, role) in legend, text


def test_the_settings_show_model_and_effort_in_a_row_of_their_own():
    """As the Analyzer's Models row: the model and the effort sent, apart from profile, runtime and login."""
    from appsec_verifier.limits import Limits

    plans = [_plan("xss", Endpoint("GET", "/x", None))]
    for effort, model_row in (("low", "m · effort low"), (None, "m")):
        info = {"profile": "claude", "model": "m", "effort": effort, "runtime": "Claude CLI 2", "auth": "login"}
        rows = {row.split(":", 1)[0].strip(): row.split(":", 1)[1].strip()
                for row in cli._verify_settings(cli.Style(False), "a.yaml", "http://t", {}, plans, Limits(), True,
                                                True, info) if row.lstrip().startswith(("Profile", "Model"))}
        assert rows["Profile"] == "claude · Claude CLI 2 · login" and rows["Model"] == model_row


def test_preflight_shows_the_plan_of_an_intrusive_run_when_asked(tmp_path, monkeypatch, capsys):
    """`preflight --allow-intrusive` plans as `verify --allow-intrusive` would: T-2 names only a POST."""
    import yaml

    for name, doc in (("a.yaml", {"threats": THREATS}), ("s.yaml", SCOPE)):
        (tmp_path / name).write_text(yaml.safe_dump(doc))
    monkeypatch.setenv("ANTHROPIC_API_KEY", "offline-placeholder")
    files = ["--assessment", str(tmp_path / "a.yaml"), "--scope", str(tmp_path / "s.yaml"),
             "--profile", "anthropic-api", "--offline"]
    cli.main(["preflight", *files])
    safe = " ".join(capsys.readouterr().out.split())
    cli.main(["preflight", *files, "--allow-intrusive"])
    intrusive = " ".join(capsys.readouterr().out.split())
    assert "intrusive mode" in safe and "T-2" in safe[safe.index("Not testable"):]
    assert "intrusive mode" not in intrusive and "T-2" not in intrusive[intrusive.index("Not testable"):]


def test_preflight_refuses_an_intrusive_plan_the_scope_forbids(tmp_path, monkeypatch, capsys):
    import yaml

    for name, doc in (("a.yaml", {"threats": THREATS}), ("s.yaml", {**SCOPE, "allow_state_change": False})):
        (tmp_path / name).write_text(yaml.safe_dump(doc))
    monkeypatch.setenv("ANTHROPIC_API_KEY", "offline-placeholder")
    rc = cli.main(["preflight", "--assessment", str(tmp_path / "a.yaml"), "--scope", str(tmp_path / "s.yaml"),
                   "--profile", "anthropic-api", "--offline", "--allow-intrusive"])
    assert rc == cli.EXIT_BLOCKED and "the scope file forbids write requests" in capsys.readouterr().out


def test_readiness_counts_once_and_explains_session_setup():
    from dataclasses import replace

    from appsec_verifier.planning import evidence_id

    ready = _plan("injection", GET_LOGIN)
    blocked = replace(_plan("session"), id="T-2")
    uncertain = replace(_plan("ssrf"), id="T-3")
    conditional = replace(ready, id="T-4", preparation=(POST,))
    other = replace(ready, variant_digest="a" * 64)
    plans = [ready, blocked, uncertain, conditional, other]
    selected = [*plans, replace(ready, id="T-5", status="unsupported")]
    missing = {evidence_id(blocked): _blocker(blocked), evidence_id(other): ("identity", "missing")}
    out = "\n".join(cli._readiness(cli.Style(False), selected, plans, missing, 90))
    assert "1 ready · 1 conditional · 1 uncertain · 1 blocked · 1 unsupported" in out
    assert "30.0s per scheduled finding" in out
    assert "session_checks" in "\n".join(cli._test_cases(cli.Style(False), plans, missing))
    forced = "\n".join(cli._readiness(cli.Style(False), selected, plans, missing, 90, test_all=True))
    assert "22.5s per scheduled finding" in forced and "session_checks" in forced
    ranks = cli._readiness_ranks(selected, plans, missing)
    brief = "\n".join(cli._readiness(cli.Style(False), selected, plans, missing, 90, plan_ranks=ranks))
    assert "T-3" not in brief and "T-4" not in brief
    plan = cli._test_cases(cli.Style(False), plans, missing, full=False, ranks=ranks)
    assert any("T-3" in line and "uncertain" in line for line in plan)
    assert any("T-4" in line and "conditional" in line for line in plan)


def test_compact_results_separate_missing_prerequisites_from_unanswered_requests(tmp_path, monkeypatch, capsys):
    _verify(tmp_path, monkeypatch)
    results = capsys.readouterr().out.split("\nResults\n")[1].split("\nDone\n")[0]
    assert "Not attempted (1)" in results and "No answered target request" in results
    assert "Missing prerequisites (2)" in results
    assert "1  Intrusive mode" in results and "1  Test identity" in results


@pytest.mark.parametrize("word", ["ALL", "ANY"])
def test_a_route_for_every_method_serves_the_method_the_finding_names(word):
    surface = [{"entry_point": f"{word} /user/role/:user", "auth_required": True, "route_ids": ["R-003"]}]
    assert finding_endpoints({"scenario": "POST /user/role/2 makes me an admin."}, surface) == (
        Endpoint("POST", "/user/role/:user", True),)
    assert finding_endpoints({"route_ids": ["R-003"]}, surface) == (Endpoint("ALL", "/user/role/:user", True),)


GRAPHQL = [
    {"entry_point": "GRAPHQL Query pastes", "protocol": "GraphQL", "auth_required": True, "route_ids": ["R-012"],
     "notes": "graphql: Query.pastes(filter: String); endpoint: /graphql; registered: a.py:9; handler: a.py:20"},
    {"entry_point": "GRAPHQL Mutation addPaste", "protocol": "GraphQL", "auth_required": None, "route_ids": ["R-013"],
     "notes": "handler: a.py:40"},
    {"entry_point": "GET /pastes", "auth_required": None, "route_ids": ["R-014"]},
]


def test_a_graphql_operation_names_the_post_to_its_endpoint():
    expected = (Endpoint("POST", "/graphql", True),)
    assert finding_endpoints({"route_ids": ["R-012"]}, GRAPHQL) == expected
    assert finding_endpoints({"evidence": [{"file": "a.py", "line": 20}]}, GRAPHQL) == expected


def test_a_graphql_operation_without_an_endpoint_names_no_request_and_lends_no_login_to_the_endpoint():
    assert finding_endpoints({"route_ids": ["R-013"]}, GRAPHQL) == ()
    # The text names the endpoint, not the operation, whose sign-in says nothing about the other operations.
    assert finding_endpoints({"scenario": "POST /graphql with any query."}, GRAPHQL) == (
        Endpoint("POST", "/graphql", None),)
