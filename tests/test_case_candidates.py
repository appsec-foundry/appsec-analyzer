"""Applicability and starting candidates of test cases over a small web application (REQ-040)."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest
from analyzers import authz_confirm
from analyzers.arch_coverage_to_threats import select_and_build
from analyzers.route_inventory import build_inventory
from model import case_candidates as cc
from model.case_outcomes import load_catalog
from model.finding_intake import apply_intake

from tests.test_controller_fixture import FILES

# The controller fixture (an order route behind a verified JWT guard, a public
# login and a route behind an unresolvable guard) plus a guard that only
# decodes its token, one handler module with an ownership check, a check that
# exists only in a comment and no check at all, a role-guarded route, and a
# second component that serves the same resource.
SHOP = {
    **FILES,
    "server.js": FILES["server.js"].replace(
        "app.listen(3000)\n",
        "const { requireAuth } = require('./lib/decode')\n"
        "const invoices = require('./lib/invoices')\n"
        "app.get('/api/wallet/:id', requireAuth, (req, res) => res.json({ id: req.params.id }))\n"
        "app.get('/api/invoices/:id', authenticate, invoices.show())\n"
        "app.delete('/api/invoices/:id', authenticate, invoices.remove())\n"
        "app.get('/api/receipts/:id', authenticate, invoices.receipt())\n"
        "app.post('/api/users/:id/role', authenticate, requireRole('admin'), (req, res) => res.status(204).end())\n"
        "app.listen(3000)\n",
    ),
    "lib/decode.js": (
        "const jwt = require('jsonwebtoken')\n"
        "module.exports.requireAuth = (req, res, next) => {\n"
        "  const user = jwt.decode((req.headers.authorization || '').replace('Bearer ', ''))\n"
        "  if (!user) return res.status(401).end()\n"
        "  req.user = user\n"
        "  next()\n"
        "}\n"
    ),
    "lib/invoices.js": (
        "const Invoice = require('./model')\n"
        "module.exports.show = () => async (req, res) => {\n"
        "  const invoice = await Invoice.findById(req.params.id)\n"
        "  if (invoice.userId !== req.user.id) throw new Error('forbidden')\n"
        "  res.json(invoice)\n"
        "}\n"
        "module.exports.remove = () => async (req, res) => {\n"
        "  const invoice = await Invoice.findById(req.params.id)\n"
        "  // if (invoice.userId !== req.user.id) throw new Error('forbidden')\n"
        "  await invoice.destroy()\n"
        "  res.status(204).end()\n"
        "}\n"
        "module.exports.receipt = () => async (req, res) => {\n"
        "  const receipt = await Invoice.findById(req.params.id)\n"
        "  /* if (receipt.userId !== req.user.id) throw new Error('forbidden') */\n"
        "  res.json(receipt)\n"
        "}\n"
    ),
    "lib/model.js": "module.exports = { findById: async (id) => ({ id }) }\n",
    "admin/server.js": (
        "const express = require('express')\n"
        "const { authenticate } = require('../lib/auth')\n"
        "const Invoice = require('../lib/model')\n"
        "\n"
        "const app = express()\n"
        "\n"
        "app.get('/api/invoices/:id', authenticate, async (req, res) => {\n"
        "  const invoice = await Invoice.findById(req.params.id)\n"
        "  res.json(invoice)\n"
        "})\n"
    ),
}
COMPONENTS = {
    "api": ["server.js", "lib/auth.js", "lib/reports.js", "lib/decode.js", "lib/invoices.js", "lib/model.js"],
    "web": ["web/src/api.ts"],
    "admin": ["admin/server.js"],
}
CANDIDATE_ID = re.compile(r"pc-[0-9a-f]{16}")


def write_repo(root: Path, files: dict[str, str]) -> Path:
    for path, text in files.items():
        (root / path).parent.mkdir(parents=True, exist_ok=True)
        (root / path).write_text(text, encoding="utf-8")
    return root


def shop_facts(root: Path) -> tuple[dict, list[dict], dict]:
    """(facts, scanner findings, inventory) of the shop as the controller would build them."""
    write_repo(root, SHOP)
    inventory = build_inventory(root)
    findings = authz_confirm.build_document(root, inventory)["findings"]
    return cc.route_facts(root, inventory, findings, components=COMPONENTS), findings, inventory


def route_id(facts: dict, method: str, path: str, file: str = "server.js") -> str:
    return next(
        row["route_id"]
        for row in facts["routes"].values()
        if (row["method"], row["path"], row["handler_file"]) == (method, path, file)
    )


@pytest.fixture(scope="module")
def catalog():
    return load_catalog()


@pytest.fixture(scope="module")
def shop(tmp_path_factory):
    return shop_facts(tmp_path_factory.mktemp("shop"))


def _case(catalog, case_id):
    return next(case for case in catalog["test_cases"] if case["id"] == case_id)


# --- facts --------------------------------------------------------------------


def test_facts_record_route_authentication_and_handler_evidence(shop):
    facts, _, _ = shop
    orders = facts["routes"][route_id(facts, "GET", "/api/orders/:id")]
    assert (orders["authn_signal"], orders["authn_handler_signal"]) == ("middleware_present", "verified")
    assert orders["object_id"] and orders["handler_read"] and not orders["object_access"]
    login = facts["routes"][route_id(facts, "POST", "/rest/login")]
    assert (login["authn_signal"], login["object_id"]) == ("absent", False)
    wallet = facts["routes"][route_id(facts, "GET", "/api/wallet/:id")]
    assert wallet["authn_handler_signal"] == "decode_only"
    show = facts["routes"][route_id(facts, "GET", "/api/invoices/:id")]
    assert show["ownership_predicate"] and show["object_access"]
    assert ["lib/invoices.js", 2, 6] in show["chain"]
    # A check written only in a line or block comment is no ownership predicate.
    for path, method in (("/api/invoices/:id", "DELETE"), ("/api/receipts/:id", "GET")):
        row = facts["routes"][route_id(facts, method, path)]
        assert row["object_access"] and not row["ownership_predicate"]
        assert row["scanner_rules"] == ["AUTHZ-301"]


def test_facts_are_plain_data_without_absolute_paths(shop):
    facts, _, inventory = shop
    text = json.dumps(facts)
    assert json.loads(text) == facts
    assert inventory["repo_root"] not in text
    assert all(not path.startswith("/") for path in facts["files"])


def test_routes_belong_to_the_component_that_owns_their_handler(shop):
    facts, _, _ = shop
    components = facts["components"]
    assert route_id(facts, "GET", "/api/invoices/:id", "admin/server.js") in components["admin"]["route_ids"]
    assert components["web"]["route_ids"] == []
    api = set(components["api"]["route_ids"])
    assert {row["route_id"] for row in facts["routes"].values() if row["handler_file"] == "server.js"} == api


# --- applicability ------------------------------------------------------------


def test_signals_apply_per_component(catalog, shop):
    facts, _, _ = shop
    assert cc.applies(_case(catalog, "TC-AUTHN-01"), facts, "api") == (True, cc.APPLIES_REASONS["routes"])
    assert cc.applies(_case(catalog, "TC-AUTHZ-01"), facts, "api")[0]
    assert cc.applies(_case(catalog, "TC-AUTHN-02"), facts, "api") == (True, cc.APPLIES_REASONS["jwt_usage"])
    # The browser client registers no routes and handles no tokens.
    assert cc.applies(_case(catalog, "TC-AUTHN-01"), facts, "web") == (False, cc.NOT_APPLICABLE_REASON)
    assert cc.applies(_case(catalog, "TC-AUTHZ-01"), facts, "web")[0] is False
    assert cc.applies(_case(catalog, "TC-AUTHN-02"), facts, "web")[0] is False
    assert cc.applies(_case(catalog, "TC-DATA-02"), facts, "web") == (True, cc.APPLIES_REASONS["always"])
    # Without a component the whole repository counts.
    assert cc.applies(_case(catalog, "TC-AUTHN-02"), facts)[0]


def test_a_signal_without_an_evaluator_applies(catalog, shop):
    facts, _, _ = shop
    assert cc.applies(_case(catalog, "TC-INFRA-01"), facts, "web") == (True, cc.NO_EVALUATOR_REASON)
    assert cc.applies({"applies_when": [{"signal": "quantum_usage"}]}, facts, "web") == (True, cc.NO_EVALUATOR_REASON)
    assert cc.applies({"applies_when": []}, facts, "web") == (True, cc.NO_EVALUATOR_REASON)
    # One evaluated signal that is missing does not outweigh one that cannot be evaluated.
    mixed = {"applies_when": [{"signal": "jwt_usage"}, {"signal": "quantum_usage"}]}
    assert cc.applies(mixed, facts, "web") == (True, cc.NO_EVALUATOR_REASON)


def test_a_signal_mentioned_only_in_comments_or_test_files_does_not_apply(catalog, tmp_path):
    mentions = {
        "app.js": (
            "const express = require('express')\n"
            "// const jwt = require('jsonwebtoken')\n"
            "/* jwt.verify(token, key); app.get('/api/orders/:id', handler) */\n"
            "const app = express()\n"
            "// app.get('/api/orders/:id', (req, res) => res.json({}))\n"
        ),
        "worker.py": "# import jwt\n# subprocess.run(['ls'])\nprint('ready')\n",
        "test/auth.test.js": "const jwt = require('jsonwebtoken')\njwt.verify(token, key)\n",
        "src/auth.spec.ts": "import jwt from 'jsonwebtoken'\n",
        "tests/test_run.py": "import subprocess\nsubprocess.run(['ls'])\n",
    }
    root = write_repo(tmp_path / "mentions", mentions)
    facts = cc.route_facts(root, build_inventory(root), [], components={"app": list(mentions)})
    assert facts["routes"] == {}
    for case_id in ("TC-AUTHN-01", "TC-AUTHN-02", "TC-AUTHZ-01", "TC-INPUT-03"):
        assert cc.applies(_case(catalog, case_id), facts, "app") == (False, cc.NOT_APPLICABLE_REASON), case_id

    # The same code outside a comment applies.
    code = {
        "app.js": "const jwt = require('jsonwebtoken')\nconst express = require('express')\nconst app = express()\n"
        "app.get('/api/orders/:id', (req, res) => res.json({}))\n",
        "worker.py": "import subprocess\nsubprocess.run(['ls'])\n",
    }
    root = write_repo(tmp_path / "code", code)
    facts = cc.route_facts(root, build_inventory(root), [], components={"app": list(code)})
    for case_id in ("TC-AUTHN-01", "TC-AUTHN-02", "TC-AUTHZ-01", "TC-INPUT-03"):
        assert cc.applies(_case(catalog, case_id), facts, "app")[0], case_id


# --- starting candidates ------------------------------------------------------


def test_object_routes_and_scanner_hits_form_one_candidate_per_location(catalog, shop):
    facts, findings, _ = shop
    case = _case(catalog, "TC-AUTHZ-01")
    result = cc.starting_candidates(case, "api", facts, findings)
    candidates = result["candidates"]
    assert result["overflow"] == 0
    # Routes with an identifier in the path, and the login, whose body could carry one.
    expected = {
        route_id(facts, method, path)
        for method, path in (
            ("GET", "/api/orders/:id"),
            ("POST", "/rest/login"),
            ("GET", "/api/wallet/:id"),
            ("GET", "/api/invoices/:id"),
            ("DELETE", "/api/invoices/:id"),
            ("GET", "/api/receipts/:id"),
            ("POST", "/api/users/:id/role"),
        )
    }
    assert {row["route_id"] for row in candidates} == expected
    assert len(candidates) == len(expected)
    for row in candidates:
        assert CANDIDATE_ID.fullmatch(row["candidate_id"])
        assert row["origin"] == "pre-check"
        assert row["anchor"] == {
            "file": facts["routes"][row["route_id"]]["handler_file"],
            "line": facts["routes"][row["route_id"]]["handler_line"],
        }
    # The AUTHZ-301 hits sit at their routes' registrations and come first.
    flagged = [row for row in candidates if "rule_ids" in row]
    assert [row["rule_ids"] for row in flagged] == [["AUTHZ-301"], ["AUTHZ-301"]]
    assert candidates[: len(flagged)] == flagged
    # The admin component's hit on the same resource stays with the admin component.
    admin = cc.starting_candidates(case, "admin", facts, findings)["candidates"]
    assert [row["anchor"]["file"] for row in admin] == ["admin/server.js"]
    assert admin[0]["rule_ids"] == ["AUTHZ-301"]


def test_candidate_ids_are_stable_and_distinct_per_case_and_component(catalog, shop):
    facts, findings, _ = shop
    first = cc.starting_candidates(_case(catalog, "TC-AUTHZ-01"), "api", facts, findings)["candidates"]
    again = cc.starting_candidates(_case(catalog, "TC-AUTHZ-01"), "api", facts, findings)["candidates"]
    assert first == again
    ids = {row["candidate_id"] for row in first}
    assert len(ids) == len(first)
    other_case = cc.starting_candidates(_case(catalog, "TC-AUTHN-01"), "api", facts, findings)["candidates"]
    assert not ids & {row["candidate_id"] for row in other_case}


def test_route_facts_select_the_candidates_of_each_case(catalog, shop):
    facts, findings, _ = shop
    # Authentication covers every route of the component.
    authn = cc.starting_candidates(_case(catalog, "TC-AUTHN-01"), "api", facts, findings)["candidates"]
    assert {row["route_id"] for row in authn} == set(facts["components"]["api"]["route_ids"])
    routes = facts["components"]["api"]["route_ids"]
    # Privileged operations start from the missing-authentication and missing-authorization suspects and every
    # state-changing route, whatever its guards: a guard known by name proves no role check.
    authz = cc.starting_candidates(_case(catalog, "TC-AUTHZ-02"), "api", facts, findings)["candidates"]
    changing = {"POST", "PUT", "PATCH", "DELETE", "ALL"}
    assert {row["route_id"] for row in authz} == {
        rid
        for rid in routes
        if facts["routes"][rid]["missing_auth_suspect"]
        or facts["routes"][rid]["missing_authz_suspect"]
        or facts["routes"][rid]["method"].upper() in changing
    }
    # Privileged fields start from every route that accepts a request body.
    fields = cc.starting_candidates(_case(catalog, "TC-AUTHZ-03"), "api", facts, findings)["candidates"]
    assert fields and {row["route_id"] for row in fields} == {
        rid for rid in routes if facts["routes"][rid]["method"].upper() in {"POST", "PUT", "PATCH", "ALL"}
    }
    # A case without route facts starts from its rules only.
    assert cc.starting_candidates(_case(catalog, "TC-SESSION-01"), "api", facts, [])["candidates"] == []
    # The browser client has no route candidates.
    assert cc.starting_candidates(_case(catalog, "TC-AUTHN-01"), "web", facts, findings)["candidates"] == []


def test_the_cap_keeps_scanner_hits_and_counts_the_rest(catalog, shop):
    facts, findings, _ = shop
    case = _case(catalog, "TC-AUTHZ-01")
    full = cc.starting_candidates(case, "api", facts, findings)["candidates"]
    capped = cc.starting_candidates(case, "api", facts, findings, cap=2)
    assert capped["candidates"] == full[:2]
    assert all("rule_ids" in row for row in capped["candidates"])
    assert capped["overflow"] == len(full) - 2
    assert cc.starting_candidates(case, "api", facts, findings, cap=0) == {"candidates": [], "overflow": len(full)}
    for cap in (-1, 2.5, True, "40"):
        with pytest.raises(ValueError):
            cc.starting_candidates(case, "api", facts, findings, cap=cap)


def test_owner_checks_also_start_from_routes_that_take_a_body(catalog, tmp_path):
    reviews = {
        "app.js": "const express = require('express')\nconst app = express()\n"
        "app.patch('/rest/reviews', (req, res) => res.json({ id: req.body.id }))\n"
        "app.get('/rest/status', (req, res) => res.json({}))\n",
    }
    root = write_repo(tmp_path / "reviews", reviews)
    facts = cc.route_facts(root, build_inventory(root), [], components={"app": list(reviews)})
    case = _case(catalog, "TC-AUTHZ-01")
    # The update takes the review's identifier from the body, not from the path.
    assert cc.applies(case, facts, "app") == (True, cc.APPLIES_REASONS["object_id_routes"])
    candidates = cc.starting_candidates(case, "app", facts, [])["candidates"]
    assert [facts["routes"][row["route_id"]]["path"] for row in candidates] == ["/rest/reviews"]
    # A component that only reads without an identifier gives the owner check nothing to start from.
    status = {"app.js": reviews["app.js"].replace("app.patch('/rest/reviews', ", "app.get('/rest/reviews', ")}
    root = write_repo(tmp_path / "status", status)
    facts = cc.route_facts(root, build_inventory(root), [], components={"app": list(status)})
    assert cc.applies(case, facts, "app") == (False, cc.NOT_APPLICABLE_REASON)


def test_role_checks_also_start_from_authenticated_reads_without_an_identifier(catalog, tmp_path):
    lists = {
        "server.js": "const express = require('express')\nconst { authenticate } = require('./lib/auth')\n"
        "const app = express()\n"
        "app.get('/rest/users', authenticate, (req, res) => res.json([]))\n"
        "app.get('/rest/products', (req, res) => res.json([]))\n",
        "lib/auth.js": FILES["lib/auth.js"],
    }
    root = write_repo(tmp_path, lists)
    facts = cc.route_facts(root, build_inventory(root), [], components={"api": list(lists)})
    users = facts["routes"][route_id(facts, "GET", "/rest/users")]
    # No inventory flag selects the user list; only its authentication does.
    assert not users["missing_authz_suspect"] and users["authn_signal"] == "middleware_present"
    candidates = cc.starting_candidates(_case(catalog, "TC-AUTHZ-02"), "api", facts, [])["candidates"]
    # The public catalog needs no role.
    assert [row["route_id"] for row in candidates] == [users["route_id"]]


def test_architecture_rule_hits_start_their_test_cases(catalog, tmp_path):
    files = {
        "server.js": "const express = require('express')\nconst app = express()\n"
        "app.get('/api/orders/:id', (req, res) => res.json(orders.find(req.params.id)))\n",
    }
    root = write_repo(tmp_path, files)
    facts = cc.route_facts(root, build_inventory(root), [], components={"api": list(files)})
    candidate = {
        "rule_id": "ARCH-BOLA-001",
        "confidence": "high",
        "severity_cap": "High",
        "stride": "Elevation of Privilege",
        "cwe": "CWE-639",
        "evidence": [{"file": "server.js", "line": 3}],
    }
    # The bridge names the rule as rule_id; the controller then gives the hit its component.
    (threat,), _ = select_and_build({"anti_pattern_candidates": [candidate]})
    apply_intake(threat, dispatch_component="api", component_name="API")
    candidates = cc.starting_candidates(_case(catalog, "TC-AUTHZ-01"), "api", facts, [threat])["candidates"]
    assert [row.get("rule_ids") for row in candidates] == [["ARCH-BOLA-001"]]


def test_role_checks_also_start_from_management_reads_without_authentication(catalog, tmp_path):
    files = {
        "server.js": "const express = require('express')\nconst app = express()\n"
        "app.get('/actuator/heapdump', (req, res) => res.send(dump()))\n"
        "app.get('/actuator/health', (req, res) => res.json({ status: 'UP' }))\n"
        "app.get('/rest/products', (req, res) => res.json([]))\n",
    }
    root = write_repo(tmp_path, files)
    facts = cc.route_facts(root, build_inventory(root), [], components={"api": list(files)})
    heapdump = facts["routes"][route_id(facts, "GET", "/actuator/heapdump")]
    # An anonymous read is no authorization suspect, which needs an authenticated route, and changes no state.
    assert heapdump["missing_auth_suspect"] and not heapdump["missing_authz_suspect"]
    candidates = cc.starting_candidates(_case(catalog, "TC-AUTHZ-02"), "api", facts, [])["candidates"]
    # The health probe is public by design, and the product list is no management route.
    assert [row["route_id"] for row in candidates] == [heapdump["route_id"]]


def _at(name, line):
    return {"candidate_id": f"pc-{name}", "origin": "pre-check", "anchor": {"file": "server.js", "line": line}}


def test_batches_keep_each_location_in_one_job_and_give_the_first_job_every_test_case():
    precheck = {
        "TC-AUTHZ-01": [_at("a1", 1), _at("a2", 2)],
        "TC-AUTHZ-02": [_at("b1", 1), _at("b3", 3)],
        "TC-AUTHZ-03": [_at("c2", 2), _at("c4", 4)],
        "TC-AUTHZ-05": [],
    }
    # Lines 1 and 2 hold two candidates each and fill the first job; lines 3 and 4 follow.
    assert cc.batches(precheck, limit=4) == [
        {
            "TC-AUTHZ-01": [_at("a1", 1), _at("a2", 2)],
            "TC-AUTHZ-02": [_at("b1", 1)],
            "TC-AUTHZ-03": [_at("c2", 2)],
            "TC-AUTHZ-05": [],
        },
        {"TC-AUTHZ-02": [_at("b3", 3)], "TC-AUTHZ-03": [_at("c4", 4)]},
    ]
    # A location is never split, even when it alone exceeds the limit.
    tight = cc.batches(precheck, limit=1)
    assert len(tight) == 4 and tight[0] == {
        "TC-AUTHZ-01": [_at("a1", 1)],
        "TC-AUTHZ-02": [_at("b1", 1)],
        "TC-AUTHZ-03": [],
        "TC-AUTHZ-05": [],
    }
    # Within the limit, one job answers everything, as before batching.
    assert cc.batches(precheck) == [precheck]
    # A remainder under a quarter of the limit joins the job before it instead of paying a job's context.
    many = {"TC-AUTHZ-01": [_at(f"m{line}", line) for line in range(1, 10)]}
    assert [len(job["TC-AUTHZ-01"]) for job in cc.batches(many, limit=8)] == [9]
    # A remainder of a quarter or more keeps its own job.
    assert [len(job["TC-AUTHZ-01"]) for job in cc.batches(many, limit=4)] == [4, 4, 1]
    for limit in (0, -1, 2.5, True):
        with pytest.raises(ValueError):
            cc.batches(precheck, limit=limit)


def test_batches_keep_later_catalog_locations_beside_their_source_file():
    def at(name, file, line):
        return {**_at(name, line), "anchor": {"file": file, "line": line}}

    precheck = {
        "TC-AUTHZ-01": [at("a", "a.js", 1), at("b", "b.js", 1)],
        "TC-AUTHZ-02": [at("c", "a.js", 2), at("d", "b.js", 2)],
    }
    jobs = cc.batches(precheck, limit=2)
    assert len(jobs) == 2
    assert [{row["anchor"]["file"] for rows in job.values() for row in rows} for job in jobs] == [{"a.js"}, {"b.js"}]
    assert {row["candidate_id"] for job in jobs for rows in job.values() for row in rows} == {
        row["candidate_id"] for rows in precheck.values() for row in rows
    }


def test_batches_group_a_shared_model_without_combining_route_candidates():
    rows = [{**_at(f"m{line}", line), "route_id": f"R-{line:03d}"} for line in range(1, 5)]
    facts = {"routes": {row["route_id"]: {"data_model": [f"models/{line % 2}.js", 1]} for line, row in enumerate(rows)}}
    jobs = cc.batches({"TC-AUTHZ-01": rows}, limit=2, facts=facts)
    assert [[row["candidate_id"] for row in job["TC-AUTHZ-01"]] for job in jobs] == [
        [rows[0]["candidate_id"], rows[2]["candidate_id"]],
        [rows[1]["candidate_id"], rows[3]["candidate_id"]],
    ]


def test_source_locality_never_pushes_scanner_leads_behind_unflagged_code():
    first = {**_at("a", 1), "anchor": {"file": "a.js", "line": 1}}
    hit = {**_at("z", 1), "anchor": {"file": "z.js", "line": 1}, "rule_ids": ["AUTHZ-001"]}
    suspect = {**_at("m", 1), "anchor": {"file": "m.js", "line": 1}, "route_id": "R-001"}
    jobs = cc.batches(
        {"TC-AUTHZ-01": [first, suspect, hit]},
        limit=1,
        facts={"routes": {"R-001": {"missing_authz_suspect": True}}},
    )
    assert [job["TC-AUTHZ-01"][0]["candidate_id"] for job in jobs] == [
        hit["candidate_id"],
        suspect["candidate_id"],
        first["candidate_id"],
    ]


@pytest.mark.parametrize("scanner_lead", [False, True])
def test_source_locality_never_adds_a_job_to_pack_the_same_locations(scanner_lead):
    # Catalog order packs sizes 1+3 and 2+2. File order packs 3, 2+1, 2,
    # which would add a third job without changing the work.
    def at(case, file):
        row = {**_at(case + file, 1), "anchor": {"file": file, "line": 1}}
        if scanner_lead and file == "d.js":
            row["rule_ids"] = ["AUTHZ-001"]
        return row

    precheck = {
        "TC-01": [at("1", file) for file in ["c.js", "a.js", "b.js", "d.js"]],
        "TC-02": [at("2", file) for file in ["a.js", "b.js", "d.js"]],
        "TC-03": [at("3", "a.js")],
        "TC-GOAL": [],
    }
    before = json.dumps(precheck, sort_keys=True)
    jobs = cc.batches(precheck, limit=4)
    assert len(jobs) == 2
    assert set(jobs[0]) == set(precheck)
    assert "TC-GOAL" not in jobs[1]
    assert sorted((case, row["candidate_id"]) for job in jobs for case, rows in job.items() for row in rows) == sorted(
        (case, row["candidate_id"]) for case, rows in precheck.items() for row in rows
    )
    located = {}
    for index, job in enumerate(jobs):
        for rows in job.values():
            for row in rows:
                file = row["anchor"]["file"]
                assert located.setdefault(file, index) == index
    if scanner_lead:
        assert any(row.get("rule_ids") for rows in jobs[0].values() for row in rows)
    assert json.dumps(precheck, sort_keys=True) == before


def test_overlapping_preload_windows_keep_each_authorized_line_once():
    from orchestrator.assessment_test_cases import _coalesce_preload
    from runtime.assessment_host import MAX_SLICE_LINES

    windows = [
        ("repo-one", "a.js", 10, 80),
        ("repo-one", "a.js", 30, 60),
        ("repo-one", "a.js", 81, 500),
        ("repo-two", "a.js", 1, 2),
        ("repo-one", "a.js", 600, 601),
    ]
    expected = {(rid, path, line) for rid, path, start, end in windows for line in range(start, end + 1)}
    combined = _coalesce_preload(windows)
    lines = [(rid, path, line) for rid, path, start, end in combined for line in range(start, end + 1)]
    assert set(lines) == expected and len(lines) == len(set(lines))
    assert all(end - start + 1 <= MAX_SLICE_LINES for _rid, _path, start, end in combined)


def test_rule_candidates_stay_in_their_component_and_repository(catalog, shop):
    facts, _, _ = shop
    threats = [
        {"source_check_id": "AUTHZ-005", "evidence": {"file": "lib/auth.js", "line": 5}, "component_id": "api"},
        {"source_check_id": "AUTHZ-005", "evidence": {"file": "admin/server.js", "line": 2}, "component_id": "admin"},
        {"source_check_id": "AUTHZ-005", "evidence": {"file": "../outside.js", "line": 1}, "component_id": "api"},
        {"source_check_id": "INJ-001", "evidence": {"file": "lib/auth.js", "line": 3}, "component_id": "api"},
        {"check_id": "AUTHZ-006", "file": "lib/decode.js", "line": 3},
        {"check_id": "AUTHZ-006", "file": "web/src/api.ts", "line": 1},
        "not a finding",
        {"source_check_id": "AUTHZ-005", "evidence": {"file": "lib/auth.js", "line": "5"}},
    ]
    # The token check's rules without its code sites, which would add the token calls of the shop.
    tokens = _case(catalog, "TC-AUTHN-02")
    case = {**tokens, "starting_points": {"rules": tokens["starting_points"]["rules"]}}
    candidates = cc.starting_candidates(case, "api", facts, threats)["candidates"]
    assert [(row["anchor"], row["rule_ids"]) for row in candidates] == [
        ({"file": "lib/auth.js", "line": 5}, ["AUTHZ-005"]),
        ({"file": "lib/decode.js", "line": 3}, ["AUTHZ-006"]),
    ]
    assert all("route_id" not in row for row in candidates)
    # The controller's findings keyed by component give the same result.
    keyed = {"api": threats[:1] + threats[2:4], "admin": threats[1:2]}
    assert cc.starting_candidates(case, "api", facts, keyed)["candidates"] == candidates[:1]
    # A hit at a route registration names the route even when no route fact selects it.
    role = route_id(facts, "POST", "/api/users/:id/role")
    row = facts["routes"][role]
    hit = {"source_check_id": "AUTHZ-005", "evidence": {"file": row["handler_file"], "line": row["handler_line"]}}
    at_route = cc.starting_candidates(case, "api", facts, [hit])["candidates"]
    assert [(entry["route_id"], entry["rule_ids"]) for entry in at_route] == [(role, ["AUTHZ-005"])]
    # Where a route fact selects the route too, the hit joins its candidate, which comes first.
    hit = {**hit, "source_check_id": "AUTHZ-003"}
    mass_assignment = cc.starting_candidates(_case(catalog, "TC-AUTHZ-03"), "api", facts, [hit])["candidates"]
    assert (mass_assignment[0]["route_id"], mass_assignment[0]["rule_ids"]) == (role, ["AUTHZ-003"])
    assert [entry["route_id"] for entry in mass_assignment].count(role) == 1


def test_component_scoped_calls_need_a_known_component(catalog, shop, tmp_path):
    facts, findings, inventory = shop
    case = _case(catalog, "TC-AUTHZ-01")
    with pytest.raises(ValueError):
        cc.starting_candidates(case, "billing", facts, findings)
    with pytest.raises(ValueError):
        cc.applies(case, facts, "billing")
    unassigned = cc.route_facts(write_repo(tmp_path, SHOP), inventory, findings)
    assert unassigned["components"] is None
    with pytest.raises(ValueError):
        cc.starting_candidates(case, "api", unassigned, findings)


# --- generated routes ---------------------------------------------------------

# finale-rest generates CRUD routes per model in a loop, behind a mount guard,
# a route chain, a registered delete, and a guard that is only a comment. One
# element states no plain name, one call limits its actions and update method,
# one builds its path from a value the file does not state, and an unrelated
# ``resource`` call is no generator.
GENERATED = {
    "server.js": (
        "const express = require('express')\n"
        "const finale = require('finale-rest')\n"
        "const { authenticate } = require('./lib/auth')\n"
        "const app = express()\n"
        "app.use('/api/Items/:id', authenticate)\n"
        "app.route('/api/Users/:id')\n"
        "  .get(authenticate)\n"
        "  .put(authenticate)\n"
        "// app.put('/api/Products/:id', authenticate)\n"
        "app.delete('/api/Products/:id', authenticate, (req, res) => res.status(204).end())\n"
        "const models = [\n"
        "  { name: 'User', exclude: ['password'] },\n"
        "  { name: 'Product' },\n"
        "  { name: 'Item' },\n"
        "  { name: 'bad name' },\n"
        "]\n"
        "for (const { name } of models) {\n"
        "  finale.resource({ model: name, endpoints: [`/api/${name}s`, `/api/${name}s/:id`] })\n"
        "}\n"
        "finale.resource({ endpoints: ['/api/Logs', '/api/Logs/:id'], actions: ['list', 'update'], updateMethod: 'patch' })\n"
        "finale.resource({ endpoints: [`/api/${kind}s`] })\n"
        "app.listen(3000)\n"
    ),
    "lib/auth.js": FILES["lib/auth.js"],
    "lib/store.js": "const store = { resource: () => {} }\nstore.resource({ endpoints: ['/api/Ghosts'] })\n",
}


@pytest.fixture(scope="module")
def generated(tmp_path_factory):
    root = write_repo(tmp_path_factory.mktemp("generated"), GENERATED)
    inventory = build_inventory(root)
    return cc.route_facts(root, inventory, [], components={"api": list(GENERATED)}), inventory


def test_generator_calls_add_the_routes_no_explicit_registration_lists(generated):
    facts, inventory = generated
    rows = {(row["method"], row["path"]): row for row in facts["routes"].values() if row["generated"]}
    crud = [("GET", ""), ("POST", ""), ("GET", "/:id"), ("PUT", "/:id"), ("DELETE", "/:id")]
    expected = {(method, f"/api/{name}s{suffix}") for name in ("User", "Product", "Item") for method, suffix in crud}
    # Explicit methods, including route-chain methods, retain their own rows.
    # The inventory lists the methods the generator adds, so they keep its IDs.
    listed = {(row["method"], row["path"]): row["route_id"] for row in inventory["routes"]}
    explicit = {key for key, row in zip(listed, inventory["routes"]) if "rest-generator" not in row["notes"]}
    expected = expected - explicit | {("GET", "/api/Logs"), ("PATCH", "/api/Logs/:id")}
    assert set(rows) == expected
    all_routes = [(row["method"], row["path"]) for row in facts["routes"].values()]
    assert len(all_routes) == len(set(all_routes))
    assert set(all_routes) == expected | explicit
    assert all(row["route_id"] == listed[key] for key, row in rows.items())
    for (method, path), row in rows.items():
        assert (row["handler_file"], row["handler_line"]) == ("server.js", 20 if "Logs" in path else 18)
        assert row["object_id"] is path.endswith("/:id")
        assert not (row["handler_read"] or row["object_access"] or row["ownership_predicate"])
        assert row["route_id"] in facts["components"]["api"]["route_ids"]
    json.dumps(facts)


def test_a_generated_route_carries_the_registrations_that_run_before_it(generated):
    facts, _ = generated
    rows = {(row["method"], row["path"]): row for row in facts["routes"].values()}
    call = ["server.js", 18, 18]
    assert rows["PUT", "/api/Users/:id"]["chain"] == [["server.js", 6, 8], call]
    assert rows["GET", "/api/Items/:id"]["chain"] == [["server.js", 5, 5], call]
    assert rows["GET", "/api/Items"]["chain"] == [call]
    # A registration written only in a comment does not run.
    assert rows["PUT", "/api/Products/:id"]["chain"] == [call]
    # The inventory's own delete keeps its anchor and learns that the generator handles it next.
    delete = rows["DELETE", "/api/Products/:id"]
    assert not delete["generated"] and delete["handler_line"] == 10 and call in delete["chain"]


def test_commented_generators_and_guards_stay_out_after_a_regex_literal(tmp_path):
    # The quotes inside the regex literal end comment blanking for the rest of the file.
    notes = {
        "server.js": "const finale = require('finale-rest')\n"
        'const href = /a href="([^"]+?)"/gi\n'
        "// app.use('/api/Notes/:id', guard)\n"
        "finale.resource({ endpoints: ['/api/Notes/:id'] })\n"
        "// finale.resource({ endpoints: ['/api/Drafts'] })\n",
    }
    root = write_repo(tmp_path, notes)
    facts = cc.route_facts(root, build_inventory(root), [], components={"api": list(notes)})
    rows = {(row["method"], row["path"]): row for row in facts["routes"].values()}
    assert set(rows) == {("GET", "/api/Notes/:id"), ("PUT", "/api/Notes/:id"), ("DELETE", "/api/Notes/:id")}
    assert all(row["chain"] == [["server.js", 4, 4]] for row in rows.values())


def test_generator_detection_keeps_paths_plain_and_its_work_bounded(tmp_path, monkeypatch):
    calls = {
        "server.js": "const finale = require('finale-rest')\n"
        "finale.resource({ endpoints: ['/api/Ones', '/api/a b', 'api/relative'] })\n"
        "finale.resource({ endpoints: ['/api/Twos'] })\n"
        "finale.resource({ endpoints: ['/api/Threes'] })\n"
        "finale.resource({ endpoints: ['/api/Open'] \n",
    }
    root = write_repo(tmp_path, calls)
    inventory = build_inventory(root)
    assert {row["path"] for row in inventory["routes"]} == {"/api/Ones", "/api/Twos", "/api/Threes"}
    # An inventory saved before it listed generator routes; the candidates find them on their own, within bounds.
    inventory["routes"] = [row for row in inventory["routes"] if "rest-generator" not in row["notes"]]

    def paths():
        facts = cc.route_facts(root, inventory, [], components={"api": list(calls)})
        return {row["path"] for row in facts["routes"].values() if row["generated"]}

    # Only plain absolute paths count, and a call that never closes registers nothing.
    assert paths() == {"/api/Ones", "/api/Twos", "/api/Threes"}
    monkeypatch.setattr(cc, "_MAX_GENERATOR_CALLS", 2)
    assert paths() == {"/api/Ones", "/api/Twos"}


def test_each_generated_route_is_its_own_candidate_at_the_shared_call(catalog, generated):
    facts, _ = generated
    candidates = cc.starting_candidates(_case(catalog, "TC-AUTHZ-02"), "api", facts, [])["candidates"]
    at_call = [row for row in candidates if row["anchor"] == {"file": "server.js", "line": 18}]
    changing = {
        row["route_id"]
        for row in facts["routes"].values()
        if row["generated"] and row["handler_line"] == 18 and row["method"] != "GET"
    }
    at_call_ids = {row["route_id"] for row in at_call}
    # Every changing route is a candidate; a read behind the mount guard joins them as an authenticated object read.
    assert changing <= at_call_ids and len(at_call) == len(at_call_ids)
    assert all(facts["routes"][route_id]["generated"] for route_id in at_call_ids)
    assert len({row["candidate_id"] for row in candidates}) == len(candidates)
    # The routes of one call share their location, so batching keeps them in one job.
    jobs = cc.batches({"TC-AUTHZ-02": candidates}, limit=2)
    assert sum(any(row in job["TC-AUTHZ-02"] for row in at_call) for job in jobs) == 1


# A generator serves imported data models from a loop, behind a guard-only
# registration and a mount guard; one element's model comes from outside the
# repository, and one call names its model directly. CommonJS and ES modules
# import the same way.
SERVED = {
    "require": (
        "const express = require('express')\n"
        "const finale = require('finale-rest')\n"
        "const { requireLogin, denyAll } = require('./lib/guards')\n"
        "const { Order } = require('./models/order')\n"
        "const { Card } = require('../outside/card')\n"
        "const { Note } = require('./models/note')\n",
        "exports.requireLogin = () => (req, res, next) => {\n"
        "  if (!req.user) return res.sendStatus(401)\n"
        "  next()\n"
        "}\n"
        "exports.denyAll = () => (req, res, next) => res.sendStatus(403) && next()\n",
    ),
    "import": (
        "import express from 'express'\n"
        "import * as finale from 'finale-rest'\n"
        "import { requireLogin, denyAll } from './lib/guards'\n"
        "import { OrderModel as Order } from './models/order'\n"
        "import { Card } from '../outside/card'\n"
        "import { Note } from './models/note'\n",
        "export const requireLogin = () => (req, res, next) => {\n"
        "  if (!req.user) return res.sendStatus(401)\n"
        "  next()\n"
        "}\n"
        "export const denyAll = () => (req, res, next) => res.sendStatus(403) && next()\n",
    ),
}


def _served(root: Path, style: str) -> dict:
    header, guards = SERVED[style]
    ext = "js" if style == "require" else "ts"
    files = {
        f"repo/server.{ext}": header + "const app = express()\n"
        "app.get('/api/Orders', requireLogin())\n"
        "app.use('/api/Orders/:id', denyAll())\n"
        "const resources = [\n"
        "  { name: 'Order', model: Order },\n"
        "  { name: 'Card', model: Card },\n"
        "]\n"
        "for (const { name, model } of resources) {\n"
        "  finale.resource({ model, endpoints: [`/api/${name}s`, `/api/${name}s/:id`] })\n"
        "}\n"
        "finale.resource({ model: Note, endpoints: ['/api/Notes'] })\n",
        f"repo/lib/guards.{ext}": guards,
        f"repo/models/order.{ext}": "class Order extends Model {}\nOrder.init({ role: DataTypes.STRING })\n",
        f"repo/models/note.{ext}": "const x = 1\nconst Note = sequelize.define('note', { body: DataTypes.TEXT })\n",
        f"outside/card.{ext}": "export const Card = {}\n",
    }
    repo = write_repo(root, files) / "repo"
    owned = [path.removeprefix("repo/") for path in files if path.startswith("repo/")]
    return cc.route_facts(repo, build_inventory(repo), [], components={"api": owned}), ext


@pytest.mark.parametrize("style", ["require", "import"])
def test_generated_routes_name_their_guards_and_data_model(tmp_path, style):
    facts, ext = _served(tmp_path, style)
    server = f"server.{ext}"
    rows = {(row["method"], row["path"]): row for row in facts["routes"].values()}
    order = [f"models/order.{ext}", 1]
    # The guard-only registration stays the inventory's route and learns the model the generator serves there.
    listing = rows["GET", "/api/Orders"]
    assert not listing["generated"] and listing["data_model"] == order
    assert listing["guards"] == [[f"lib/guards.{ext}", 1, 4]]
    # A generated route lists the guards of the registrations that run for it, and its data model.
    for method in ("GET", "PUT", "DELETE"):
        row = rows[method, "/api/Orders/:id"]
        assert row["generated"] and row["data_model"] == order
        assert row["guards"] == [[f"lib/guards.{ext}", 5, 5]]
    created = rows["POST", "/api/Orders"]
    assert created["generated"] and created["guards"] == [] and created["data_model"] == order
    # A directly named model resolves to its definition in the same way.
    assert rows["GET", "/api/Notes"]["data_model"] == [f"models/note.{ext}", 2]
    # A model from outside the repository names no data model.
    assert rows["GET", "/api/Cards"]["generated"] and rows["GET", "/api/Cards"]["data_model"] is None
    assert all(row["data_model"] is None for row in facts["routes"].values() if row["handler_file"] != server)
    json.dumps(facts)


def test_a_route_chain_gives_each_generated_route_the_guards_of_its_own_method(tmp_path):
    """``app.route(path).get(a).put(b)`` guards GET with a and PUT with b; a method the chain omits gets none."""
    header, guards = SERVED["import"]
    files = {
        "repo/server.ts": header + "const app = express()\n"
        "app.route('/api/Orders/:id')\n"
        "  .get(requireLogin())\n"
        "  .put(denyAll())\n"
        "finale.resource({ model: Order, endpoints: ['/api/Orders', '/api/Orders/:id'] })\n",
        "repo/lib/guards.ts": guards,
        "repo/models/order.ts": "class Order extends Model {}\nOrder.init({ role: DataTypes.STRING })\n",
    }
    repo = write_repo(tmp_path, files) / "repo"
    owned = [path.removeprefix("repo/") for path in files]
    facts = cc.route_facts(repo, build_inventory(repo), [], components={"api": owned})
    rows = {(row["method"], row["path"]): row for row in facts["routes"].values()}
    starts = {key: [(path, first) for path, first, _ in rows[key]["guards"]] for key in rows}
    assert starts["GET", "/api/Orders/:id"] == [("lib/guards.ts", 1)]
    assert starts["PUT", "/api/Orders/:id"] == [("lib/guards.ts", 5)]
    assert starts["DELETE", "/api/Orders/:id"] == []
    assert starts["GET", "/api/Orders"] == []


def test_a_guard_registered_after_a_generator_does_not_protect_its_routes(tmp_path):
    files = {
        "server.js": "const finale = require('finale-rest')\n"
        "const { authenticate } = require('./auth')\n"
        "finale.resource({ endpoints: ['/api/Orders', '/api/Orders/:id'] })\n"
        "app.use('/api/Orders', authenticate)\n",
        "auth.js": FILES["lib/auth.js"],
    }
    root = write_repo(tmp_path, files)
    facts = cc.route_facts(root, build_inventory(root), [], components={"api": list(files)})
    generated = [row for row in facts["routes"].values() if row["generated"]]
    assert generated and all(row["guards"] == [] and row["chain"] == [["server.js", 3, 3]] for row in generated)


@pytest.mark.parametrize("execute", [False, True])
def test_quoted_generator_calls_are_candidates_only_when_execution_is_uncertain(tmp_path, execute):
    files = {
        "server.js": "const finale = require('finale-rest')\n"
        "const example = \"finale.resource({ endpoints: ['/example'] })\"\n"
        "finale.resource({ endpoints: ['/actual'] })\n" + ("eval(example)\n" if execute else ""),
    }
    root = write_repo(tmp_path, files)
    facts = cc.route_facts(root, build_inventory(root), [], components={"api": list(files)})
    paths = {row["path"] for row in facts["routes"].values()}
    assert "/actual" in paths and ("/example" in paths) == execute


def test_a_string_model_option_names_no_data_model(generated):
    facts, _ = generated
    assert all(row["data_model"] is None for row in facts["routes"].values())


@pytest.mark.parametrize("allowed_model", [True, False])
def test_verification_preloads_a_generated_routes_guard_and_data_model(tmp_path, catalog, allowed_model):
    """A job reads the guard and model a generated route relies on without a further read call."""
    from orchestrator import assessment_test_cases as pilot
    from runtime.assessment_host import MAX_CONTEXT_BYTES
    from runtime.multi_repo_scope import AssessmentScope, RepositoryView

    facts, ext = _served(tmp_path, "import")
    repo = tmp_path / "repo"
    files = {path.relative_to(repo).as_posix(): path.read_bytes() for path in repo.rglob("*") if path.is_file()}
    view = RepositoryView("repo-" + "1" * 16, repo, "b" * 40, "c" * 64, files)
    scope = AssessmentScope((view,), tmp_path / "output")
    rid = view.repository_id
    case = _case(catalog, "TC-AUTHZ-02")
    candidates = cc.starting_candidates(case, "api", facts, [])["candidates"]
    route = route_id(facts, "DELETE", "/api/Orders/:id", f"server.{ext}")
    precheck = {case["id"]: [row for row in candidates if row.get("route_id") == route]}
    guard, model = f"lib/guards.{ext}", f"models/order.{ext}"
    allowed = {(rid, path) for path in files if path != model or allowed_model}
    envelope = {"incident": [], "adjacent": [], "allowed": frozenset(allowed), "job_allowed": frozenset(allowed)}
    architecture = {
        "route_inventories": {rid: build_inventory(repo)},
        "route_middleware": {rid: {}},
    }
    component = {"id": "api", "repository_ids": [rid], "paths": [{"repository_id": rid, "path": p} for p in files]}
    preload = pilot._preload(
        scope, {"existing_controls": []}, precheck, rid, facts, envelope, architecture, [component], MAX_CONTEXT_BYTES
    )
    order = [(key[1], key[2]) for key in preload]
    # Guard and model come before the candidate's own window, so a full packet still carries them;
    # the direct imports that fill leftover room would serve them only after it.
    window = order.index((f"server.{ext}", 1))
    assert next(index for index, key in enumerate(preload) if key[1] == guard and key[2] <= 5 <= key[3]) < window
    if allowed_model:
        assert order.index((model, 1)) < window
    else:
        # A model outside the job's sources stays unread: the preload never widens what a job may read.
        assert (model, 1) not in order
    assert all((rid, key[1]) in allowed for key in preload)


def _served_job(tmp_path):
    """The served-model repository as one job's scope, readable sources and architecture."""
    from runtime.multi_repo_scope import AssessmentScope, RepositoryView

    facts, ext = _served(tmp_path, "import")
    repo = tmp_path / "repo"
    files = {path.relative_to(repo).as_posix(): path.read_bytes() for path in repo.rglob("*") if path.is_file()}
    view = RepositoryView("repo-" + "1" * 16, repo, "b" * 40, "c" * 64, files)
    scope = AssessmentScope((view,), tmp_path / "output")
    rid = view.repository_id
    allowed = frozenset((rid, path) for path in files)
    envelope = {"incident": [], "adjacent": [], "allowed": allowed, "job_allowed": allowed}
    architecture = {"route_inventories": {rid: build_inventory(repo)}, "route_middleware": {rid: {}}}
    component = {"id": "api", "repository_ids": [rid], "paths": [{"repository_id": rid, "path": p} for p in files]}
    return facts, ext, scope, rid, envelope, architecture, component


def test_the_data_models_most_candidates_need_come_first_in_the_preload(tmp_path, catalog, monkeypatch):
    """When the window cap cuts data models, it drops those fewest candidates need, not those later in path order."""
    from orchestrator import assessment_test_cases as pilot
    from runtime.assessment_host import MAX_CONTEXT_BYTES

    facts, ext, scope, rid, envelope, architecture, component = _served_job(tmp_path)
    case = _case(catalog, "TC-AUTHZ-01")
    precheck = {case["id"]: cc.starting_candidates(case, "api", facts, [])["candidates"]}
    # Four candidates need the order model and one the note model, which comes first by path;
    # eight windows leave the data models one.
    monkeypatch.setattr(pilot, "MAX_PRELOAD_WINDOWS", 8)
    preload = pilot._preload(
        scope, {"existing_controls": []}, precheck, rid, facts, envelope, architecture, [component], MAX_CONTEXT_BYTES
    )
    order = [(key[1], key[2]) for key in preload]
    window = order.index((f"server.{ext}", 1))
    assert order.index((f"models/order.{ext}", 1)) < window
    assert (f"models/note.{ext}", 2) not in order[:window]


@pytest.mark.parametrize("readable_guard", [True, False])
def test_a_candidate_inside_a_handler_preloads_its_reaching_routes_guard(tmp_path, readable_guard):
    from orchestrator import assessment_test_cases as pilot
    from runtime.assessment_host import MAX_CONTEXT_BYTES

    facts, ext, scope, rid, envelope, architecture, component = _served_job(tmp_path)
    route = next(row for row in facts["routes"].values() if row["guards"])
    guard = route["guards"][0]
    model = f"models/order.{ext}"
    precheck = {
        "TC-AUTHZ-01": [
            {
                "candidate_id": "pc-" + "a" * 16,
                "origin": "pre-check",
                "anchor": {"file": model, "line": 1},
                "reached_by": [route["route_id"]],
            }
        ]
    }
    if not readable_guard:
        envelope = {**envelope, "job_allowed": envelope["job_allowed"] - {(rid, guard[0])}}
    windows = pilot._preload(
        scope, {"existing_controls": []}, precheck, rid, facts, envelope, architecture, [component], MAX_CONTEXT_BYTES
    )
    positions = [index for index, key in enumerate(windows) if key[1] == guard[0] and key[2] <= guard[1] <= key[3]]
    if readable_guard:
        assert positions and positions[0] < next(index for index, key in enumerate(windows) if key[1] == model)
    else:
        assert not positions
    assert all((key[0], key[1]) in envelope["job_allowed"] for key in windows)


@pytest.mark.parametrize("readable", [True, False])
def test_a_generated_candidate_names_where_its_data_model_is_defined(tmp_path, catalog, readable):
    """A job can read a data model the preload left out, but only one of its readable sources."""
    from orchestrator import assessment_test_cases as pilot

    facts, ext, _, rid, envelope, *_ = _served_job(tmp_path)
    model = f"models/order.{ext}"
    allowed = envelope["job_allowed"] - (set() if readable else {(rid, model)})
    case = _case(catalog, "TC-AUTHZ-01")
    precheck = {case["id"]: cc.starting_candidates(case, "api", facts, [])["candidates"]}
    listed = pilot._context_candidates(precheck, rid, facts, allowed)[0]["candidates"]
    routes = {(row["route"]["method"], row["route"]["path"]): row["route"] for row in listed if "route" in row}
    if readable:
        assert routes["PUT", "/api/Orders/:id"]["data_model"] == {"repository_id": rid, "file": model, "line": 1}
    else:
        assert "data_model" not in routes["PUT", "/api/Orders/:id"]
    # A model from outside the repository names nothing.
    assert "data_model" not in routes["PUT", "/api/Cards/:id"]


def test_every_job_of_a_component_and_aspect_names_all_its_test_cases_once():
    from orchestrator import assessment_test_cases as pilot

    entry = {
        "jobs": [{"TC-AUTHZ-01": [], "TC-AUTHZ-06": []}, {"TC-AUTHZ-01": [], "TC-AUTHZ-02": []}, {"TC-AUTHZ-02": []}]
    }
    assert pilot._entry_cases(entry) == ["TC-AUTHZ-01", "TC-AUTHZ-06", "TC-AUTHZ-02"]


def test_a_later_verification_job_starts_only_after_its_entrys_first_job_ended():
    import threading
    import time
    from concurrent.futures import ThreadPoolExecutor

    from orchestrator import assessment_test_cases as pilot

    a, b = {"name": "a"}, {"name": "b"}
    work = pilot._first_jobs_first([(a, 1), (a, 2), (a, 3), (b, 1), (b, 2)])
    assert work == [(a, 1), (b, 1), (a, 2), (a, 3), (b, 2)]
    events, lock = [], threading.Lock()

    def investigate(position, item, view):
        entry, number = item
        with lock:
            events.append(("start", entry["name"], number))
        time.sleep(0.05 if number == 1 else 0)
        with lock:
            events.append(("end", entry["name"], number))
        if entry is b and number == 1:
            raise RuntimeError("first job failed")
        return number

    run = pilot._after_first_jobs(work, investigate)
    with ThreadPoolExecutor(max_workers=3) as pool:
        futures = [pool.submit(run, position, item, None) for position, item in enumerate(work, 1)]
    for name, later in (("a", (2, 3)), ("b", (2,))):
        assert all(events.index(("start", name, n)) > events.index(("end", name, 1)) for n in later)
    # A failed first job still lets its later jobs run.
    assert isinstance(futures[1].exception(), RuntimeError) and futures[4].result() == 2


# --- code sites ---------------------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        "const config = await discovery(new URL(env.OIDC_ISSUER), env.OIDC_CLIENT_ID)",
        "const tokens = await oidc.authorizationCodeGrant(config, url, { pkceCodeVerifier: verifier, expectedState })",
        "res.redirect(client.buildAuthorizationUrl(config, { redirect_uri, scope, code_challenge }).href)",
        "const codeVerifier = client.randomPKCECodeVerifier()",
    ],
)
def test_openid_client_6_sign_in_is_an_sso_site(line):
    """The functional openid-client API starts the SSO verification like the Issuer API does."""
    pattern = cc.site_kinds()[0]["sso_flow"]["pattern"]
    assert pattern.search(line)
    assert not pattern.search("const peers = await registry.discovery(serviceName)")


def test_every_code_site_kind_marks_its_examples_and_only_those():
    kinds, model_file = cc.site_kinds()
    for kind, entry in kinds.items():
        if entry["pattern"] is None:
            assert entry["source"] == "egress_clients", kind
            continue
        for line in entry["matches"]:
            assert entry["pattern"].search(line), (kind, line)
        for line in entry["ignores"]:
            assert not entry["pattern"].search(line), (kind, line)
    assert model_file.search("const User = sequelize.define('User', {")


# A search route whose handler builds SQL, a query helper no route reaches, a
# route that fetches a URL from the body, a data model with a password field,
# a form that only names a password, and a query written only in a comment.
SITES = {
    "server.js": "const express = require('express')\n"
    "const { search } = require('./routes/search')\n"
    "const { preview } = require('./routes/preview')\n"
    "const app = express()\n"
    "app.get('/rest/search', search())\n"
    "app.post('/rest/preview', preview())\n"
    "app.get('/rest/status', (req, res) => res.json({}))\n",
    "routes/search.js": "module.exports.search = () => (req, res) => {\n"
    "  models.sequelize.query(`SELECT * FROM Products WHERE name LIKE '%${req.query.q}%'`).then(r => res.json(r))\n"
    "}\n",
    "routes/preview.js": "module.exports.preview = () => async (req, res) => {\n"
    "  const page = await fetch(req.body.url)\n"
    "  res.json({ status: page.status })\n"
    "}\n",
    "lib/db.js": "module.exports.raw = (sql) => pool.query(sql)\n// pool.query('DROP TABLE users')\n",
    "models/user.js": "const User = sequelize.define('User', {\n  email: DataTypes.STRING,\n  password: DataTypes.STRING,\n})\n",
    "web/form.js": "const password = form.password\n",
}


@pytest.fixture(scope="module")
def sites(tmp_path_factory):
    root = write_repo(tmp_path_factory.mktemp("sites"), SITES)
    return cc.route_facts(root, build_inventory(root), [], components={"api": list(SITES)})


def test_only_a_request_chosen_destination_is_an_outbound_site(tmp_path):
    files = {"svc/hook.ts": "await fetch(process.env.ALERT_HOOK)\n", "svc/proxy.ts": "await fetch(req.query.next)\n"}
    _, code_sites = cc._code_facts(write_repo(tmp_path, files), list(files))
    assert code_sites["outbound_request"] == [["svc/proxy.ts", 1]]


def test_code_sites_are_lines_of_code_their_patterns_mark(sites):
    found = sites["sites"]
    assert found["raw_query"] == [["lib/db.js", 1], ["routes/search.js", 2]]
    # A data model's field counts; a form that only names a password does not.
    assert found["sensitive_field"] == [["models/user.js", 3]]
    # Only a destination the request chooses makes an outbound call a site.
    assert found["outbound_request"] == [["routes/preview.js", 2]]
    json.dumps(sites)


def test_a_route_that_reaches_a_sink_is_the_candidate_and_names_the_sink(catalog, sites):
    candidates = cc.starting_candidates(_case(catalog, "TC-INPUT-01"), "api", sites, [])["candidates"]
    by_route = {row.get("route_id"): row for row in candidates}
    search = by_route[route_id(sites, "GET", "/rest/search")]
    assert search["anchor"] == {"file": "server.js", "line": 5}
    assert search["sinks"] == [{"file": "routes/search.js", "line": 2}]
    # The helper no route reaches is a candidate of its own; the status route reaches no sink.
    assert [row["anchor"] for row in candidates if "route_id" not in row] == [{"file": "lib/db.js", "line": 1}]
    assert route_id(sites, "GET", "/rest/status") not in by_route
    outbound = cc.starting_candidates(_case(catalog, "TC-INPUT-05"), "api", sites, [])["candidates"]
    assert [(row["route_id"], row["sinks"]) for row in outbound] == [
        (route_id(sites, "POST", "/rest/preview"), [{"file": "routes/preview.js", "line": 2}])
    ]


def test_responses_start_from_reads_of_stored_data(catalog, sites):
    candidates = cc.starting_candidates(_case(catalog, "TC-DATA-01"), "api", sites, [])["candidates"]
    assert [row["route_id"] for row in candidates] == [route_id(sites, "GET", "/rest/search")]


def test_responses_also_start_from_records_a_read_route_saves_and_from_configuration(catalog, tmp_path):
    root = write_repo(
        tmp_path,
        {
            "server.js": "const express = require('express')\n"
            "const config = require('config')\n"
            "const { Captcha } = require('./models')\n"
            "const app = express()\n"
            "app.get('/rest/config', (req, res) => res.json(config.util.toObject(config)))\n"
            "app.get('/rest/captcha', async (req, res) => {\n"
            "  const captcha = Captcha.build({ answer: 42 })\n"
            "  await captcha.save()\n"
            "  res.json(captcha)\n"
            "})\n"
            "app.get('/rest/ping', (req, res) => res.json({ ok: true }))\n",
        },
    )
    facts = cc.route_facts(root, build_inventory(root), [], components={"api": ["server.js"]})
    candidates = cc.starting_candidates(_case(catalog, "TC-DATA-01"), "api", facts, [])["candidates"]
    assert sorted(row["route_id"] for row in candidates) == sorted(
        route_id(facts, "GET", path) for path in ("/rest/config", "/rest/captcha")
    )


@pytest.mark.parametrize(
    "handler",
    [
        "(req, res) => res.json({ user: req.user })",
        "(req, res) => res.json(jwt.decode(req.headers.authorization))",
        "(req, res) => { const token = req.cookies.token; res.json({ email: tokens.get(token).email }) }",
    ],
    ids=["request user", "decoded token", "session cookie"],
)
def test_responses_also_start_from_the_callers_identity_without_stored_data(catalog, tmp_path, handler):
    """A whoami route returns the caller's data from the session or token, not from a database."""
    root = write_repo(
        tmp_path,
        {
            "server.js": "const express = require('express')\n"
            "const jwt = require('jsonwebtoken')\n"
            "const app = express()\n"
            f"app.get('/rest/user/whoami', {handler})\n"
            "app.get('/rest/ping', (req, res) => res.json({ ok: true }))\n",
        },
    )
    facts = cc.route_facts(root, build_inventory(root), [], components={"api": ["server.js"]})
    candidates = cc.starting_candidates(_case(catalog, "TC-DATA-01"), "api", facts, [])["candidates"]
    assert [row["route_id"] for row in candidates] == [route_id(facts, "GET", "/rest/user/whoami")]


def test_the_architecture_selects_the_ai_items_where_the_code_patterns_miss_the_model_call(catalog, tmp_path):
    """A plain HTTP call to a model service matches no SDK pattern; the architecture's cited flow starts the check."""
    from model.case_postchecks import NOT_VERIFIABLE, run_check

    root = write_repo(
        tmp_path,
        {
            "server.js": "const express = require('express')\n"
            "const app = express()\n"
            "app.post('/rest/ask', async (req, res) => {\n"
            "  const reply = await fetch(process.env.MODEL_URL, { method: 'POST', body: req.body.question })\n"
            "  res.json(await reply.json())\n"
            "})\n",
            "lib/other.js": "module.exports = () => 1\n",
        },
    )
    case = _case(catalog, "TC-AI-01")
    components = {"api": ["server.js"], "lib": ["lib/other.js"]}
    plain = cc.route_facts(root, build_inventory(root), [], components=components)
    assert cc.applies(case, plain, "api") == (False, cc.NOT_APPLICABLE_REASON)
    shown = {"api": {"llm_features": [["server.js", 4], ["lib/other.js", 1]]}, "lib": {"routes": [["lib/other.js", 1]]}}
    facts = cc.route_facts(root, build_inventory(root), [], components=components, architecture=shown)
    assert cc.applies(case, facts, "api") == (True, cc.ARCHITECTURE_REASONS["llm_features"])
    # A line in another component's file, and a signal the architecture cannot show, are dropped.
    assert facts["components"]["api"]["architecture"] == {"llm_features": [["server.js", 4]]}
    assert "architecture" not in facts["components"]["lib"] and not cc.applies(case, facts, "lib")[0]
    # The route whose handler holds the cited line is the candidate and names that line.
    (candidate,) = cc.starting_candidates(case, "api", facts, [])["candidates"]
    ask = route_id(facts, "POST", "/rest/ask")
    assert candidate["route_id"] == ask and candidate["sinks"] == [{"file": "server.js", "line": 4}]
    # Post-checks read only the fixed patterns' sites, so the architecture's line confirms no mechanism.
    check = {"check": "site-reached", "site": "llm_call"}
    params = {"route_id": ask, "anchor": {"file": "server.js", "line": 4}}
    assert facts["sites"]["llm_call"] == [] and run_check(check, "weakness", params, facts)["result"] == NOT_VERIFIABLE


def test_the_plan_passes_each_components_flows_to_a_language_model_service_to_its_facts(tmp_path):
    from contextlib import contextmanager
    from types import SimpleNamespace

    from orchestrator import assessment_test_cases

    root = write_repo(tmp_path, {"server.js": "const app = require('express')()\napp.post('/ask', ask)\n"})

    class Scope:
        repositories = [SimpleNamespace(repository_id="repo-1")]

        @contextmanager
        def scanner_snapshot(self, rid):
            yield root

    def cited(repository_id):
        return {"repository_id": repository_id, "file": "server.js", "line": 2}

    model = {"id": "ext-model", "service_roles": [{"role": "llm-inference"}]}
    rpc = {"id": "ext-rpc", "service_roles": [{"role": "blockchain-rpc"}]}
    flows = [
        {"from": "api", "to": "external", "to_entity": "ext-model", "evidence": [cited("repo-1"), cited("repo-2")]},
        {"from": "web", "to": "external", "to_entity": "ext-rpc", "evidence": [cited("repo-1")]},
    ]
    architecture = {
        "route_inventories": {"repo-1": build_inventory(root)},
        "data_flows": {"external_entities": [model, rpc], "data_flows": flows},
    }
    components = [
        {"id": cid, "repository_ids": ["repo-1"], "paths": [{"repository_id": "repo-1", "path": "server.js"}]}
        for cid in ("api", "web")
    ]
    facts = assessment_test_cases._repository_facts(Scope(), architecture, components, {"repo-1": []})["repo-1"]
    # Only a flow to a language model service counts, with its lines in this repository.
    assert facts["components"]["api"]["architecture"] == {"llm_features": [["server.js", 2]]}
    assert "architecture" not in facts["components"]["web"]


def test_a_credential_kept_in_browser_storage_starts_a_storage_check(catalog, tmp_path):
    root = write_repo(
        tmp_path,
        {
            "web/login.ts": "export function remember (auth: { token: string }, language: string) {\n"
            "  localStorage.setItem('language', language)\n"
            "  localStorage.setItem('token', auth.token)\n"
            "}\n",
        },
    )
    facts = cc.route_facts(root, build_inventory(root), [], components={"web": ["web/login.ts"]})
    assert facts["sites"]["client_storage"] == [["web/login.ts", 3]]
    candidates = cc.starting_candidates(_case(catalog, "TC-DATA-02"), "web", facts, [])["candidates"]
    assert [row["anchor"] for row in candidates] == [{"file": "web/login.ts", "line": 3}]


# Two routes behind a guard that verifies the token, a login that issues one, a password reset, a route
# outside the account flows, a data model that hashes its password field, and a WebSocket handler.
ACCOUNTS = {
    "server.js": "const express = require('express')\n"
    "const { authenticate, issue } = require('./lib/guard')\n"
    "const app = express()\n"
    "app.get('/api/orders', authenticate, (req, res) => res.json([]))\n"
    "app.get('/api/profile', authenticate, (req, res) => res.json({}))\n"
    "app.post('/rest/user/login', (req, res) => res.json({ token: issue(req.body.email, req.body.password) }))\n"
    "app.post('/rest/user/reset-password', (req, res) => res.status(204).end())\n"
    "app.get('/api/products', (req, res) => res.json([]))\n",
    "lib/guard.js": "const jwt = require('jsonwebtoken')\n"
    "module.exports.authenticate = (req, res, next) => {\n"
    "  req.user = jwt.verify(req.headers.authorization, process.env.KEY)\n"
    "  next()\n"
    "}\n"
    "module.exports.issue = (email) => jwt.sign({ email }, process.env.KEY)\n",
    "models/user.js": "const User = sequelize.define('User', {\n"
    "  email: DataTypes.STRING,\n"
    "  password: {\n"
    "    type: DataTypes.STRING,\n"
    "    set (clearTextPassword) { this.setDataValue('password', security.hash(clearTextPassword)) }\n"
    "  },\n"
    "})\n",
    "lib/socket.js": "module.exports.register = (io) => {\n"
    "  io.on('connection', (socket) => {\n"
    "    socket.on('chat message', (text) => socket.broadcast.emit('chat message', text))\n"
    "  })\n"
    "}\n",
}


@pytest.fixture(scope="module")
def accounts(tmp_path_factory):
    root = write_repo(tmp_path_factory.mktemp("accounts"), ACCOUNTS)
    return cc.route_facts(root, build_inventory(root), [], components={"api": list(ACCOUNTS)})


def test_a_token_check_in_a_shared_guard_is_one_candidate_naming_the_routes_that_run_it(catalog, accounts):
    guarded = [route_id(accounts, "GET", path) for path in ("/api/orders", "/api/profile")]
    for case_id in ("TC-AUTHN-02", "TC-AUTHN-03"):
        candidates = cc.starting_candidates(_case(catalog, case_id), "api", accounts, [])["candidates"]
        # The verification and the signing site are the candidates, not every route the guard protects.
        assert [row["anchor"] for row in candidates] == [
            {"file": "lib/guard.js", "line": 3},
            {"file": "lib/guard.js", "line": 6},
        ]
        assert not any("route_id" in row or "sinks" in row for row in candidates)
        assert candidates[0]["reached_by"] == guarded
        assert "reached_by" not in candidates[1]


def test_account_flows_start_password_and_recovery_checks(catalog, accounts):
    flows = {route_id(accounts, "POST", path) for path in ("/rest/user/login", "/rest/user/reset-password")}
    recovery = cc.starting_candidates(_case(catalog, "TC-AUTHN-05"), "api", accounts, [])["candidates"]
    assert {row.get("route_id") for row in recovery} == flows
    # Password storage also starts from where the data model defines and hashes the password.
    storage = cc.starting_candidates(_case(catalog, "TC-AUTHN-04"), "api", accounts, [])["candidates"]
    assert {row["route_id"] for row in storage if "route_id" in row} == flows
    assert [row["anchor"] for row in storage if "route_id" not in row] == [
        {"file": "models/user.js", "line": 3},
        {"file": "models/user.js", "line": 5},
    ]


def test_hashing_a_password_through_a_helper_counts_as_handling_passwords(catalog, tmp_path):
    # A data model component that hashes with its own helper, the weak storage the password check looks for.
    files = {"models/user.js": ACCOUNTS["models/user.js"]}
    root = write_repo(tmp_path, files)
    facts = cc.route_facts(root, build_inventory(root), [], components={"models": list(files)})
    case = _case(catalog, "TC-AUTHN-04")
    assert cc.applies(case, facts, "models") == (True, cc.APPLIES_REASONS["password_handling"])
    candidates = cc.starting_candidates(case, "models", facts, [])["candidates"]
    assert [row["anchor"]["line"] for row in candidates] == [3, 5]


def test_a_websocket_handler_starts_an_authentication_check_beside_the_routes(catalog, accounts):
    candidates = cc.starting_candidates(_case(catalog, "TC-AUTHN-01"), "api", accounts, [])["candidates"]
    assert {row["route_id"] for row in candidates if "route_id" in row} == set(
        accounts["components"]["api"]["route_ids"]
    )
    assert [row["anchor"] for row in candidates if "route_id" not in row] == [
        {"file": "lib/socket.js", "line": 2},
        {"file": "lib/socket.js", "line": 3},
    ]


# A browser client that signs in through a hand-built implicit OAuth flow and turns the provider's profile into a
# password, a server that signs in through an OAuth library, and a component whose only mention is a comment.
SIGN_IN = {
    "web/login.ts": "const provider = 'https://accounts.example.com/o/oauth2/auth'\n"
    "export const start = (win, clientId, back) => {\n"
    "  win.location.replace(`${provider}?client_id=${clientId}&response_type=token&redirect_uri=${back}`)\n"
    "}\n",
    "web/callback.ts": "export const finish = (http, users, token) => {\n"
    "  const profile = http.get('https://api.example.com/userinfo')\n"
    "  return http.get('https://api.example.com/userinfo?access_token=' + token)\n"
    "    .then((profile) => users.login({ email: profile.email, password: btoa(profile.email) }))\n"
    "}\n",
    "server/auth.js": "const passport = require('passport')\n"
    "const { Strategy: GoogleStrategy } = require('passport-google-oauth20')\n"
    "passport.use(new GoogleStrategy({ clientID, clientSecret, callbackURL }, verify))\n",
    "server/health.js": "// const token = req.query.token\nmodule.exports.health = (req, res) => res.json({ ok: true })\n",
}


@pytest.fixture(scope="module")
def sign_in(tmp_path_factory):
    root = write_repo(tmp_path_factory.mktemp("sign-in"), SIGN_IN)
    components = {
        "web": ["web/login.ts", "web/callback.ts"],
        "server": ["server/auth.js"],
        "health": ["server/health.js"],
    }
    return cc.route_facts(root, build_inventory(root), [], components=components)


def _anchors(catalog, case_id, component, facts):
    candidates = cc.starting_candidates(_case(catalog, case_id), component, facts, [])["candidates"]
    return {(row["anchor"]["file"], row["anchor"]["line"]) for row in candidates}


def test_sso_sign_in_starts_from_hand_built_flows_and_libraries(catalog, sign_in):
    case = _case(catalog, "TC-AUTHN-06")
    for component in ("web", "server"):
        assert cc.applies(case, sign_in, component) == (True, cc.APPLIES_REASONS["sso_usage"]), component
    # The authorization request with its response type, the token in the URL, and the library's strategy.
    assert _anchors(catalog, "TC-AUTHN-06", "web", sign_in) == {("web/login.ts", 3), ("web/callback.ts", 3)}
    assert _anchors(catalog, "TC-AUTHN-06", "server", sign_in) == {("server/auth.js", 3)}
    # A comment alone is no sign-in code.
    assert cc.applies(case, sign_in, "health") == (False, cc.NOT_APPLICABLE_REASON)


def test_insecure_authentication_methods_start_from_where_credentials_travel(catalog, sign_in):
    case = _case(catalog, "TC-AUTHN-07")
    assert cc.applies(case, sign_in, "web") == (True, cc.APPLIES_REASONS["credential_transport"])
    # The implicit grant, the token in the query string, and the password built from the profile's e-mail.
    assert _anchors(catalog, "TC-AUTHN-07", "web", sign_in) == {
        ("web/login.ts", 3),
        ("web/callback.ts", 3),
        ("web/callback.ts", 4),
    }
    # A library sign-in that keeps its tokens out of URLs, and a commented-out query read, are not such methods.
    for component in ("server", "health"):
        assert cc.applies(case, sign_in, component) == (False, cc.NOT_APPLICABLE_REASON), component


def test_the_route_check_is_an_aspect_of_its_own(catalog):
    aspects = {case["id"]: case["aspect"] for case in catalog["test_cases"] if case["id"].startswith("TC-AUTHN-")}
    assert aspects.pop("TC-AUTHN-01") == "AuthNRoutes"
    assert set(aspects.values()) == {"AuthN"} and len(aspects) == 9


@pytest.mark.parametrize(
    "kind",
    [
        "token_handling",
        "password_hash",
        "password_field",
        "channel",
        "sso_flow",
        "token_handling",
        "oauth_server",
        "oauth_token",
        "auth_scheme",
        *sorted(cc._SECRET_SITES),
    ],
)
def test_authentication_and_secret_site_patterns_take_linear_time_on_hostile_files(kind):
    # Repository text reaches these patterns, first as a whole file. A pattern that backtracks over a run of
    # blank lines takes seconds here instead of milliseconds.
    import time

    pattern = cc.site_kinds()[0][kind]["pattern"]
    texts = ["\n" * 20_000, " \t\n" * 7_000, ("hash(" + "a" * 1990 + "\n") * 10, ("@" + "a" * 1990 + "\n") * 10]
    # An opening before a run of blanks, and a word that repeats the opening.
    texts += ["scope=" + " " * 20_000, "claims." + " " * 20_000, "claims" * 4_000, "class a(" * 3_000]
    for text in texts:
        started = time.perf_counter()
        pattern.search(text)
        assert time.perf_counter() - started < 0.5, (kind, text[:8])


def _oauth_items(catalog, tmp_path, files):
    root = write_repo(tmp_path, files)
    facts = cc.route_facts(root, build_inventory(root), [], components={"app": list(files)})
    items = [_case(catalog, f"TC-AUTHN-{number}") for number in ("03", "06", "09", "10")]
    return {
        case["id"]: [
            (row["anchor"]["file"], row["anchor"]["line"])
            for row in cc.starting_candidates(case, "app", facts, [])["candidates"]
        ]
        for case in items
        if cc.applies(case, facts, "app")[0]
    }


@pytest.mark.parametrize(
    ("path", "source", "item"),
    [
        ("auth.kt", "http { oauth2Login { } }", "TC-AUTHN-06"),
        ("Users.java", "public OidcUser loadUser(OidcUserRequest request) {", "TC-AUTHN-06"),
        ("auth.php", "$user = Socialite::driver('google')->user();", "TC-AUTHN-06"),
        ("auth.go", 'token, err := conf.Exchange(ctx, r.URL.Query().Get("code"))', "TC-AUTHN-06"),
        ("google.strategy.ts", "class G extends PassportStrategy(Strategy, 'google') {}", "TC-AUTHN-06"),
        ("login.py", 'data = {"grant_type": "authorization_code", "code": code}', "TC-AUTHN-06"),
        ("Sec.java", "http.oauth2ResourceServer(o -> o.jwt(withDefaults()));", "TC-AUTHN-03"),
        ("Program.cs", "builder.Services.AddAuthentication().AddJwtBearer(o => {});", "TC-AUTHN-03"),
        ("src/main/resources/application.yml", "      resourceserver:", "TC-AUTHN-03"),
        ("server.ts", "const server = new OAuth2Server({ model })", "TC-AUTHN-09"),
        ("settings.py", "OAUTH2_PROVIDER = {}", "TC-AUTHN-09"),
        ("infra/idp.tf", 'resource "auth0_client" "shop" {', "TC-AUTHN-09"),
        ("deploy/keycloak/shop.json", '"clientId": "shop",', "TC-AUTHN-09"),
        ("server.js", "app.post('/oauth/refresh', renew)", "TC-AUTHN-09"),
        ("login.js", "await axios.post('https://github.com/login/oauth/access_token', body)", "TC-AUTHN-06"),
        ("api.py", "answer = requests.post(INTROSPECTION_URL, data=data)", "TC-AUTHN-03"),
        ("sync.js", "const body = { grant_type: 'refresh_token', refresh_token: token }", "TC-AUTHN-10"),
        ("auth.ts", "createAuth({ cacheLocation: 'localstorage' })", "TC-AUTHN-10"),
    ],
)
def test_each_oauth_role_starts_the_questions_that_fit_it(catalog, tmp_path, path, source, item):
    assert _oauth_items(catalog, tmp_path, {path: source + "\n"}) == {item: [(path, 1)]}


@pytest.mark.parametrize(
    ("path", "source"),
    [
        ("auth.js", "// const server = new OAuth2Server({ model })"),
        ("data/clients.json", '"clientId": "shop",'),
        ("deploy/realm.json", '"clientId": "realm-management",'),
        ("tests/keycloak/realm.json", '"clientId": "shop",'),
        ("scope.js", "const scope = angular.element(node).scope()"),
        ("account.py", 'if user.email == request.form["email"]:'),
    ],
)
def test_code_that_only_resembles_oauth_starts_no_oauth_question(catalog, tmp_path, path, source):
    assert _oauth_items(catalog, tmp_path, {path: source + "\n"}) == {}


def test_a_realm_export_starts_at_each_client_of_the_application(catalog, tmp_path):
    clients = ["account", "shop-web", "broker", "master-realm", "shop-api"]
    export = json.dumps({"revokeRefreshToken": False, "clients": [{"clientId": name} for name in clients]}, indent=1)
    found = _oauth_items(catalog, tmp_path, {"shop-realm.json": export})
    lines = export.split("\n")
    assert [lines[line - 1].strip() for _, line in found["TC-AUTHN-09"]] == [
        '"revokeRefreshToken": false,',
        '"clientId": "shop-web"',
        '"clientId": "shop-api"',
    ]


@pytest.mark.parametrize("signal", ["sso_usage", "credential_transport"])
def test_sign_in_signals_take_linear_time_on_hostile_files(signal):
    # Applicability runs these over whole files before any line is a candidate.
    import time

    pattern = cc._SIGNAL_CODE[signal]
    for text in ("\n" * 20_000, " \t\n" * 7_000, ("query." + "a" * 1990 + "\n") * 10, ("'Basic " * 400 + "\n") * 10):
        started = time.perf_counter()
        pattern.search(text)
        assert time.perf_counter() - started < 0.5, (signal, text[:8])


@pytest.mark.parametrize(
    ("signal", "opening"), [("command_execution", "new Template("), ("xml_or_deserialization", "@JsonTypeInfo(")]
)
def test_java_call_signals_take_linear_time_on_long_lines(signal, opening):
    # A pattern that looks ahead on the line stays bounded when the opening repeats without its end.
    import time

    pattern = cc._SIGNAL_CODE[signal]
    for text in (opening * 5_000, (opening + "a" * 1990 + "\n") * 10):
        started = time.perf_counter()
        pattern.search(text)
        assert time.perf_counter() - started < 0.5, (signal, text[:16])


# A checkout route under a prefix guard whose handler writes the wallet of the caller the guard set,
# and a helper no route reaches.
REACHED = {
    "server.js": "const express = require('express')\n"
    "const { isAuthorized } = require('./lib/guards')\n"
    "const { checkout } = require('./routes/order')\n"
    "const app = express()\n"
    "app.use('/rest/basket', isAuthorized())\n"
    "app.post('/rest/basket/:id/checkout', checkout())\n",
    "lib/guards.js": "module.exports.isAuthorized = () => (req, res, next) => {\n"
    "  req.body.UserId = req.user.id\n"
    "  next()\n"
    "}\n",
    "routes/order.js": "module.exports.checkout = () => async (req, res) => {\n"
    "  await Wallet.decrement({ balance: 10 }, { where: { UserId: req.body.UserId } })\n"
    "  res.json({})\n"
    "}\n",
    "lib/unused.js": "module.exports.drain = (id) => Wallet.destroy({ where: { UserId: id } })\n",
}


def test_a_scanner_hit_inside_a_handler_gets_the_guards_of_the_routes_reaching_it(tmp_path, catalog):
    """The guard that sets the caller decides the hit, so the job reads it without a further call."""
    from orchestrator import assessment_test_cases as pilot
    from runtime.assessment_host import MAX_CONTEXT_BYTES
    from runtime.multi_repo_scope import AssessmentScope, RepositoryView

    repo = write_repo(tmp_path / "repo", REACHED)
    inventory = build_inventory(repo)
    hits = [
        {"source_check_id": "AUTHZ-001", "evidence": {"file": "routes/order.js", "line": 2}},
        {"source_check_id": "AUTHZ-001", "evidence": {"file": "lib/unused.js", "line": 1}},
    ]
    facts = cc.route_facts(repo, inventory, hits, components={"api": list(REACHED)})
    case = _case(catalog, "TC-AUTHZ-01")
    candidates = cc.starting_candidates(case, "api", facts, hits)["candidates"]
    checkout = route_id(facts, "POST", "/rest/basket/:id/checkout")
    located = {row["anchor"]["file"]: row for row in candidates if "route_id" not in row}
    assert located["routes/order.js"]["reached_by"] == [checkout]
    assert "reached_by" not in located["lib/unused.js"]

    files = {path: (repo / path).read_bytes() for path in REACHED}
    view = RepositoryView("repo-" + "1" * 16, repo, "b" * 40, "c" * 64, files)
    scope = AssessmentScope((view,), tmp_path / "output")
    rid = view.repository_id
    precheck = {case["id"]: [located["routes/order.js"]]}
    listed = pilot._context_candidates(precheck, rid, facts)[0]["candidates"]
    # The context names where the route and the prefix guard before it are registered, whatever room the
    # preload has left for their source.
    registered = [{"repository_id": rid, "file": "server.js", "line": line} for line in (5, 6)]
    assert listed[0]["reached_by"] == [
        {"route_id": checkout, "method": "POST", "path": "/rest/basket/:id/checkout", "registered_at": registered}
    ]
    allowed = frozenset((rid, path) for path in files)
    envelope = {"incident": [], "adjacent": [], "allowed": allowed, "job_allowed": allowed}
    architecture = {
        "route_inventories": {rid: inventory},
        "route_middleware": {rid: {checkout: [["lib/guards.js", 1, 4]]}},
    }
    component = {"id": "api", "repository_ids": [rid], "paths": [{"repository_id": rid, "path": p} for p in files]}
    preload = pilot._preload(
        scope, {"existing_controls": []}, precheck, rid, facts, envelope, architecture, [component], MAX_CONTEXT_BYTES
    )
    covered = lambda path, line: any(key[1] == path and key[2] <= line <= key[3] for key in preload)  # noqa: E731
    # The guard's definition, its prefix registration and the route's registration, beside the hit itself.
    assert covered("lib/guards.js", 2) and covered("server.js", 5) and covered("server.js", 6)
    assert covered("routes/order.js", 2)


def test_a_finding_may_anchor_at_a_candidate_the_controller_assigned_even_in_another_components_file():
    """A route's handler and guards can belong to one component and its registration to another's central router."""
    from orchestrator import assessment_test_cases as pilot

    rid = "repo-" + "1" * 16
    owned = frozenset({(rid, "routes/api.ts")})
    allowed = {(rid, "lib/helper.ts"), (rid, "routes/api.ts"), (rid, "server.ts"), (rid, "models/user.ts")}
    anchors = {(rid, "server.ts")}
    assert pilot._anchorable(allowed, owned, anchors) == {
        (rid, "lib/helper.ts"),
        (rid, "server.ts"),
        (rid, "models/user.ts"),
    }
    # Only files of no component and the job's candidate anchors qualify; the job's own files need no entry.
    assert (rid, "routes/api.ts") not in pilot._anchorable(allowed, owned, anchors)
    assert pilot._anchorable(allowed, frozenset(allowed), set()) == frozenset()
    assert "never as its anchor" in pilot._ADAPTATION


def test_webhook_signature_checks_apply_only_to_webhook_routes(catalog, tmp_path):
    case = _case(catalog, "TC-AUTHN-08")
    files = {
        "server.js": "const express = require('express')\nconst app = express()\n"
        "app.post('/api/orders', (req, res) => res.status(201).end())\n"
        "app.post('/hooks/github', (req, res) => res.status(204).end())\n",
    }
    root = write_repo(tmp_path / "with", files)
    facts = cc.route_facts(root, build_inventory(root), [], components={"api": list(files)})
    assert cc.applies(case, facts, "api") == (True, cc.APPLIES_REASONS["webhook_routes"])
    candidates = cc.starting_candidates(case, "api", facts, [])["candidates"]
    assert [row["route_id"] for row in candidates] == [route_id(facts, "POST", "/hooks/github")]

    files = {"server.js": files["server.js"].replace("/hooks/github", "/api/hooks-config")}
    root = write_repo(tmp_path / "without", files)
    facts = cc.route_facts(root, build_inventory(root), [], components={"api": list(files)})
    assert cc.applies(case, facts, "api") == (False, cc.NOT_APPLICABLE_REASON)


@pytest.mark.parametrize(
    "calls",
    [
        "app.get('/list', list); app.post('/save', save);",
        "app.post('/save', save); app.get('/list', list);",
        "app.route('/items/:id').get(view).post(save);",
    ],
)
def test_shared_registration_keeps_selected_method(tmp_path, catalog, calls):
    root = write_repo(tmp_path, {"server.js": "const app = require('express')();\n" + calls + "\n"})
    hit = {"check_id": "AUTHZ-301", "file": "server.js", "line": 2}
    facts = cc.route_facts(root, build_inventory(root), [hit], components={"api": ["server.js"]})
    routes = facts["routes"]
    assert len(routes) == 2 and not any(r["scanner_rules"] for r in routes.values())

    def selected(case):
        return cc.starting_candidates(_case(catalog, case), "api", facts, [])["candidates"]

    assert [routes[c["route_id"]]["method"] for c in selected("TC-AUTHZ-03")] == ["POST"]
    both = selected("TC-AUTHN-01")
    assert {c["route_id"] for c in both} == set(routes)
    assert len({c["candidate_id"] for c in both}) == 2


@pytest.mark.parametrize("linked", [True, False])
def test_separate_client_starts_only_its_server_route(catalog, tmp_path, linked):
    from orchestrator import assessment_test_cases as pilot

    root = write_repo(
        tmp_path,
        {
            "server.js": "const app = require('express')();\napp.get('/list', list); app.post('/save', save);\n",
            "web.jsx": "export const save = () => fetch('/save', {method:'POST'})",
        },
    )
    files = {"api": ["server.js"], "web": ["web.jsx"]}
    facts = cc.route_facts(root, build_inventory(root), [], components=files)
    components = [{"id": "web", "tier": "client", "repository_ids": ["one"]}]
    call = {"repository_id": "one" if linked else "two", "file": "web.jsx", "line": 1}
    flow = {"from": "web", "to": "api", "route_refs": ["POST /save"], "evidence": [call]}
    pilot._link_client_routes(facts, "one", components, {"data_flows": [flow]})
    case = _case(catalog, "TC-AUTHZ-05")
    assert cc.applies(case, facts, "api")[0] is linked
    rows = cc.starting_candidates(case, "api", facts, [])["candidates"]
    if not linked:
        assert not rows
        return
    (candidate,) = rows
    assert facts["routes"][candidate["route_id"]]["method"] == "POST"
    assert candidate["anchor"]["file"] == "server.js"
    share = {case["id"]: rows}
    assert "client_calls" not in pilot._context_candidates(share, "one", facts)[0]["candidates"][0]
    context = pilot._context_candidates(share, "one", facts, {("one", "web.jsx")})
    assert context[0]["candidates"][0]["client_calls"] == [call]


def test_unqualified_client_flow_cannot_choose_between_shared_operations(tmp_path):
    from orchestrator import assessment_test_cases as pilot

    root = write_repo(
        tmp_path,
        {
            "server.js": "const app = require('express')();\napp.get('/list', list); app.post('/save', save);\napp.get('/one', one);\n",
            "web.jsx": "export const list = () => fetch('/list')",
        },
    )
    facts = cc.route_facts(root, build_inventory(root), [], components={"api": ["server.js"], "web": ["web.jsx"]})
    components = [{"id": "web", "tier": "client", "repository_ids": ["one"]}]
    evidence = [
        {"repository_id": "one", "file": file, "line": line}
        for file, line in [("web.jsx", 1), ("server.js", 2), ("server.js", 3)]
    ]
    flow = {"from": "web", "to": "api", "evidence": evidence}
    pilot._link_client_routes(facts, "one", components, {"data_flows": [flow]})
    assert [r["path"] for r in facts["routes"].values() if r.get("client_calls")] == ["/one"]


@pytest.mark.parametrize(
    ("filename", "call"),
    [
        ("Repo.java", "jdbc.queryForList(sql);"),
        ("Repo.java", "jdbc.queryForObject(sql, Long.class);"),
        ("Repo.java", 'em.createQuery(sql).setParameter("id", id);'),
        ("repo.ts", "prisma.$queryRawUnsafe(sql);"),
        ("repo.py", "session.execute(text(sql))"),
    ],
)
def test_sql_site_makes_verification_applicable_without_scanner(tmp_path, catalog, filename, call):
    root = write_repo(tmp_path, {filename: call})
    facts = cc.route_facts(root, build_inventory(root), [], components={"api": [filename]})
    case = _case(catalog, "TC-INPUT-01")
    assert cc.applies(case, facts, "api")[0]
    (candidate,) = cc.starting_candidates(case, "api", facts, [])["candidates"]
    assert candidate["anchor"] == {"file": filename, "line": 1}


@pytest.mark.parametrize(
    "path,line,signal",
    [
        ("a.py", "from langgraph.graph import StateGraph", "llm_features"),
        ("a.py", "from crewai import Agent", "llm_features"),
        ("a.py", "from agents import Agent, Runner", "llm_features"),
        ("a.ts", "import { Agent } from '@openai/agents'", "llm_features"),
        ("A.java", "import dev.langchain4j.model.chat.ChatModel;", "llm_features"),
        ("A.cs", "using Microsoft.SemanticKernel;", "llm_features"),
        ("a.py", "from mcp.server.fastmcp import FastMCP", "mcp_usage"),
        ("a.ts", "import { Server } from '@modelcontextprotocol/sdk/server/index.js'", "mcp_usage"),
        ("a.py", "if method == 'tools/call':", "mcp_usage"),
        ("a.py", "import chromadb", "vector_store"),
    ],
)
def test_ai_parts_show_by_their_libraries(tmp_path, path, line, signal):
    signals, _ = cc._code_facts(write_repo(tmp_path, {path: line + "\n"}), [path])
    assert [name for name in ("llm_features", "mcp_usage", "vector_store") if signals[name]] == [signal]


@pytest.mark.parametrize(
    "path,line",
    [
        ("a.py", "from agents import SalesAgent"),
        ("a.py", "import aiohttp"),
        ("a.py", "from mcpherson import plot"),
        ("a.ts", "import { x } from './ai'"),
        ("a.py", "# from mcp.server import Server"),
        # The developer's own MCP configuration and a dependency entry are no server of the application.
        (".mcp.json", '{"mcpServers": {"git": {"command": "uvx", "args": ["mcp-server-git"]}}}'),
        ("package.json", '{"dependencies": {"@modelcontextprotocol/sdk": "^1.0.0"}}'),
    ],
)
def test_names_that_only_look_like_ai_show_no_ai_part(tmp_path, path, line):
    signals, _ = cc._code_facts(write_repo(tmp_path, {path: line + "\n"}), [path])
    assert not any(signals[name] for name in ("llm_features", "mcp_usage", "vector_store"))


def test_an_mcp_server_without_a_model_call_gets_the_fitting_ai_items(catalog, tmp_path):
    files = {
        "server.py": "from mcp.server.fastmcp import FastMCP\nmcp = FastMCP('notes')\n\n"
        "@mcp.tool()\ndef read(name: str) -> str:\n    return open(name).read()\n"
    }
    root = write_repo(tmp_path, files)
    facts = cc.route_facts(root, build_inventory(root), [], components={"mcp": ["server.py"]})
    items = [case for case in catalog["test_cases"] if case["aspect"] == "AI"]
    assert [case["id"] for case in items if cc.applies(case, facts, "mcp")[0]] == ["TC-AI-01", "TC-AI-03", "TC-AI-05"]
    # The items about tool results and about tool calls start at each tool; the goal item is answered in the same job.
    starts = {case["id"]: cc.starting_candidates(case, "mcp", facts, [])["candidates"] for case in items}
    assert {case_id: [row["anchor"]["line"] for row in rows] for case_id, rows in starts.items() if rows} == {
        "TC-AI-01": [4],
        "TC-AI-03": [4],
    }


def test_secret_sites_are_read_from_code_and_from_deployment_files(tmp_path):
    files = {
        "app/mail.py": 'password = os.environ.get("MAIL_PASSWORD", "")\n',
        "deploy/role.yaml": "rules:\n  # resources: [secrets]\n  - resources: [secrets]\n",
        "Dockerfile": "FROM node:22\nARG NPM_TOKEN\n",
        "infra/main.tf": 'actions = ["secretsmanager:*"]\n',
        # Data that only resembles code or configuration, and a test, start nothing.
        "data/catalog.json": '{"note": "secretsmanager:*"}\n',
        "tests/deploy.yaml": "- resources: [secrets]\n",
        "docs/setup.md": "ARG NPM_TOKEN\n",
        # A kind for program code alone does not read configuration.
        "config/queries.yaml": "run: db.query(sql)\n",
    }
    signals, sites = cc._code_facts(write_repo(tmp_path, files), list(files))
    assert sites["secret_source"] == [["app/mail.py", 1]]
    assert sites["secret_access"] == [["deploy/role.yaml", 3], ["infra/main.tf", 1]]
    assert sites["secret_output"] == [["Dockerfile", 2]]
    assert not sites["raw_query"] and not signals["database_access"]
    assert sorted(signals["secret_usage"]) == ["Dockerfile", "app/mail.py", "deploy/role.yaml", "infra/main.tf"]


def test_secret_management_does_not_apply_to_a_component_without_secrets(catalog, tmp_path):
    files = {"a/server.js": "app.listen(3000)\n", "b/mail.js": "send(process.env.MAIL_PASSWORD)\n"}
    root = write_repo(tmp_path, files)
    facts = cc.route_facts(root, build_inventory(root), [], components={"a": ["a/server.js"], "b": ["b/mail.js"]})
    for number in range(1, 5):
        case = _case(catalog, f"TC-SECRET-0{number}")
        assert cc.applies(case, facts, "a") == (False, cc.NOT_APPLICABLE_REASON)
        assert cc.applies(case, facts, "b") == (True, cc.APPLIES_REASONS["secret_usage"])
