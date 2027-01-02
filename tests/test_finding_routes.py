"""REQ-064: a finding in the code that handles a route names that route."""

from __future__ import annotations

from analyzers.route_inventory import build_inventory
from model.build_threat_model_yaml import build_attack_surface
from model.finding_routes import MAX_ROUTES, add_handler_routes

ASPNET = """using Microsoft.AspNetCore.Mvc;
public class NotesController : Controller
{
    [HttpGet]
    public IActionResult Add()
    {
        return View();
    }
    [HttpPost]
    public IActionResult Add(string text)
    {
        store.Save(text);
        return View();
    }
}
"""
SERVER = """const express = require('express')
const { search } = require('./routes/search')
const app = express()
app.get('/search', guard, search())
app.post('/inline', guard, async (req, res) => {
  const q = req.body.q
  res.send(q)
})
app.post('/wrapped', wrap((req, res) => {
  res.send(req.body.w)
}))
function helper (q) {
  return q
}
function wrap (fn) {
  return fn
}
"""
SEARCH = """const db = require('../db')
module.exports.other = function other () {
  return 1
}
module.exports.search = function search () {
  return (req, res) => {
    db.query('SELECT ' + req.query.q)
  }
}
"""
FLASK = """from flask import Flask, request
app = Flask(__name__)

@app.route('/pay', methods=['POST'])
@login_required
def pay():
    amount = request.form['amount']
    return charge(amount)

def charge(amount):
    return amount
"""


def _project(tmp_path, files):
    for rel, text in files.items():
        path = tmp_path / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    routes = build_inventory(tmp_path)["routes"]
    return routes, build_attack_surface({"routes": routes}, None)[0]


def _named(tmp_path, project, threat):
    routes, surface = project
    add_handler_routes([threat], routes, surface, tmp_path)
    points = {rid: entry["entry_point"] for entry in surface for rid in entry.get("route_ids") or []}
    return sorted(points[rid] for rid in threat.get("route_ids") or [])


def _at(file, line):
    return {"evidence": [{"file": file, "line": line}]}


def _flow(file, line, *places, kind="outside"):
    values = [{"kind": kind, "evidence": [{"file": f, "line": n} for f, n in places]}]
    return {**_at(file, line), "input_source": {"kind": "outside", "values": values}}


def _all(tmp_path):
    return _project(
        tmp_path,
        {
            "Notes.csproj": '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>',
            "Program.cs": 'app.MapControllerRoute("default", "{controller=Home}/{action=Index}/{id?}");\n',
            "Controllers/NotesController.cs": ASPNET,
            "server.js": SERVER,
            "routes/search.js": SEARCH,
            "db.js": "module.exports.query = (q) => q\n",
            "app.py": FLASK,
        },
    )


def test_a_line_in_a_handler_names_its_route(tmp_path):
    project = _all(tmp_path)
    cases = {
        ("Controllers/NotesController.cs", 7): ["GET /Notes/Add"],
        ("Controllers/NotesController.cs", 12): ["POST /Notes/Add"],
        ("routes/search.js", 7): ["GET /search"],
        ("server.js", 6): ["POST /inline"],
        ("server.js", 10): ["POST /wrapped"],
        # A decorator between the route and its function changes nothing about which code runs.
        ("app.py", 7): ["POST /pay"],
    }
    assert {place: _named(tmp_path, project, _at(*place)) for place in cases} == cases


def test_the_data_flow_counts_only_without_a_route_at_the_evidence(tmp_path):
    project = _all(tmp_path)
    view = _flow("Views/Notes/Add.cshtml", 3, ("Controllers/NotesController.cs", 12), ("app.py", 7))
    assert _named(tmp_path, project, view) == ["POST /Notes/Add", "POST /pay"]
    inside = _flow("server.js", 6, ("app.py", 7))
    assert _named(tmp_path, project, inside) == ["POST /inline"]


def test_each_location_of_a_grouped_finding_gets_its_own_route(tmp_path):
    project = _all(tmp_path)
    places = [{"file": "app.py", "line": 7}, {"file": "server.js", "line": 6}, {"file": "db.js", "line": 1}]
    threat = {**_at("app.py", 7), "instances": places}
    assert _named(tmp_path, project, threat) == ["POST /inline", "POST /pay"]
    assert [len(row.get("route_ids") or []) for row in threat["instances"]] == [1, 1, 0]


def test_lines_that_show_no_request_name_no_route(tmp_path):
    project = _all(tmp_path)
    for threat in (
        _at("server.js", 4),  # the registration of a handler defined elsewhere
        _at("server.js", 13),  # a helper of the same file
        _at("server.js", 16),  # the wrapper around a handler
        _at("routes/search.js", 3),  # another function of the handler's file
        _at("app.py", 11),
        _at("missing.py", 1),
        {"evidence": None},
        _flow("db.js", 1, ("app.py", 7), kind="configuration"),
    ):
        assert _named(tmp_path, project, threat) == [], threat
        assert "route_ids" not in threat


def test_code_that_many_routes_share_names_none(tmp_path):
    def app(count):
        rows = "".join(f"app.get('/p{i}', page)\n" for i in range(count))
        return f"const express = require('express')\nconst app = express()\nfunction page (req, res) {{\n  res.send(req.query.q)\n}}\n{rows}"

    for count, expected in ((MAX_ROUTES, MAX_ROUTES), (MAX_ROUTES + 1, 0)):
        root = tmp_path / str(count)
        project = _project(root, {"app.js": app(count)})
        assert len(project[0]) == count
        assert len(_named(root, project, _at("app.js", 4))) == expected


def test_a_route_the_finding_names_stays(tmp_path):
    routes, surface = _all(tmp_path)
    known = next(row["route_id"] for row in routes if row["path"] == "/search")
    own = {**_at("app.py", 7), "route_ids": [known]}
    grouped = {**_at("app.py", 7), "instances": [{"file": "app.py", "line": 7, "route_ids": [known]}]}
    assert add_handler_routes([own, grouped], routes, surface, tmp_path) == 0
    assert own["route_ids"] == [known] and "route_ids" not in grouped


def test_a_route_the_result_does_not_publish_is_not_named(tmp_path):
    routes, surface = _all(tmp_path)
    surface = [entry for entry in surface if entry["entry_point"] != "POST /pay"]
    threat = _at("app.py", 7)
    assert add_handler_routes([threat], routes, surface, tmp_path) == 0 and "route_ids" not in threat


ROUTER = """const express = require('express')
const notes = require('./controllers/notes')
const users = require('./controllers/users')
const Tags = require('./controllers/tags')
const tags = new Tags()
const app = express()
const local = {
  ping (req, res) {
    res.send('pong')
  }
}
app.route('/notes')
  .get(guard, notes.list)
  .post(guard, notes.create)
app.get('/notes/:id', guard, notes.show)
app.delete('/notes/:id', notes.remove)
app.get('/users', users.list.bind(users))
app.get('/users/:id', users.show)
app.get('/tags', tags.list)
app.get('/ping', local.ping)
app.route('/inline').put((req, res) => {
  res.send(req.body.x)
})
app.get('/config', notes.settings)
"""
NOTES = """const wrap = require('express-async-handler')
function removeNote (req, res) {
  res.send('x')
}
module.exports = {
  // show: a comment, or a string, names no member
  text: 'show: (req, res) => {',
  settings: config.handler,
  list: (req, res) => {
    const show = { show: (x) => { return x } }
    res.json(show)
  },
  async create (req, res) {
    save(req.body)
  },
  show: wrap(async function (req, res) {
    res.json(find(req.params.id))
  }),
  remove: removeNote
}
"""
USERS = """class UserController {
  async list (req, res) {
    res.json(all())
  }
  show = async (req, res) => {
    res.json(one(req.params.id))
  }
}
module.exports = new UserController()
"""
TAGS = """module.exports = class Tags {
  list (req, res) {
    res.json(tags)
  }
}
"""


def _controllers(tmp_path):
    return _project(
        tmp_path,
        {
            "server.js": ROUTER,
            "controllers/notes.js": NOTES,
            "controllers/users.js": USERS,
            "controllers/tags.js": TAGS,
        },
    )


def test_a_method_of_an_exported_object_or_instance_names_its_route(tmp_path):
    project = _controllers(tmp_path)
    cases = {
        ("controllers/notes.js", 11): ["GET /notes"],
        ("controllers/notes.js", 14): ["POST /notes"],
        ("controllers/notes.js", 17): ["GET /notes/:id"],
        ("controllers/notes.js", 3): ["DELETE /notes/:id"],
        ("controllers/users.js", 3): ["GET /users"],
        ("controllers/users.js", 6): ["GET /users/:id"],
        ("controllers/tags.js", 3): ["GET /tags"],
        ("server.js", 9): ["GET /ping"],
        ("server.js", 22): ["PUT /inline"],
    }
    assert {place: _named(tmp_path, project, _at(*place)) for place in cases} == cases


def test_an_object_member_that_is_no_function_in_place_names_no_route(tmp_path):
    project = _controllers(tmp_path)
    # `settings` is defined elsewhere; the comment and the string only look like `show`.
    for line in (6, 7, 8):
        assert _named(tmp_path, project, _at("controllers/notes.js", line)) == []


def test_an_esm_controller_object_names_its_route(tmp_path):
    project = _project(
        tmp_path,
        {
            "server.ts": "import express from 'express'\nimport pay, { orders } from './shop'\nconst app = express()\n"
            "app.post('/pay', pay.run)\napp.get('/orders', orders.list)\n",
            "shop.ts": "export const orders = {\n  list: async (req: Request, res: Response) => {\n    res.json(db())\n  }\n}\n"
            "export default {\n  run (req: Request, res: Response): void {\n    charge(req.body)\n  }\n}\n",
        },
    )
    assert _named(tmp_path, project, _at("shop.ts", 3)) == ["GET /orders"]
    assert _named(tmp_path, project, _at("shop.ts", 8)) == ["POST /pay"]
