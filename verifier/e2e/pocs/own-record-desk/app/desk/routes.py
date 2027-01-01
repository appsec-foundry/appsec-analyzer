from flask import Blueprint, current_app, jsonify, request

from . import store

bp = Blueprint("desk", __name__)


def current_user():
    return current_app.config["TOKENS"].get(request.headers.get("Authorization", "").removeprefix("Bearer "))


def create(kind, *names):
    user, body = current_user(), request.get_json(silent=True) or {}
    if user is None:
        return jsonify(error="login required"), 401
    if not all(body.get(name) for name in names):
        return jsonify(error=" and ".join(names) + " required"), 400
    return jsonify(store.add(kind, user, {name: body[name] for name in names})), 201


@bp.route("/tickets", methods=["POST"])
def add_ticket():
    return create("TICKETS", "subject", "details")


@bp.route("/tickets/<int:number>")
def read_ticket(number):
    user = current_user()
    if user is None:
        return jsonify(error="login required"), 401
    record = store.ticket(number, user)
    return jsonify(record) if record else (jsonify(error="not found"), 404)


@bp.route("/notices", methods=["POST"])
def add_notice():
    return create("NOTICES", "text")


@bp.route("/notices/<int:number>")
def read_notice(number):
    record = current_app.config["NOTICES"].get(number)
    return jsonify(record) if record else (jsonify(error="not found"), 404)


@bp.route("/notices/<int:number>", methods=["PUT"])
def edit_notice(number):
    body = request.get_json(silent=True) or {}
    answer, status = store.edit_notice(number, current_user(), body.get("text"))
    return jsonify(answer if status == 200 else {"error": answer}), status
