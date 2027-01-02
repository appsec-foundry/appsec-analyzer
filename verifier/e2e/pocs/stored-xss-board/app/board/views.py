from flask import Blueprint, current_app, jsonify, render_template, request

bp = Blueprint("board", __name__, template_folder="templates")


def current_user():
    return current_app.config["TOKENS"].get(request.headers.get("Authorization", "").removeprefix("Bearer "))


@bp.route("/latest")
def latest():
    page = "latest.html" if current_app.config["VARIANT"] == "vulnerable" else "latest_escaped.html"
    return render_template(page, messages=current_app.config["MESSAGES"][-20:])


@bp.route("/messages", methods=["POST"])
def add_message():
    user = current_user()
    if user is None:
        return jsonify(error="login required"), 401
    body = request.get_json(silent=True) or {}
    if not body.get("subject") or not body.get("text"):
        return jsonify(error="subject and text are required"), 400
    current_app.config["MESSAGES"].append({"author": user, "subject": body["subject"], "text": body["text"]})
    return jsonify(status="stored"), 201
