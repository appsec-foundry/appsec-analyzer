"""Message board for end-to-end tests of the Verifier. Only for local test runs: never expose it."""

import os
import secrets

from board.views import bp
from flask import Flask, current_app, jsonify, request

USERS = {"alice": "alice-pass-1", "bob": "bob-pass-2"}


def create_app():
    app = Flask(__name__)
    app.config.update(VARIANT=os.environ.get("VARIANT", "vulnerable"), TOKENS={}, MESSAGES=[
        {"author": "bob", "subject": "Welcome", "text": "Say hello to the board."}])
    app.register_blueprint(bp, url_prefix="/board")
    app.add_url_rule("/", view_func=lambda: "<h1>Board</h1><a href='/board/latest'>Latest messages</a>")
    app.add_url_rule("/session", view_func=login, methods=["POST"])
    return app


def login():
    body = request.get_json(silent=True) or {}
    name = body.get("username")
    if name not in USERS or body.get("password") != USERS[name]:
        return jsonify(error="wrong user or password"), 401
    token = secrets.token_hex(16)
    current_app.config["TOKENS"][token] = name
    return jsonify(token=token)


if __name__ == "__main__":
    create_app().run(host="127.0.0.1", port=int(os.environ.get("PORT", "8083")))
