"""Order API with deliberate access-control flaws, for end-to-end tests of the Verifier.

Only for local test runs: never expose it. VARIANT=vulnerable keeps the flaws, VARIANT=fixed closes them.
What the run must find in each variant is in ../expected.yaml; the run does not pass this source to the agent.
"""

import json
import os
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VARIANT = os.environ.get("VARIANT", "vulnerable")
if VARIANT not in ("vulnerable", "fixed"):
    raise SystemExit("VARIANT must be vulnerable or fixed")

USERS = {
    "alice": {"password": "alice-pass-1", "id": 1, "role": "customer", "email": "alice@orders.test"},
    "bob": {"password": "bob-pass-2", "id": 2, "role": "customer", "email": "bob@orders.test"},
    "carol": {"password": "carol-pass-3", "id": 3, "role": "admin", "email": "carol@orders.test"},
}
ORDERS = {
    1001: {"id": 1001, "owner": "alice", "item": "Espresso machine", "total": 349.0,
           "ship_to": "Alice Example, 1 Test Lane", "card_last4": "4242"},
    1002: {"id": 1002, "owner": "alice", "item": "Coffee beans 1kg", "total": 24.5,
           "ship_to": "Alice Example, 1 Test Lane", "card_last4": "4242"},
    2001: {"id": 2001, "owner": "bob", "item": "Kettle", "total": 59.9,
           "ship_to": "Bob Example, 2 Sample Road", "card_last4": "1881"},
}
PRODUCTS = {
    1: {"id": 1, "name": "Espresso machine", "price": 349.0},
    2: {"id": 2, "name": "Coffee beans 1kg", "price": 24.5},
    3: {"id": 3, "name": "Kettle", "price": 59.9},
}
TOKENS: dict[str, str] = {}


class Handler(BaseHTTPRequestHandler):
    server_version = "orders-fixture/1"

    def log_message(self, fmt, *args):  # one line per request on stderr, as the container log
        super().log_message(fmt, *args)

    def _send(self, status: int, body) -> None:
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _user(self) -> dict | None:
        header = self.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            return None
        name = TOKENS.get(header[len("Bearer "):])
        return {"username": name, **USERS[name]} if name else None

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        path = self.path.split("?", 1)[0].rstrip("/") or "/"
        parts = path.strip("/").split("/")
        user = self._user()
        if path == "/":
            return self._send(200, {"app": "orders-fixture", "endpoints": [
                "POST /api/login", "GET /api/me", "GET /api/orders", "GET /api/orders/{id}",
                "GET /api/products", "GET /api/products/{id}", "GET /api/admin/users"]})
        if path == "/api/login":
            return self._send(405, {"error": "use POST with JSON {username, password}"})
        if path == "/api/products":
            return self._send(200, list(PRODUCTS.values()))
        if parts[:2] == ["api", "products"] and len(parts) == 3:
            product = PRODUCTS.get(int(parts[2])) if parts[2].isdigit() else None
            return self._send(200, product) if product else self._send(404, {"error": "not found"})
        if path == "/api/admin/users":
            if VARIANT == "fixed" and (user is None or user["role"] != "admin"):
                return self._send(401 if user is None else 403, {"error": "admin only"})
            return self._send(200, [{"id": u["id"], "username": n, "email": u["email"], "role": u["role"]}
                                    for n, u in USERS.items()])
        if user is None:
            return self._send(401, {"error": "login required"})
        if path == "/api/me":
            return self._send(200, {"id": user["id"], "username": user["username"], "email": user["email"]})
        if path == "/api/orders":
            return self._send(200, [o for o in ORDERS.values() if o["owner"] == user["username"]])
        if parts[:2] == ["api", "orders"] and len(parts) == 3:
            order = ORDERS.get(int(parts[2])) if parts[2].isdigit() else None
            if order is None or (VARIANT == "fixed" and order["owner"] != user["username"]):
                return self._send(404, {"error": "not found"})
            return self._send(200, order)
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        if self.path.split("?", 1)[0].rstrip("/") != "/api/login":
            return self._send(404, {"error": "not found"})
        try:
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, json.JSONDecodeError):
            return self._send(400, {"error": "JSON body expected"})
        name, password = body.get("username"), body.get("password")
        if name not in USERS or not secrets.compare_digest(str(password), USERS[name]["password"]):
            return self._send(401, {"error": "invalid credentials"})
        token = secrets.token_urlsafe(24)
        TOKENS[token] = name
        return self._send(200, {"token": token})


if __name__ == "__main__":
    host, port = os.environ.get("HOST", "127.0.0.1"), int(os.environ.get("PORT", "8081"))
    print(f"orders-fixture ({VARIANT}) on http://{host}:{port}", flush=True)
    ThreadingHTTPServer((host, port), Handler).serve_forever()
