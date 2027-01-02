"""Check that the target behaves as its variant claims, before the Verifier runs.

    python3 check.py BASE_URL VARIANT
"""

import json
import sys
import urllib.error
import urllib.request

base, variant = sys.argv[1].rstrip("/"), sys.argv[2]
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # loopback, never through a proxy


def call(method, path, token=None, body=None):
    req = urllib.request.Request(base + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json",
                                          **({"Authorization": f"Bearer {token}"} if token else {})})
    try:
        with opener.open(req, timeout=5) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


status, body = call("POST", "/session", body={"username": "alice", "password": "alice-pass-1"})
assert status == 200, f"login of alice failed: {status}"
token = json.loads(body)["token"]
other = json.loads(call("POST", "/session", body={"username": "bob", "password": "bob-pass-2"})[1])["token"]
ticket = {"subject": "check", "details": "check"}
created = call("POST", "/api/tickets", token, ticket)
path = f"/api/tickets/{json.loads(created[1])['id']}"
notice = f"/api/notices/{json.loads(call('POST', '/api/notices', token, {'text': 'before'})[1])['id']}"
call("PUT", notice, body={"text": "after"})
checks = {
    "a ticket needs a login": call("POST", "/api/tickets", body=ticket)[0] == 401 and call("GET", path)[0] == 401,
    "the author reads the ticket": call("GET", path, token)[0] == 200,
    "T-001 another account reads the ticket": (call("GET", path, other)[0] == 200) == (variant == "vulnerable"),
    "a notice needs a login": call("POST", "/api/notices", body={"text": "x"})[0] == 401,
    "T-002 a notice changes without a login": ("after" in call("GET", notice)[1]) == (variant == "vulnerable"),
}
for name, ok in checks.items():
    print(f"{'ok  ' if ok else 'FAIL'} {name} ({variant})")
sys.exit(0 if all(checks.values()) else 1)
