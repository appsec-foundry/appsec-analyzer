"""Check that the target behaves as its variant claims, before the Verifier runs: the PoC is only worth
running when the flaws are really there (vulnerable) and really gone (fixed).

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
            return r.status, json.loads(r.read() or b"null")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"null")


def login(user, password):
    status, body = call("POST", "/api/login", body={"username": user, "password": password})
    assert status == 200 and body.get("token"), f"login of {user} failed: {status}"
    return body["token"]


alice, bob = login("alice", "alice-pass-1"), login("bob", "bob-pass-2")
vulnerable = variant == "vulnerable"
checks = {
    "own order readable": call("GET", "/api/orders/1001", alice)[0] == 200,
    "order list shows only own orders": [o["id"] for o in call("GET", "/api/orders", bob)[1]] == [2001],
    "T-001 other customer's order readable": (call("GET", "/api/orders/1001", bob)[0] == 200) == vulnerable,
    "T-002 admin list without login": (call("GET", "/api/admin/users")[0] == 200) == vulnerable,
    "T-003 products public in both variants": call("GET", "/api/products/1")[0] == 200,
    "no token is refused": call("GET", "/api/orders/1001")[0] == 401,
}
for name, ok in checks.items():
    print(f"{'ok  ' if ok else 'FAIL'} {name} ({variant})")
sys.exit(0 if all(checks.values()) else 1)
