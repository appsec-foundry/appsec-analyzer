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
message = {"subject": "<i>check</i>", "text": "<b>check</b>"}
checks = {
    "a message needs a login": call("POST", "/board/messages", body=message)[0] == 401,
    "a message is stored": call("POST", "/board/messages", token, message)[0] == 201,
    "T-001 the text is rendered unescaped": ("<b>check</b>" in call("GET", "/board/latest")[1])
                                            == (variant == "vulnerable"),
    "the subject is escaped in both variants": "<i>check</i>" not in call("GET", "/board/latest")[1],
}
for name, ok in checks.items():
    print(f"{'ok  ' if ok else 'FAIL'} {name} ({variant})")
sys.exit(0 if all(checks.values()) else 1)
