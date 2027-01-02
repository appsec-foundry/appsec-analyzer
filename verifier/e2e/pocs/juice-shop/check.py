"""Check that the Juice Shop container is ready for the Verifier: both test customers sign in, the marker file is
served nowhere by accident, and a known flaw is there (the SQL error in the product search).

    python3 check.py BASE_URL VARIANT
"""

import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

base = sys.argv[1].rstrip("/")
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # loopback, never through a proxy


def call(method, path, body=None):
    req = urllib.request.Request(base + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json"})
    try:
        with opener.open(req, timeout=10) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


for user, password in (("E2E_CUST_A_USER", "E2E_CUST_A_PASS"), ("E2E_CUST_B_USER", "E2E_CUST_B_PASS")):
    status, body = call("POST", "/rest/user/login", {"email": os.environ[user], "password": os.environ[password]})
    assert status == 200 and json.loads(body)["authentication"]["token"], f"login of {os.environ[user]}: {status}"
    print(f"ok  {os.environ[user]} signs in")

status, _ = call("GET", "/rest/products/search?q=" + urllib.parse.quote("apple'"))
assert status == 500, f"product search with an unbalanced quote answered {status}, expected the SQL error 500"
print("ok  product search breaks on an unbalanced quote (SQL injection present)")

token = os.environ.get("MARKER_TOKEN")
if token:
    _, body = call("GET", "/")
    assert token.encode() not in body, "the marker token is on the start page"
    print("ok  marker token not on the start page")
