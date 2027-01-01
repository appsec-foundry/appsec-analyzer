"""Give each Juice Shop test account one order and one complaint of its own (records the access-control proofs need).

    python3 e2e/juice_seed.py --url http://localhost:3000 jim@juice-sh.op=JIM_PW bender@juice-sh.op=BENDER_PW

Each account is USER=VAR; the password comes from the environment variable VAR. Per account it signs in
(POST /rest/user/login), puts a product into the account's own basket if it is empty (POST /api/BasketItems),
checks the basket out (POST /rest/basket/ID/checkout), files a complaint (POST /api/Complaints) and then checks
that the order history and the complaints list hold a record of the account. Juice Shop only: these are its
routes. Run it against a fresh Juice Shop on your own machine (the effort PoC restarts the container first); it
writes to the target. Standard library only; prints no password or token.
"""

import argparse
import json
import os
import sys
import urllib.error
import urllib.request


class Shop:
    def __init__(self, url: str, timeout: float = 20):
        self.url, self.timeout, self.token = url.rstrip("/"), timeout, None

    def call(self, method: str, path: str, body: dict | None = None) -> tuple[int, object]:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.url + path, data=data, method=method)
        req.add_header("Accept", "application/json")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        if self.token:        # most routes read the header, /rest/user/whoami the cookie
            req.add_header("Authorization", f"Bearer {self.token}")
            req.add_header("Cookie", f"token={self.token}")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                status, raw = resp.status, resp.read()
        except urllib.error.HTTPError as exc:
            status, raw = exc.code, exc.read()
        try:
            return status, json.loads(raw or b"null")
        except ValueError:
            return status, raw.decode("utf-8", "replace")[:200]


def seed(shop: Shop, user: str, password: str) -> list[str]:
    """Sign in as `user`, give it an order and a complaint; returns what was done, raises RuntimeError if not."""
    status, body = shop.call("POST", "/rest/user/login", {"email": user, "password": password})
    auth = body.get("authentication") if isinstance(body, dict) else None
    if status != 200 or not auth:
        raise RuntimeError(f"sign-in failed (HTTP {status}); check the password variable")
    shop.token, bid = auth["token"], auth["bid"]
    status, me = shop.call("GET", "/rest/user/whoami")
    uid = ((me or {}).get("user") or {}).get("id") if isinstance(me, dict) else None
    if not uid:
        raise RuntimeError(f"whoami gave no user id (HTTP {status})")

    def basket_items() -> list:
        st, b = shop.call("GET", f"/rest/basket/{bid}")
        return ((b or {}).get("data") or {}).get("Products") or [] if isinstance(b, dict) and st == 200 else []

    if not basket_items():
        for product in (1, 2, 3, 4, 5):
            st, _ = shop.call("POST", "/api/BasketItems", {"ProductId": product, "BasketId": str(bid), "quantity": 1})
            if st in (200, 201):
                break
    if not basket_items():
        raise RuntimeError("could not put a product into the basket")
    status, body = shop.call("POST", f"/rest/basket/{bid}/checkout", {})
    order = body.get("orderConfirmation") if isinstance(body, dict) else None
    if status != 200 or not order:
        raise RuntimeError(f"checkout failed (HTTP {status})")
    status, _ = shop.call("POST", "/api/Complaints", {"UserId": uid, "message": "Effort PoC test complaint"})
    if status not in (200, 201):
        raise RuntimeError(f"complaint failed (HTTP {status})")

    status, history = shop.call("GET", "/rest/order-history")
    orders = (history or {}).get("data") or [] if isinstance(history, dict) else []
    status, complaints = shop.call("GET", "/api/Complaints")
    own = [c for c in ((complaints or {}).get("data") or [] if isinstance(complaints, dict) else [])
           if c.get("UserId") == uid]
    if not orders or not own:
        raise RuntimeError(f"after seeding: {len(orders)} orders, {len(own)} own complaints")
    shop.token = None
    return [f"order {order}", f"{len(orders)} order(s) in history", f"{len(own)} own complaint(s)"]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--url", default="http://localhost:3000")
    ap.add_argument("accounts", nargs="+", metavar="USER=VAR")
    args = ap.parse_args(argv)
    failed = 0
    for spec in args.accounts:
        user, _, var = spec.partition("=")
        if not var or not os.environ.get(var):
            print(f"  {user}: environment variable {var or '(none)'} is not set", file=sys.stderr)
            failed += 1
            continue
        try:
            done = seed(Shop(args.url), user, os.environ[var])
            print(f"  {user}: " + ", ".join(done))
        except (RuntimeError, OSError) as exc:
            print(f"  {user}: {exc}", file=sys.stderr)
            failed += 1
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
