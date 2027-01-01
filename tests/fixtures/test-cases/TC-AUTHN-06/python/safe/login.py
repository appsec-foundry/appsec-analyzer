import hmac
import os

import jwt
import requests
from flask import Flask, abort, redirect, request, session
from store import users

ISSUER = "https://idp.example.com"
CLIENT_ID = os.environ["CLIENT_ID"]
KEYS = jwt.PyJWKClient(f"{ISSUER}/jwks")

app = Flask(__name__)
app.secret_key = os.environ["SESSION_SECRET"]


@app.get("/callback")
def callback():
    login = session.pop("login", None)
    if not login or not hmac.compare_digest(login["state"], request.args.get("state", "")):
        abort(400)
    data = {
        "grant_type": "authorization_code",
        "code": request.args["code"],
        "redirect_uri": "https://shop.example.com/callback",
        "client_id": CLIENT_ID,
        "client_secret": os.environ["CLIENT_SECRET"],
        "code_verifier": login["verifier"],
    }
    raw = requests.post(f"{ISSUER}/token", data=data, timeout=5).json()["id_token"]
    key = KEYS.get_signing_key_from_jwt(raw).key
    claims = jwt.decode(raw, key, algorithms=["RS256"], audience=CLIENT_ID, issuer=ISSUER)
    if claims.get("nonce") != login["nonce"]:
        abort(400)
    user = users.find_by_subject(ISSUER, claims["sub"]) or users.create(ISSUER, claims["sub"])
    session.clear()
    session["user_id"] = user.id
    return redirect("/")
