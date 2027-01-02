import os

import requests
from flask import Flask, redirect, request, session
from store import users

app = Flask(__name__)
app.secret_key = os.environ["SESSION_SECRET"]


@app.get("/callback")
def callback():
    data = {"grant_type": "authorization_code", "code": request.args["code"], "client_id": os.environ["CLIENT_ID"]}
    token = requests.post("https://idp.example.com/token", data=data, timeout=5).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}
    profile = requests.get("https://idp.example.com/userinfo", headers=headers, timeout=5).json()
    user = users.find_by_email(profile["email"]) or users.create(profile["email"])
    session["user_id"] = user.id
    return redirect(request.args.get("next", "/"))
