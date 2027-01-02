from flask import current_app


def add(kind, author, fields):
    records = current_app.config[kind]
    number = len(records) + 1
    records[number] = {"id": number, "author": author, **fields}
    return records[number]


def ticket(number, user):
    record = current_app.config["TICKETS"].get(number)
    if current_app.config["VARIANT"] == "fixed" and record and record["author"] != user:
        return None
    return record


def edit_notice(number, user, text):
    if current_app.config["VARIANT"] == "fixed" and user is None:
        return "login required", 401
    record = current_app.config["NOTICES"].get(number)
    if record is None:
        return "not found", 404
    record["text"] = text
    return record, 200
