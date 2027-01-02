"""Report text of the check for credentials in the source (REQ-062)."""

from __future__ import annotations

from model.secret_finding import check_of, is_secret_finding, open_rows

from renderers.compromise_check import _count, _place

_SHOWN = 20
_SHOWN_FILES = 3
_KINDS = {
    "private-key": "private key",
    "provider-token": "token in the format of a known provider",
    "connection-password": "password in a connection address",
    "password": "password",
    "api-key": "API or access key",
    "access-token": "access token",
    "secret": "secret or signing key",
}


def _shown_id(finding_id: str, link: bool) -> str:
    shown = finding_id.replace("T-", "F-", 1)
    return f"[{shown}](#{shown.lower()})" if link else shown


def location_fields(finding: dict, model: dict) -> list[str]:
    """Every location behind the finding with the kind of credential, never its value."""
    check = check_of(model)
    if check is None or not is_secret_finding(finding):
        return []
    rows = open_rows(check)
    lines = [f"- {_place(row['path'], row['line'])}: {_KINDS[row['kind']]}" for row in rows[:_SHOWN]]
    if (more := check["locations_total"] - check["reported_elsewhere"] - len(lines)) > 0:
        lines.append(f"- {_count(more, 'more location')} in the YAML result under `meta.secret_check`")
    return ["**Credentials at these locations:**\n\n" + "\n".join(lines)]


def location_text(model: dict) -> str:
    """The short location in the head of the card."""
    check = check_of(model)
    rows = open_rows(check) if check else []
    if len(rows) == 1:
        return _place(rows[0]["path"], rows[0]["line"])
    return f"Multiple locations ({check['locations_total'] - check['reported_elsewhere']})" if rows else "—"


def _result(model: dict, link: bool) -> str:
    check = check_of(model)
    finding = next((t for t in model.get("threats") or [] if is_secret_finding(t)), None)
    own = check["locations_total"] - check["reported_elsewhere"]
    parts = [f"{_count(own, 'location')} in {_shown_id(finding['id'], link)}"] if finding and own else []
    if elsewhere := check["reported_elsewhere"]:
        ids = sorted({row["finding"] for row in check["locations"] if "finding" in row})
        parts.append(f"{_count(elsewhere, 'location')} in {', '.join(_shown_id(i, link) for i in ids)}")
    return "; ".join(parts)


def summary_line(model: dict) -> str:
    """The line under the counts of the Management Summary; '' without a hit."""
    check = check_of(model)
    if check is None or not check["locations_total"]:
        return ""
    return f"**Credentials in the source:** {_result(model, link=True)}"


def completion_line(model: dict) -> str:
    """The outcome for the closing console summary; '' without a hit."""
    check = check_of(model)
    return _result(model, link=False) if check is not None and check["locations_total"] else ""


def scope_line(model: dict) -> str:
    """What was searched, what was found, left out and not read; '' for a result without the check."""
    check = check_of(model)
    if check is None:
        return ""
    found = (
        f"{_result(model, link=True)}."
        if check["locations_total"]
        else "none found. This does not show that the source is free of credentials."
    )
    text = f"**Credentials in the source:** {_count(check['files'], 'file')} searched with fixed rules: {found}"
    if left := check["left_out"]:
        text += f" Left out as likely test or placeholder values: {_count(left, 'location')}."
    if total := check["unchecked_total"]:
        names = ", ".join(_place(path) for path in check["unchecked"][:_SHOWN_FILES])
        more = f" and {total - _SHOWN_FILES} more" if total > _SHOWN_FILES else ""
        text += f" Not searched because they are no text or cannot be read: {names}{more}."
    return text
