"""Times as reports and screenshots show them: local time of this system with its zone. Stored times stay UTC."""

from __future__ import annotations

import re
from datetime import datetime

_STAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:\d{2})")


def local_time(value: object, *, seconds: bool = False) -> str | None:
    """``2026-12-25T06:29:53Z`` as ``2026-12-25 07:29 CET``; ``None`` for anything but an ISO time with its zone."""
    text = str(value or "")
    if not _STAMP.fullmatch(text):
        return None
    try:
        moment = datetime.fromisoformat(text).astimezone()
    except (ValueError, OverflowError, OSError):
        return None
    # Windows gives a long, translated name and some zones only a number; the offset is clear in both cases.
    name = moment.tzname() or ""
    if not re.fullmatch(r"[A-Z]{2,5}", name):
        offset = moment.strftime("%z")
        name = f"UTC{offset[:3]}:{offset[3:5]}"
    return f"{moment:{'%Y-%m-%d %H:%M:%S' if seconds else '%Y-%m-%d %H:%M'}} {name}"
