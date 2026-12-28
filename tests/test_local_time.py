"""The report shows the local time of the system with its zone; stored times stay UTC."""

from __future__ import annotations

import time

import pytest
from shared._local_time import local_time


@pytest.mark.parametrize(
    "zone, stamp, shown",
    [
        ("CET-1CEST,M3.5.0,M10.5.0/3", "2026-07-01T22:30:00.5+00:00", "2026-07-02 00:30 CEST"),
        ("EST5EDT,M3.2.0,M11.1.0", "2026-12-25T03:00:00Z", "2026-12-24 22:00 EST"),
        ("<+0530>-5:30", "2026-12-25T06:29:53Z", "2026-12-25 11:59 UTC+05:30"),  # a zone without a name
        ("UTC", "2026-12-25T06:29:53Z", "2026-12-25 06:29 UTC"),
    ],
)
def test_a_time_is_shown_in_the_systems_zone(berlin_time, monkeypatch, zone, stamp, shown):
    monkeypatch.setenv("TZ", zone)
    time.tzset()
    assert local_time(stamp) == shown


@pytest.mark.parametrize("value", [None, "", "unknown", "2026-12-25", "2026-12-25T06:29:53", "2026-13-45T06:29:53Z"])
def test_anything_but_a_time_with_its_zone_is_not_converted(value):
    assert local_time(value) is None
