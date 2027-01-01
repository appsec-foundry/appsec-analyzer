"""Reports show the local time of the system with its zone; stored times stay UTC."""

from __future__ import annotations

import pytest

from appsec_verifier.local_time import local_time
from appsec_verifier.verify.report import _when

BERLIN = "CET-1CEST,M3.5.0,M10.5.0/3"


@pytest.mark.parametrize("zone, stamp, shown", [
    (BERLIN, "2026-12-25T06:29:53Z", "2026-12-25 07:29 CET"),
    (BERLIN, "2026-07-01T22:30:00.5+00:00", "2026-07-02 00:30 CEST"),     # summer time, and the next day
    ("EST5EDT,M3.2.0,M11.1.0", "2026-12-25T03:00:00Z", "2026-12-24 22:00 EST"),
    ("<+0530>-5:30", "2026-12-25T06:29:53Z", "2026-12-25 11:59 UTC+05:30"),      # a zone without a name
    ("UTC", "2026-12-25T06:29:53Z", "2026-12-25 06:29 UTC"),
])
def test_a_report_time_is_the_systems_local_time_with_its_zone(time_zone, zone, stamp, shown):
    time_zone(zone)
    assert local_time(stamp) == shown == _when(stamp)


@pytest.mark.parametrize("value", [None, "", "unknown", "2026-12-25", "2026-12-25T06:29:53", "2026-13-45T06:29:53Z"])
def test_anything_but_a_time_with_its_zone_is_not_converted(value):
    assert local_time(value) is None
    assert _when(value) == (value or "")
