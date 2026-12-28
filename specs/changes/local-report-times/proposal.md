---
reason: The assessment report named its own time in the local time zone but the check times of the deployment and platform in UTC, so one report mixed two zones.
affected_ids: [REQ-038, REQ-053]
compatibility: Check times in the report appear in the time zone of the system that writes it, with the zone named. Stored results, JSON and YAML output, and the output of the check commands keep UTC.
verification: Offline tests cover winter and summer time, a zone west of UTC, a zone without a name, and values that are no time.
---

# Show report times in the local time zone

## Decision

On 2026-12-25 the user asked that reports use the time and time zone of the system they are created on. The acceptance rule for the deployment check asked for the UTC check time; it now asks for the check time with its time zone.
