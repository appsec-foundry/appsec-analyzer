---
reason: Most findings cite lines inside a handler and name no route, so a reader and the AppSec Verifier cannot tell which request reaches them. In a live test of an ASP.NET application the Verifier rejected the requests of eight findings for this reason. The ASP.NET reader also listed only the first of several actions with one name.
affected_ids: [REQ-064]
compatibility: More findings carry route_ids, and the report names their entry point. The fields and schemas stay the same, as do findings, ratings and counts. Saved assessments are not changed. ASP.NET Core applications can list more entry points, which can add model calls.
verification: Cover evidence and data flow in handlers of Express, Flask and ASP.NET, and the refused cases, such as a registration line, a constant value, shared code and a route that is not published. Compare with the routes the analysis named in saved assessments. No model run.
---

# Name the entry point of a finding from its code

On 2027-01-01 the user approved the added sentence of REQ-064 and its implementation, without a model run. The user was told that more findings become testable, which can lengthen live tests.

Replayed on seven saved assessments, without a model: of 80 testable findings without a route, 49 get one. Among 86 findings whose route the analysis had named, the result agreed for 84. One of the other two differs only in a leading slash, the other cites a line in a handler that the analysis did not name.

The assignment runs after duplicates are merged. The merge uses route references to tell findings apart, so an earlier assignment could have changed which findings are joined.
