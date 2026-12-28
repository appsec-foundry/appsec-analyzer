---
reason: Frontend cross-site scripting findings stayed open because the second review round did not receive the server code behind a page, and it skipped findings that had both a gap and a named need.
affected_ids: [REQ-056]
compatibility: Standard and thorough assessments review a few more injection findings a second time and send more source of the same repository up front, within the existing byte limit and budget. Commands, saved results and the result format stay the same. Review jobs of an unfinished run are not reused because their request changes.
verification: Offline tests cover the link in both directions, two client styles, the source boundary and the changed selection. The preload was compared before and after on the Juice Shop source at commit 2ce4a9b3 without a model. The effect on results and cost has not been measured; a run needs the user's request and a cost limit.
---

# Link pages to their server code in the second review round

Changes the acceptance rules of REQ-056. The outcome in requirements.md stays as it is.

## Cause

In the Juice Shop runs 20261223-182408 and 20261223-191950 (commit e6a6d137), 15 frontend and stored cross-site scripting findings stayed open, most of them because server code was not read.

- The preload followed names in the question, imports and templates. No import leads from a page to its server route. A question such as "the registration validation was not read" brought only frontend files. The model was allowed to read the server files but did not do so reliably.
- A finding with a gap in its attack path was skipped if the review also named something the attacker needs first. For stored cross-site scripting that need was sometimes only that an administrator opens the page.

## Decisions

The user approved both parts on 2026-12-24.

- **Follow the request, not the name of the application.** The client requests and the route inventory, which already produce the data flows, connect a page to its route, model and sanitizer, and server code to the page that renders its value.
- **Only injection findings.** Other findings with a need and a gap, such as a stolen token or a compromised registry, stay skipped, because more source rarely changes them.
- **Same limits on source.** The byte limit of the added source is unchanged. Up to 24 instead of 16 windows may use it, and overlapping windows are sent once.
- **Attacks on oneself stay a weakness only.** The rule that an effect must reach beyond the attacker's own account is unchanged.

## Limits

The link needs a recognized HTTP request and route in the same repository. It does not follow a value that reaches the page in a token or a WebSocket message.

## Cost

The estimate is USD 0.50 to 1.50 more for a standard run of about USD 24, extrapolated from average call costs.
