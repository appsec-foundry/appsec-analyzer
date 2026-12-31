---
reason: The route inventory read only part of the entry points of common frameworks. It held no controller of ASP.NET Core, no view set of Django REST Framework, no Next.js route and no Kotlin controller of Spring, and NestJS routes lacked the path and the guards of their class. The authorization questions therefore did not run there or started from wrong facts.
affected_ids: [REQ-064, REQ-003, REQ-036]
compatibility: Assessments and scores of applications with these frameworks can change and are only partly comparable with earlier runs. The route inventory has the additional frameworks nextjs and aspnet-mvc; validators with a saved copy of its schema need the current one. Django paths start with a slash. NestJS and Fastify paths include their prefixes. The technology overview counts C#, ASP.NET Core and Next.js as covered when routes were found. Routes of other frameworks stay the same.
verification: Cover each form, central checks and their exceptions, unclear guards, gaps and hostile input. Compare the inventory before and after on public packages and applications. Run make check-specs and the tests of the changed modules. No model run.
---

# Read routes that a class, a file name or the framework declares

On 2026-12-31 the user asked to improve the authorization checks, also for TypeScript, Node.js, Spring and Spring Boot, and approved the text of REQ-064 and its implementation. hapi and tRPC were left out on purpose. A run with a model was not approved.

The user was told these risks: more places to check mean more model calls, whose cost was not measured; findings and scores of such applications can change; and false reports about a missing sign-in should become fewer with NestJS.

Compared with the previous version on public code, without a model: pretix went from 3 to 1423 Django routes, 903 of them with a sign-in signal, label-studio from 174 to 290 (0 to 246 with a signal), wagtail from 204 to 267 (0 to 160), and two Next.js starters from 0 to 8 and 28. The Spring packages compared kept their number of routes. The fixed authorization check reported nothing additional in these projects. Whether the authorization questions find more shows only in a run with a model.

Four large projects (moto, weblate, homeassistant, litellm) exceed the time limit of the comparison before and after this change, in readers this change does not touch.
