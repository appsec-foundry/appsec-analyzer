---
reason: The route inventory read GraphQL operations only from schema files. In two GraphQL training applications whose schema is written in JavaScript and Python code it held no operation, so checks that work route by route did not run there, and in a saved assessment of one of them 1 of 15 findings named a request.
affected_ids: [REQ-061, REQ-003]
compatibility: Assessments and scores of applications with a GraphQL API can change and are only partly comparable with earlier runs. The route inventory has the additional optional field graphql and names the handler of GraphQL operations; validators with a saved copy of its schema need the current one. Express routes behind a guard named like validateToken now count as behind a sign-in check, which moves them from the sign-in question to the permission question. Other results stay the same.
verification: Cover each way to write a schema, the resolver and endpoint lookup, open endpoints, gaps and client code. Compare the inventory before and after on the two training applications and the repositories of this project. Run make check-specs and the tests of the changed modules. No model run.
---

# Find GraphQL operations in program code

On 2026-12-31 the user asked whether the tests for APIs and GraphQL can be improved without getting in the way of the work on REQ-060, and approved the text of REQ-061 and its implementation. A run with a model was not approved.

The user was told this risk: more places to check mean more model calls and more source sent to the model for applications with a GraphQL API, within the budget. The additional cost was not measured. How many more findings name a request shows only in a run with a model.

In DVWS-Node the inventory went from 0 to 8 operations, in Damn Vulnerable GraphQL Application from 0 to 20, each with its handler, arguments and endpoint. In DVWS-Node, routes suspected to lack a sign-in check fell from 32 to 9, because the guard `validateToken` is recognized. In the fixtures and the other repositories compared, the inventory stayed the same. The readers for GraphQLSchema objects, NestJS, TypeGraphQL, Strawberry and Ariadne were checked only with the small examples in the tests, not with a real application.

Not covered: questions about limits on batched or deeply nested queries, which belong to the test case catalog and follow after REQ-060; field resolvers below an operation; and the prefix of Express routers that are passed to a function.
