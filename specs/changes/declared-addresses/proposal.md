---
reason: The report listed entry points only as paths. It did not say under which host names, ports or load balancers the application can be reached, although many repositories declare that.
affected_ids: [REQ-070]
compatibility: Attack steps and checks in the report show full URLs instead of paths, and the YAML result has the additional optional field meta.declared_addresses. Validators with a saved copy of the output schema need the current one. Findings, severities, scores and exports stay the same. Published ports with a default such as ${PORT:-8080} are read correctly.
verification: Cover settings and deployment files of several technologies, addresses that must not appear, and a complete run with a fake model. Compare the result for 46 public repositories by hand. Run make check-analyzer. No model run.
---

# Declared addresses and entry points

On 2027-01-02 the user asked whether assessments look for exposed URLs and host names, and approved the wording of REQ-070 and its implementation on a feature branch. A variant with host names only was offered and not chosen, because most repositories declare ports and no host name.

The user was told these risks: internal host names appear in the report, and some own addresses will be missing, because an unclear one is left out rather than showing another service as the application. There is no model cost and no contact with an address.

During the work the user asked for a placeholder when no address is known and for the real address where it is known, often a staging system. After seeing a first version with its own section and table, the user rejected a section of its own: take `--base-url` when it is given, and use the address only where it helps, in examples. The wording of REQ-070 was changed accordingly. The full list is in the YAML result only. With several addresses the examples show the placeholder, because a guess could lead a tester to production.

A search for every URL was tried first and rejected: most hits were other services or placeholders. The rules therefore start from names that mean the application's own address. Of the 46 repositories compared, 5 name an address and 29 declare an address or an entry point.

Not covered: addresses only a README names, addresses derived from the name of a hosted app, host names built from variables, Helm templates, and further Terraform resources.
