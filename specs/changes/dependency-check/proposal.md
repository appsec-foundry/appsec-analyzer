---
reason: Analyzer said nothing about dependencies with published vulnerabilities or reported malware, and pointed users to other tools. The user wants this as an optional step that adds a few general findings instead of one per CVE, and a software bill of materials.
affected_ids: [REQ-057, FE-5]
compatibility: Nothing changes without --sca. With it, a run downloads OSV-Scanner and its database, can contain up to two more findings and fixes with the new source value dependency-check, and writes sbom.cdx.json. A finding for malicious code makes the overall verdict critical. Totals and SARIF change accordingly. The check makes no model calls and sends no package data. Saved reports stay valid.
verification: Cover the two findings, the packages that do not count, the scanner's download, isolation and offline use, unchecked files, the verdict, the SBOM and a failed check with a fake scanner, and a full offline controller run. Run make check-specs and the offline Analyzer gate, then one assessment of a real application with --sca.
---

# Check dependencies with a local scanner

On 2026-12-24 the user ordered the implementation on a feature branch, with at most two general findings ("Abhängigkeiten mit bekannten Schwachstellen" and "Schadcode in Abhängigkeiten"), no CVE in a title, the most important packages with their target version and a number for the rest. The user then approved the CycloneDX file `sbom.cdx.json` among the results, and that the report says when a missing lockfile makes it incomplete.

Status of the wording: the user has seen the text of REQ-057 without its sentence on the bill of materials. The approval of the full text and of the changed FE-5 is open and needed before a merge.

FE-5 excluded network CVE scanners. The change allows exactly one, on request, and keeps the default passive: no package manager runs, and the database is compared on the user's machine.

Decided here: OSV-Scanner (Apache-2.0), because one program covers the common lockfiles, its database holds reported malware too, and it works offline with a saved database. Alternatives were Trivy and Grype, which report no malware from this source, and `npm audit`, which covers one ecosystem and sends the package list.

Risks: reports of malware can be wrong, so the finding asks for a check first and has medium reliability. The npm database is a download of more than 200 MB. Without lockfiles nothing can be compared; the report names those files.
