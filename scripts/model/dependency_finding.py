"""The at most two findings an assessment derives from its dependency check (REQ-057).

They are added after all model work from the saved check result, so no model role sees them and no finding
exists per package or vulnerability. `meta.dependency_check` keeps the packages behind them.
"""

from __future__ import annotations

import json
import re
from datetime import date
from pathlib import Path

from model.deployment_finding import _next_id

SOURCE = "dependency-check"
COMPONENT = "dependencies"
COMPONENT_NAME = "Dependencies"
MALWARE_CWE, OUTDATED_CWE = "CWE-506", "CWE-1395"
MALWARE_TITLE = "Malicious code in dependencies"
OUTDATED_TITLE = "Dependencies with known vulnerabilities"
SHOWN = 3
LATE_DAYS = 365
SCANNING, UPDATES = "Automated SCA scanning", "Automated dependency updates"
_MAX_EVIDENCE = 10


def is_dependency_finding(finding: object) -> bool:
    return isinstance(finding, dict) and finding.get("source") == SOURCE


def is_malware_finding(finding: object) -> bool:
    return is_dependency_finding(finding) and finding.get("cwe") == MALWARE_CWE


def check_of(model: dict) -> dict | None:
    check = ((model or {}).get("meta") or {}).get("dependency_check")
    return check if isinstance(check, dict) else None


def by_package(rows: list[dict]) -> list[list[dict]]:
    """The affected versions grouped by package, in the order of the check: most severe first."""
    grouped: dict[tuple, list[dict]] = {}
    for row in rows:
        grouped.setdefault((row["ecosystem"], row["name"]), []).append(row)
    return list(grouped.values())


def overdue(check: dict) -> tuple[int, str]:
    """How many packages have a counted vulnerability that was public for over a year, and the earliest day."""
    checked = date.fromisoformat(check["checked_at"][:10])
    first = [
        min((r["public_since"] for r in rows if r.get("public_since")), default="")
        for rows in by_package(check["outdated"])
    ]
    late = [day for day in first if day and (checked - date.fromisoformat(day)).days > LATE_DAYS]
    return len(late), min(late, default="")


def practice(model: dict, title: str) -> bool | None:
    """Whether the repository shows this practice of section 6.11; None when the assessment did not rate it."""
    for control in model.get("security_controls") or []:
        for row in control.get("subcontrols") or []:
            if row.get("title") == title:
                return row.get("status") != "not_evidenced" and row.get("effectiveness") not in (None, "Missing")
    return None


def _replacement(check: dict) -> list[str]:
    """The step for packages that get no more updates; a version update alone does not solve that."""
    if not check.get("unsupported"):
        return []
    return [
        "Move packages that are out of support to a supported release line, and replace those their maintainers "
        "deprecated. New vulnerabilities in them may get no fix."
    ]


def _prevention(model: dict) -> list[str]:
    """What keeps dependencies current, worded for what the repository already has."""
    scan = (
        "Let the dependency scan (SCA) of the pipeline fail the build on High and Critical vulnerabilities with an "
        "available update."
        if practice(model, SCANNING)
        else "Add a dependency scan (SCA) to the CI pipeline, for example OSV-Scanner or Trivy, and let it fail the "
        "build on High and Critical vulnerabilities with an available update."
    )
    updates = (
        "Merge the pull requests of the update tool regularly"
        if practice(model, UPDATES)
        else "Turn on Dependabot or Renovate, so that updates arrive as pull requests"
    )
    return [
        scan,
        f"{updates}, and set a deadline for security updates, for example 7 days for Critical and 30 for High.",
    ]


def _packages(number: int) -> str:
    return f"{number} package{'' if number == 1 else 's'}"


def remove(model: dict) -> None:
    """Take out the findings of an earlier pass, so that a repeated step adds them once."""
    model["threats"] = [t for t in model.get("threats") or [] if not is_dependency_finding(t)]
    model["mitigations"] = [m for m in model.get("mitigations") or [] if m.get("auto_source") != SOURCE]


def _evidence(rows: list[dict]) -> list[dict]:
    places = {(r["evidence"]["file"], r["evidence"]["line"]): r["evidence"] for r in rows if r.get("evidence")}
    return [{"file": place["file"], "line": place["line"]} for place in list(places.values())[:_MAX_EVIDENCE]]


def _add(model: dict, rows: list[dict], finding: dict, fix: dict, rating: str) -> str:
    threat_id, fix_id = _next_id(model, "T"), _next_id(model, "M")
    model["threats"].append(
        {
            "id": threat_id,
            "component": COMPONENT,
            "component_name": COMPONENT_NAME,
            "source": SOURCE,
            "stride": "Tampering",
            **finding,
            "likelihood": rating,
            "impact": rating,
            "risk": rating,
            "effective_severity": rating,
            "evidence": _evidence(rows),
            "mitigation_ids": [fix_id],
        }
    )
    model["mitigations"].append(
        {
            "id": fix_id,
            "kind": "fix",
            "severity": rating,
            "threat_ids": [threat_id],
            "auto_emitted": True,
            "auto_source": SOURCE,
            **fix,
        }
    )
    return threat_id


def add(model: dict) -> list[str]:
    """Add the findings for `meta.dependency_check`; return their IDs, malware first."""
    remove(model)
    check = check_of(model)
    if check is None or check.get("outcome") != "completed":
        return []
    added = []
    if malicious := check.get("malicious"):
        number = _packages(len(by_package(malicious)))
        added.append(
            _add(
                model,
                malicious,
                {
                    "cwe": MALWARE_CWE,
                    "title": MALWARE_TITLE,
                    "scenario": f"A public database reports versions of {number} in this source as malicious. Code of "
                    "such a version can run during installation, on developer machines and build servers too, and in "
                    "the application. Such reports can be wrong, and a private package can share its name with a "
                    "reported one, so check each report first.",
                    "impact_description": "Malicious code can steal credentials and take over build systems and the "
                    "application.",
                },
                {
                    "title": "Check the reported packages and remove malicious versions",
                    "priority": "P1",
                    "effort": "Medium",
                    "steps": [
                        "Read the report of each package and confirm that you use the reported version from the public "
                        "registry.",
                        "If a report applies, move to a clean version and rebuild the lockfile.",
                        "Treat every machine that installed the version as compromised: rotate the credentials it "
                        "could read and check its activity.",
                        "To prevent this, let the CI pipeline check dependencies for reported malware before it "
                        "installs them, and adopt releases only after a few days, for example with `cooldown` in "
                        "Dependabot or `minimumReleaseAge` in Renovate.",
                    ],
                    "verification": "Run the assessment with --sca again and confirm that it reports no malicious "
                    "package version.",
                },
                "Critical",
            )
        )
    if outdated := check.get("outdated"):
        packages = by_package(outdated)
        rating = "High"
        verb = "has a known vulnerability" if len(packages) == 1 else "have known vulnerabilities"
        added.append(
            _add(
                model,
                outdated,
                {
                    "cwe": OUTDATED_CWE,
                    "title": OUTDATED_TITLE,
                    "scenario": f"{_packages(len(packages))} used in production {verb} rated High or Critical, and an "
                    "update is available. An attacker can look up how to use them.",
                    "impact_description": "The impact depends on the vulnerability, up to running code or reading data of the "
                    "application.",
                },
                {
                    "title": "Update dependencies with known vulnerabilities",
                    "priority": "P2",
                    "effort": "Medium",
                    "steps": [
                        "Update the packages the finding names first, then the others. If another package brings one "
                        "in, update that package or override the version.",
                        *_replacement(check),
                        *_prevention(model),
                    ],
                    "verification": "Run the assessment with --sca again and confirm that the finding is gone.",
                },
                rating,
            )
        )
    return added


def raise_verdict(model: dict, fragments: Path) -> bool:
    """Let a malware finding lead the authored verdict; False when the verdict has to be generated anew.

    The verdict was written before the finding joined the model, so the finding becomes its first concern.
    """
    finding = next((t for t in model.get("threats") or [] if is_malware_finding(t)), None)
    if finding is None:
        return True
    path = fragments / "ms-verdict.json"
    try:
        verdict = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    # An opening that names no concern cannot stand above a critical one; eight concerns are the limit.
    if verdict.get("severity") not in ("yellow", "red") or len(verdict.get("bullets") or []) >= 8:
        return False
    from shared._atomic_io import atomic_write_text

    concern = {
        "title": MALWARE_TITLE,
        "body": "Third-party code reported as malicious can take over build systems and the application.",
        "refs": [finding["id"].replace("T-", "F-", 1)],
    }
    opening = f"A dependency is reported as malicious and needs checking first. {verdict['opening']}"
    verdict = {**verdict, "severity": "red", "bullets": [concern, *verdict["bullets"]]}
    if len(opening) <= 450:  # The limit of the verdict schema.
        verdict["opening"] = opening
    atomic_write_text(path, json.dumps(verdict, indent=2, ensure_ascii=False) + "\n")
    return True


def link_in_architecture(model: dict, fragments: Path) -> None:
    """Name the findings under the dependency control of section 6.11, whose text was written before they existed."""
    path = fragments / "security-architecture.md"
    try:
        text = path.read_text(encoding="utf-8")
    except OSError:
        return
    section = re.search(r"^### 6\.11 .*?(?=^### |\Z)", text, re.MULTILINE | re.DOTALL)
    control = section and re.search(
        r"^#### [^\n]*dependenc.*?^\*\*Relevant findings\*\*\n\n", section[0], re.MULTILINE | re.DOTALL | re.IGNORECASE
    )
    links = [
        f"- [{(visible := t['id'].replace('T-', 'F-', 1))}](#{visible.lower()}) — {t['title']}\n"
        for t in model.get("threats") or []
        if is_dependency_finding(t)
    ]
    if not control or not links or links[0] in section[0]:
        return
    at = section.start() + control.end()
    from shared._atomic_io import atomic_write_text

    atomic_write_text(path, text[:at] + "".join(links) + re.sub(r"\A- None[^\n]*\n", "", text[at:]))
