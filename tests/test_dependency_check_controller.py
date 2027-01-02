"""REQ-057: the dependency check reaches the report as at most two findings and no model role."""

import json
import re

import pytest
import yaml

from appsec_analyzer.dependency_check import scanner
from tests.test_controller_fixture import _seed
from tests.test_dependency_check import advisory, package, report
from tests.test_https_check_controller import Recording
from tests.test_multi_repo_assessment import _assess

LOCKFILE = '{\n "lockfileVersion": 3,\n "packages": {\n  "node_modules/marklib0": {"version": "1.0.0"}\n }\n}\n'


def _seed_with_lockfile(roots):
    _seed(roots)
    (roots[0] / "package-lock.json").write_text(LOCKFILE)


def _run(tmp_path, monkeypatch, malware, extra=()):
    monkeypatch.setenv("APPSEC_SINGLE_REPO_CONTROLLER", "1")
    rows = [
        package(advisory(f"GHSA-{n}", name=f"marklib{n}", published="2024-03-01T00:00:00Z"), name=f"marklib{n}")
        for n in range(5)
    ]
    if malware:
        rows.append(package({"id": "MAL-2026-1"}, name="markbad"))
    monkeypatch.setattr(scanner, "scan", lambda files: (report(*rows), "2026-12-24T00:00:00Z", True))
    host = Recording()
    options = ("--no-pdf", "--sarif", "--sca", *extra)
    outcome, _, out = _assess(tmp_path, monkeypatch, ("shop",), options, seed=_seed_with_lockfile, host=host)
    assert outcome["status"] == "complete"
    prompts = [prompt for group in host.prompts.values() for prompt in group]
    assert prompts and not any("GHSA-" in p or "markbad" in p or "marklib4" in p for p in prompts)
    return yaml.safe_load((out / "appsec-assessment.yaml").read_text()), out


def _section(text, heading):
    """The section with this heading, up to the next heading of its level or above."""
    rest = text[text.index(f"\n{heading}\n") + 1 :]
    return re.split(r"\n##{1,2} ", rest, maxsplit=1)[0]


def _card(text, finding):
    start = text.index(f"#### F-{finding['id'].removeprefix('T-')} ·")
    return text[start : text.find("\n#### ", start + 5)]


def test_many_packages_become_one_finding_each_for_updates_and_malware(tmp_path, monkeypatch):
    model, out = _run(tmp_path, monkeypatch, malware=True)
    malware, outdated = [t for t in model["threats"] if t["source"] == "dependency-check"]
    assert (malware["cwe"], malware["risk"], malware["title"]) == (
        "CWE-506",
        "Critical",
        "Malicious code in dependencies",
    )
    assert (outdated["cwe"], outdated["risk"]) == ("CWE-1395", "High")
    assert outdated["evidence"][0]["file"] == "package-lock.json"
    assert {malware["id"], outdated["id"]} <= {row["threat_id"] for row in model["critical_findings"]}
    text = (out / "appsec-assessment.md").read_text()
    card = _card(text, outdated)
    assert (
        "`marklib0` 1.0.0, update to 2.0.0 or later: High · public since March 2024" in card
        and "2 more packages" in card
    )
    # Each named package shows only its most severe advisory.
    assert "marklib3" not in card and card.count("osv.dev/vulnerability/GHSA-") == 3 and "CVE-" not in card
    assert "MAL-2026-1" in _card(text, malware) and "can be wrong" in _card(text, malware)
    # Old updates and missing practices are named once, with a remedy; lockfile lines are not shown.
    assert "5 of 5 vulnerable packages have a vulnerability that has been public for more than a year" in card
    assert "no dependency scan (SCA) in the pipeline and no Dependabot or Renovate; both may run outside it" in card
    assert "Add a dependency scan (SCA)" in card and "Turn on Dependabot or Renovate" in card
    assert "lockfileVersion" not in card and "lockfileVersion" not in _card(text, malware)
    summary = text[text.index("### Verdict") : text.index("### Dependencies (SCA)")]
    assert "**Dependencies (SCA):** 1 package reported as malicious, check first" in summary
    section = _section(text, "### Dependencies (SCA)")
    assert "1 package reported as malicious" in section and "5 packages to update" in section
    # Malware leads the verdict, which was written before the finding existed.
    assert model["verdict"]["severity"] == "red"
    assert malware["id"].replace("T-", "F-") in json.dumps(model["verdict"]["bullets"][0]) or malware[
        "id"
    ] in json.dumps(model["verdict"]["bullets"][0])
    assert "needs checking first" in model["verdict"]["opening"]
    assert "**Component:** Dependencies" in card and "Check the reported packages" in _card(text, malware)
    # Top Threats opens the chapter; the walkthroughs follow it.
    posture = _section(text, "### Security Posture & Top Threats")
    walkthroughs = text[text.index("\n## 3. ") : text.index("\n## 4. ")]
    assert posture in walkthroughs
    assert "Malicious code" not in walkthroughs.replace(posture, "")  # Versions were compared; no attack was traced.
    controls = text[text.index("### 6.11 Operations") : text.index("### 6.12 ")]
    assert "Malicious code in dependencies" in controls and "- None." not in controls
    # REQ-057: old packages are no attack on the build and leave that threat; reported malware is one.
    # REQ-012: a High finding of no type of threat is named once, below the table.
    outside = re.search(r"^\*\*Critical and High findings outside these types:\*\* .*$", posture, re.MULTILINE).group()
    overview = posture.replace(outside, "")
    malware_link, outdated_link = (f"#{t['id'].lower().replace('t-', 'f-')}" for t in (malware, outdated))
    assert malware_link in overview and malware_link not in outside
    assert outdated_link in outside and outdated_link not in overview
    from renderers.summarize_threat_model import completion_rows

    f_malware, f_outdated = (t["id"].replace("T-", "F-") for t in (malware, outdated))
    rows = completion_rows(out)
    assert dict(rows)["Dependencies"] == (
        f"1 package reported as malicious, check first ({f_malware}) · 5 packages with known vulnerabilities to update ({f_outdated})"
    )
    assert f_malware in dict(rows)["Key concerns"]
    scope = text[text.index("### Scope") : text.index("## 2.")]
    assert (
        "**Dependencies:** 6 package versions compared with the OSV database as of 2026-12-24: 1 package reported"
        in scope
    )
    bom = json.loads((out / "sbom.cdx.json").read_text())
    assert len(bom["components"]) == 6
    assert "sbom.cdx.json" in (out / "README.md").read_text()
    sarif = json.loads((out / "appsec-assessment.sarif.json").read_text())
    places = [r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in sarif["runs"][0]["results"]]
    assert places.count("package-lock.json") >= 1


def test_updates_alone_leave_the_verdict_to_the_other_findings(tmp_path, monkeypatch):
    model, out = _run(tmp_path, monkeypatch, malware=False, extra=("--html", "--slug", "nightly"))
    (finding,) = [t for t in model["threats"] if t["source"] == "dependency-check"]
    assert finding["title"] == "Dependencies with known vulnerabilities"
    assert finding["id"].replace("T-", "F-") not in json.dumps(model["verdict"])
    assert "**Dependencies (SCA):** no reported malware · 5 packages" in (out / "appsec-assessment.md").read_text()
    # The slug copies name the SBOM copy, and the reading guide describes both.
    assert (out / "sbom-nightly.cdx.json").read_bytes() == (out / "sbom.cdx.json").read_bytes()
    assert "`sbom-nightly.cdx.json`" in (out / "appsec-assessment-nightly.md").read_text()
    assert "sbom-nightly.cdx.json" in (out / "README.md").read_text()
    assert "sbom.cdx.json" in (out / "appsec-assessment.html").read_text()


@pytest.mark.parametrize("quiet", [False, True])
def test_a_failed_check_warns_and_publishes(tmp_path, monkeypatch, capsys, quiet):
    def fail(files):
        raise scanner.ScanError("OSV-Scanner could not be downloaded from github.com")

    monkeypatch.setenv("APPSEC_SINGLE_REPO_CONTROLLER", "1")
    monkeypatch.setattr(scanner, "scan", fail)
    options = ["--no-pdf", "--sca", *(["--quiet"] if quiet else [])]
    outcome, _, out = _assess(tmp_path, monkeypatch, ("shop",), options, seed=_seed_with_lockfile, host=Recording())
    assert outcome["status"] == "complete"
    assert any("could not be downloaded" in text for text in outcome["warnings"])
    assert ("could not be downloaded" in capsys.readouterr().err) is quiet
    assert not (out / "sbom.cdx.json").exists()
    from renderers.summarize_threat_model import completion_rows

    assert dict(completion_rows(out))["Dependencies"].startswith("not checked: OSV-Scanner could not")
    text = (out / "appsec-assessment.md").read_text()
    assert "**Dependencies:** not checked, because OSV-Scanner could not be downloaded" in text
    section = _section(text, "### Dependencies (SCA)")
    assert "Not checked" in section and "OSV-Scanner could not be downloaded" in section
