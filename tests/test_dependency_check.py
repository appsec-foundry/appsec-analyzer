"""REQ-057: which dependency files are checked, what the scanner may see, and how matches become two findings."""

import hashlib
import io
import json
import subprocess
from pathlib import Path

import pytest

from appsec_analyzer.dependency_check import evaluate, phase, scanner


def advisory(key, *, name="lib", severity="HIGH", events=({"introduced": "0"}, {"fixed": "2.0.0"}), **extra):
    return {
        "id": key,
        "database_specific": {"severity": severity, "cwe_ids": ["CWE-79"]},
        "affected": [{"package": {"name": name}, "ranges": [{"type": "SEMVER", "events": list(events)}]}],
        **extra,
    }


def package(*advisories, name="lib", version="1.0.0", score="", groups=None, ecosystem="npm"):
    row = {
        "package": {
            "name": name,
            "version": version,
            "ecosystem": ecosystem,
            "purl": f"pkg:npm/{name}@{version}?source=PUBLIC_REGISTRY",
        },
        "vulnerabilities": list(advisories),
        "groups": [{"ids": [a["id"]], "max_severity": score} for a in advisories],
    }
    return {**row, "dependency_groups": groups} if groups else row


def report(*packages, path="package-lock.json"):
    return {"results": [{"path": path, "packages": list(packages)}]}


def test_only_production_packages_with_a_serious_vulnerability_and_an_update_count():
    found = evaluate.evaluate(
        report(
            package(advisory("GHSA-aaaa"), name="lib"),
            package(advisory("GHSA-bbbb", name="dev"), name="dev", groups=["dev"]),
            package(advisory("GHSA-cccc", name="low", severity="MODERATE"), name="low"),
            package(advisory("GHSA-dddd", name="stuck", events=({"introduced": "0"},)), name="stuck"),
            package(advisory("GHSA-eeee", name="gone", withdrawn="2026-01-01T00:00:00Z"), name="gone"),
        )
    )
    assert [(p["name"], p["severity"], p["fixed_version"], p["cwes"]) for p in found["outdated"]] == [
        ("lib", "High", "2.0.0", ["CWE-79"])
    ]
    assert found["counts"] == {
        "vulnerabilities": 4,
        "development": 1,
        "below_high": 1,
        "without_update": 1,
        "malicious": 0,
        "outdated": 1,
    }


def test_a_score_wins_over_the_label_and_the_target_fixes_every_counted_vulnerability():
    rows = [
        package(
            advisory("GHSA-aaaa", events=({"introduced": "0"}, {"fixed": "1.10.0"})),
            advisory("GHSA-bbbb", events=({"introduced": "0"}, {"fixed": "1.9.0"})),
            score="9.8",
        )
    ]
    (found,) = evaluate.evaluate(report(*rows))["outdated"]
    assert (found["severity"], found["fixed_version"], found["vulnerabilities"]) == ("Critical", "1.10.0", 2)


def test_the_update_stays_on_the_release_line_the_used_version_belongs_to():
    events = ({"introduced": "0"}, {"fixed": "1.4.2"}, {"introduced": "2.0.0"}, {"fixed": "2.3.1"})
    versions = {
        used: evaluate.evaluate(report(package(advisory("GHSA-aaaa", events=events), version=used)))["outdated"]
        for used in ("1.4.0", "2.1.0", "2.3.1-rc1")
    }
    assert {used: rows[0]["fixed_version"] for used, rows in versions.items()} == {
        "1.4.0": "1.4.2",
        "2.1.0": "2.3.1",
        "2.3.1-rc1": "2.3.1",
    }


def test_malware_counts_in_development_dependencies_and_withdrawn_reports_do_not():
    found = evaluate.evaluate(
        report(
            package({"id": "MAL-2026-1"}, name="bad", groups=["dev"]),
            package({"id": "MAL-2026-2", "withdrawn": "2026-05-26T00:00:00Z"}, name="cleared"),
        )
    )
    assert [(p["name"], p["reports"]) for p in found["malicious"]] == [("bad", ["MAL-2026-1"])]
    assert not found["outdated"]


def test_a_range_in_a_requirements_file_is_no_installed_version():
    text = b"# note\nflask\nrequests>=2.0\ndjango[argon2]==2.2 ; python_version > '3'\n-r other.txt\npinned==1.0 --hash=sha256:aa\n"
    prepared, loose = evaluate.scan_input({"svc/requirements-prod.txt": text, "package-lock.json": b"{}"})
    assert prepared == {
        "svc/requirements-prod.txt.pins/requirements.txt": b"django==2.2\npinned==1.0\n",
        "package-lock.json": b"{}",
    }
    assert loose == {"svc/requirements-prod.txt": 2}
    assert evaluate.source_path("svc/requirements-prod.txt.pins/requirements.txt") == "svc/requirements-prod.txt"


@pytest.mark.parametrize(
    "path, checked",
    [
        ("package-lock.json", True),
        ("requirements.lock", True),
        ("app/gradle/verification-metadata.xml", True),
        ("verification-metadata.xml", False),
        ("package.json", False),
        ("tests/fixtures/app/package-lock.json", False),
        ("node_modules/x/package-lock.json", False),
    ],
)
def test_lockfiles_of_the_application_are_checked(path, checked):
    assert (evaluate.is_lockfile(path) and evaluate.shipped(path)) is checked


def test_manifests_without_a_lockfile_are_named():
    npm = b'{"dependencies": {"express": "^4"}}'
    files = {
        "package.json": npm,
        "workspace/packages/a/package.json": npm,
        "empty/package.json": b'{"devDependencies": {"mocha": "1"}}',
        "tests/app/package.json": npm,
        "api/pyproject.toml": b'[project]\ndependencies = [\n  "flask",\n]\n',
        "svc/Service.csproj": b'<PackageReference Include="X" Version="1" />',
    }
    locks = ["workspace/package-lock.json", "api/requirements.txt"]
    assert evaluate.without_lockfile(files, locks) == ["package.json", "svc/Service.csproj"]


def test_the_inventory_lists_every_package_with_its_place_and_scope():
    data = report(
        package(advisory("GHSA-aaaa"), name="lib"), package(name="tool", groups=["dev"]), path="web/package-lock.json"
    )
    bom = evaluate.bill_of_materials(data, name="shop", created="2026-12-24T00:00:00Z", tool=[], complete=False)
    assert [(c["name"], c["scope"], c["purl"]) for c in bom["components"]] == [
        ("lib", "required", "pkg:npm/lib@1.0.0"),
        ("tool", "excluded", "pkg:npm/tool@1.0.0"),
    ]
    assert bom["components"][0]["evidence"] == {"occurrences": [{"location": "web/package-lock.json"}]}
    assert [(v["id"], v["affects"]) for v in bom["vulnerabilities"]] == [("GHSA-aaaa", [{"ref": "pkg:npm/lib@1.0.0"}])]
    assert bom["compositions"][0]["aggregate"] == "incomplete"


# --- The scanner program ------------------------------------------------------------------------------


def _spec(content: bytes) -> dict:
    entry = {"file": "scanner", "sha256": hashlib.sha256(content).hexdigest()}
    return {
        "name": "Scanner",
        "version": "1",
        "url": "https://x.test/{version}/{file}",
        "files": {scanner._platform_key(): entry},
    }


def test_a_download_with_another_checksum_is_discarded_and_a_changed_program_is_replaced(tmp_path, monkeypatch):
    served = [b"evil", b"good"]
    monkeypatch.setattr(scanner, "_open", lambda url: io.BytesIO(served.pop(0)))
    spec = _spec(b"good")
    with pytest.raises(scanner.ScanError, match="checksum"):
        scanner.install(tmp_path, spec)
    assert not list(tmp_path.iterdir())
    program = scanner.install(tmp_path, spec)
    assert scanner.install(tmp_path, spec) == program and not served  # Reused without a download.
    program.write_bytes(b"changed")
    served.append(b"good")
    assert scanner.install(tmp_path, spec).read_bytes() == b"good"


def test_the_scanner_gets_only_dependency_files_no_credentials_and_our_configuration(tmp_path, monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "MARKSECRET")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.test:8080")
    monkeypatch.setattr(scanner, "install", lambda directory: Path("/scanner"))
    seen = {}

    def run(command, **options):
        source = Path(command[-1])
        seen.update(command=command, env=options["env"], files=[p.name for p in source.rglob("*") if p.is_file()])
        seen["config"] = Path(command[command.index("--config") + 1]).read_text()
        rows = [{"source": {"path": str(source / "a/yarn.lock")}, "packages": []}, {"source": {"path": "/etc/x"}}]
        Path(command[command.index("--output-file") + 1]).write_text(json.dumps({"results": rows}))
        return subprocess.CompletedProcess(command, 1)

    monkeypatch.setattr(scanner.subprocess, "run", run)
    found, _, current = scanner.scan({"a/yarn.lock": b""}, tmp_path / "cache")
    assert found == {"results": [{"path": "a/yarn.lock", "packages": []}]} and current
    assert seen["files"] == ["yarn.lock"] and seen["config"] == ""
    assert "MARKSECRET" not in str(seen["env"]) and "PATH" not in seen["env"]
    assert seen["env"]["HTTPS_PROXY"] == "http://proxy.test:8080"
    # Neither a package resolver nor a build of the checked project.
    assert {"--no-resolve", "--no-call-analysis=all", "--offline-vulnerabilities"} <= set(seen["command"])


def test_without_a_network_the_saved_database_is_used_and_named(tmp_path, monkeypatch):
    cache = tmp_path / "cache"
    (cache / "osv-scalibr/npm").mkdir(parents=True)
    (cache / "osv-scalibr/npm/all.zip").write_bytes(b"")
    monkeypatch.setattr(scanner, "install", lambda directory: Path("/scanner"))
    answers = {True: None, False: {"results": []}}
    monkeypatch.setattr(scanner, "_run", lambda *args, online: answers[online])
    found, when, current = scanner.scan({"yarn.lock": b""}, cache)
    assert found == {"results": []} and when.endswith("Z") and not current
    answers[False] = None
    with pytest.raises(scanner.ScanError, match="database"):
        scanner.scan({"yarn.lock": b""}, cache)


# --- The phase ----------------------------------------------------------------------------------------


@pytest.fixture
def admitted(tmp_path):
    from orchestrator.assessment_workspace import Namespaces
    from runtime.multi_repo_scope import admit

    def build(files):
        root = tmp_path / "shop"
        for name, text in files.items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text(text)
        for command in (
            ["init", "-q"],
            ["add", "-A"],
            ["-c", "user.name=a", "-c", "user.email=a@b", "commit", "-qm", "x"],
        ):
            subprocess.run(["git", *command], cwd=root, check=True)
        scope = admit([str(root)], str(tmp_path / "out"), minimum=1)
        return scope, Namespaces(scope)

    return build


def test_a_large_lockfile_is_scanned_and_its_finding_cites_the_manifest(admitted, tmp_path, monkeypatch):
    big = "x" * (2 * 1024 * 1024)
    scope, names = admitted({"package.json": '{"dependencies":\n {"lib": "^1"}}', "package-lock.json": big})
    seen = {}

    def scan(files):
        seen.update(files)
        return report(package(advisory("GHSA-aaaa"))), "2026-12-24T00:00:00Z", True

    monkeypatch.setattr(scanner, "scan", scan)
    said = []
    result = phase.run_phase(scope, names, tmp_path / "state", resume=False, say=lambda *row: said.append(row))
    assert list(seen) == ["package-lock.json"] and len(seen["package-lock.json"]) == len(big)
    assert result["outdated"][0]["evidence"] == {"file": "package.json", "line": 2}
    assert not result["unchecked"] and said[-1][0] == "✓"
    assert "SCA running: comparing 1 dependency file" in said[0][1]
    assert said[-1][1] == "SCA done in 0s: 1 package versions compared · 1 package to update · no malware reported"
    assert json.loads((tmp_path / "state" / phase.SBOM).read_text())["components"]
    # A resumed run keeps the finished check.
    monkeypatch.setattr(scanner, "scan", lambda files: pytest.fail("scanned again"))
    assert phase.run_phase(scope, names, tmp_path / "state", resume=True, say=lambda *row: None) == result


def test_a_failed_check_and_a_source_without_versions_say_so(admitted, tmp_path, monkeypatch):
    scope, names = admitted({"package.json": '{"dependencies": {"lib": "^1"}}'})
    result = phase.run_phase(scope, names, tmp_path / "state", resume=False, say=lambda *row: None)
    assert result["outcome"] == "not_checked"
    assert result["unchecked"] == [{"path": "package.json", "reason": "no lockfile"}]
    assert not (tmp_path / "state" / phase.SBOM).exists()

    def broken(*args):
        raise RuntimeError("MARKPATH")

    monkeypatch.setattr(phase, "check", broken)
    result = phase.run_phase(scope, names, tmp_path / "state", resume=True, say=lambda *row: None)
    assert result["outcome"] == "not_checked"  # The finished result is reused.
    result = phase.run_phase(scope, names, tmp_path / "state", resume=False, say=lambda *row: None)
    assert result["outcome"] == "failed" and "MARKPATH" not in json.dumps(result)


# --- The verdict --------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "severity, concerns, leads", [("yellow", 2, True), ("red", 7, True), ("green", 1, False), ("red", 8, False)]
)
def test_malware_leads_the_written_verdict_or_asks_for_a_generated_one(tmp_path, severity, concerns, leads):
    from model import dependency_finding

    threat = {"id": "T-009", "source": "dependency-check", "cwe": "CWE-506"}
    verdict = {"severity": severity, "opening": "Text.", "bullets": [{"refs": ["F-001"]}] * concerns, "closing": ""}
    path = tmp_path / "ms-verdict.json"
    path.write_text(json.dumps(verdict))
    assert dependency_finding.raise_verdict({"threats": [threat]}, tmp_path) is leads
    after = json.loads(path.read_text())
    if leads:
        assert (after["severity"], after["bullets"][0]["refs"]) == ("red", ["F-009"])
    else:
        assert after == verdict


def test_outdated_dependencies_count_but_do_not_raise_the_verdict():
    from shared import _finding_state

    finding = {"source": "dependency-check", "cwe": "CWE-1395", "risk": "High"}
    assert not _finding_state.raises_verdict(finding)
    assert _finding_state.raises_verdict({**finding, "cwe": "CWE-506"})


def test_the_longest_public_vulnerability_leads_within_its_rating():
    rows = [
        package(advisory("GHSA-aaaa", name="new", published="2026-11-01T00:00:00Z"), name="new", score="9.9"),
        package(advisory("GHSA-bbbb", name="old", published="2019-02-07T00:00:00Z"), name="old", score="9.1"),
        package(advisory("GHSA-cccc", name="high", published="2015-01-01T00:00:00Z"), name="high", score="7.5"),
        package(advisory("GHSA-dddd", name="undated"), name="undated", score="9.5"),
    ]
    found = evaluate.evaluate(report(*rows))["outdated"]
    assert [(p["name"], p.get("public_since")) for p in found] == [
        ("old", "2019-02-07"),
        ("new", "2026-11-01"),
        ("undated", None),
        ("high", "2015-01-01"),
    ]


def _patching(public_since, *controls):
    from renderers.dependency_check import package_fields

    row = {"name": "lib", "version": "1", "ecosystem": "npm", "severity": "High", "fixed_version": "2"}
    check = {"checked_at": "2026-12-24T00:00:00Z", "malicious": [], "outdated": [row | public_since]}
    model = {"meta": {"dependency_check": check}, "security_controls": [{"subcontrols": list(controls)}]}
    return "\n".join(package_fields({"source": "dependency-check", "cwe": "CWE-1395"}, model))


def test_late_patching_is_claimed_only_with_evidence():
    scan = {"title": "Automated SCA scanning", "effectiveness": "Adequate"}
    bot = {"title": "Automated dependency updates", "effectiveness": "Adequate"}
    absent = {"title": "Automated dependency updates", "status": "not_evidenced"}
    assert "1 of 1 vulnerable package has a vulnerability" in _patching({"public_since": "2025-01-01"})
    assert "**Patching:**" not in _patching({"public_since": "2026-06-01"})
    assert "**Patching:**" not in _patching({})  # A result saved without the date.
    assert "are still open" in _patching({}, scan, bot)
    assert "shows no Dependabot or Renovate; it may run outside it" in _patching({}, scan, absent)


def test_the_summary_says_what_was_not_found_and_not_checked():
    from renderers.dependency_check import summary_section

    check = {
        "outcome": "completed",
        "checked_at": "2026-12-24T00:00:00Z",
        "packages": 7,
        "malicious": [],
        "outdated": [],
        "unchecked": [{"path": "requirements.txt", "reason": "no exact version", "packages": 1}],
        "counts": {"without_update": 1},
    }
    text = summary_section({"meta": {"dependency_check": check}})
    assert "None reported" in text and "No High or Critical vulnerability with an available update" in text
    assert "1 High or Critical vulnerability has no update yet" in text
    assert "Not or only partly checked" in text and "requirements.txt" in text
    assert summary_section({"meta": {}}) == ""


def test_a_named_package_shows_its_most_severe_cve_and_counts_the_others():
    from renderers.dependency_check import package_fields, summary_section

    severe = advisory(
        "GHSA-bbbb", severity="CRITICAL", aliases=["CVE-2026-12345"], summary="Forged <b>tokens</b> [x](y)"
    )
    found = evaluate.evaluate(report(package(advisory("GHSA-aaaa", aliases=["CVE-2025-11111"]), severe)))
    assert found["outdated"][0]["worst"] == {
        "id": "CVE-2026-12345",
        "osv_id": "GHSA-bbbb",
        "title": "Forged <b>tokens</b> [x](y)",
    }
    check = {"outcome": "completed", "checked_at": "2026-12-24T00:00:00Z", "packages": 1, "unchecked": [], **found}
    model = {"meta": {"dependency_check": check}}
    card = "\n".join(package_fields({"source": "dependency-check", "cwe": "CWE-1395"}, model))
    for text in (card, summary_section(model)):
        assert "CVE-2026-12345" in text and "https://osv.dev/vulnerability/GHSA-bbbb" in text
        assert "1 more rated High or Critical" in text and "CVE-2025-11111" not in text
    assert "Forged &lt;b&gt;" in card and "[x](y)" not in card  # Advisory text forms neither markup nor a link.


def test_a_vulnerability_without_a_cve_keeps_its_advisory_id():
    (found,) = evaluate.evaluate(report(package(advisory("GHSA-aaaa"))))["outdated"]
    assert found["worst"] == {"id": "GHSA-aaaa", "osv_id": "GHSA-aaaa"}


PRODUCTS = [{"name": "Frame", "packages": ["npm/frame", "npm/frame-core"], "ended": {"2": "2023-12-31", "2.7": True}}]


def _unsupported(*rows, files=None, products=PRODUCTS, today="2026-12-25"):
    found = evaluate.unsupported(report(*rows), files or {}, products, today)
    return [(p["name"], p["version"], p["status"], p.get("since")) for p in found]


def test_a_release_line_counts_as_unsupported_only_from_the_day_its_support_ends():
    old = package(name="frame", version="2.6.1")
    assert _unsupported(old) == [("frame", "2.6.1", "end_of_life", "2023-12-31")]
    assert _unsupported(old, today="2023-12-30") == []
    assert _unsupported(package(name="frame", version="2.7.4")) == [("frame", "2.7.4", "end_of_life", None)]
    # No statement about an unlisted line, another package or a development dependency; one row per product.
    for row in (
        package(name="frame", version="20.1.0"),
        package(name="framed", version="2.0.0"),
        package(name="frame", version="2.6.1", groups=["dev"]),
        package(name="frame", version="2.6.1", ecosystem="PyPI"),
    ):
        assert _unsupported(row) == []
    assert len(_unsupported(old, package(name="frame-core", version="2.6.1"))) == 1


def test_only_deprecated_packages_the_project_names_itself_are_reported():
    lock = {
        "packages": {
            "": {"dependencies": {"direct": "^1", "fine": "^1"}, "devDependencies": {"tool": "^1"}},
            "node_modules/direct": {"version": "1.0.0", "deprecated": "no longer supported"},
            "node_modules/fine": {"version": "1.0.0", "dependencies": {"deep": "^1"}},
            "node_modules/deep": {"version": "1.0.0", "deprecated": "old"},
            "node_modules/tool": {"version": "1.0.0", "deprecated": "old", "dev": True},
        }
    }
    rows = [package(name=name) for name in ("direct", "fine", "deep")] + [package(name="tool", groups=["dev"])]
    files = {"package-lock.json": json.dumps(lock).encode()}
    assert _unsupported(*rows, files=files) == [("direct", "1.0.0", "deprecated", None)]
    for broken in (b"{", b"[]", b'{"packages": []}', b'{"packages": {"": {"dependencies": {"direct": "1"}}}}'):
        assert _unsupported(*rows, files={"package-lock.json": broken}) == []


def test_the_packaged_support_periods_are_usable():
    found = _unsupported(
        package(name="angular", version="1.8.3"),
        package(name="vue", version="3.4.0"),
        package(name="express", version="4.18.0"),
        products=scanner.supported_products(),
    )
    assert found == [("angular", "1.8.3", "end_of_life", "2021-12-31")]
    for product in scanner.supported_products():
        for line, day in product["ended"].items():
            assert isinstance(line, str) and (day is True or len(str(day)) == 10)


def test_the_overall_statement_follows_the_evidence():
    from renderers.dependency_check import package_fields, summary_section

    row = {"name": "lib", "version": "1", "ecosystem": "npm", "severity": "High", "fixed_version": "2"}
    row |= {"vulnerabilities": 1, "lockfile": "package-lock.json"}
    old = {"name": "frame", "version": "2.6.1", "ecosystem": "npm", "status": "end_of_life", "since": "2023-12-31"}

    def section(**values):
        check = {
            "outcome": "completed",
            "checked_at": "2026-12-24T00:00:00Z",
            "packages": 7,
            "malicious": [],
            "outdated": [],
            "unsupported": [],
            "unchecked": [],
            "counts": {},
            **values,
        }
        model = {"meta": {"dependency_check": check}}
        return summary_section(model), "".join(package_fields({"source": "dependency-check", "cwe": "CWE-1395"}, model))

    assert "No sign of poor patching in the checked packages" in section()[0]
    # The list of support periods is short, so finding none is not shown as a passed check.
    assert "None found. Only some frameworks" in section()[0]
    assert "Updates are open" in section(outdated=[row])[0]
    assert "Patching is insufficient" in section(outdated=[row | {"public_since": "2020-01-01"}])[0]
    # A deprecated package alone does not show that updates were neglected.
    deprecated = section(unsupported=[old | {"status": "deprecated"}])[0]
    assert "insufficient" not in deprecated and "1 package no longer maintained" in deprecated
    text, card = section(outdated=[row], unsupported=[old] * 5)
    assert "Patching is insufficient" in text and "5 packages no longer maintained" in text
    for part in (text, card):
        assert "2.6.1 (end of life since December 2023)" in part and "and 2 more" in part
