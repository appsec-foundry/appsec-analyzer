"""e2e/effort_poc.py (runs the same findings once per effort) and e2e/effort_compare.py (compares them).

Offline: the runner calls a fake verifier script that writes a report, never appsec-verifier or a model."""

import importlib.util
import json
import os
import sys
import textwrap
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests/fixtures/full-run/juice-shop-20261209"


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "e2e" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


poc = _load("effort_poc")
cmp = _load("effort_compare")

VERIFY = ["--assessment", "a.yaml", "--scope", "s.yaml", "--cost-limit", "15"]


def test_the_runner_refuses_to_start_without_ids_a_cost_limit_or_with_options_it_sets_itself(capsys):
    for argv in (["--out", "o", "--", *VERIFY],                                     # no --ids
                 ["--ids", " , ", "--out", "o", "--", *VERIFY],                     # --ids names nothing
                 ["--ids", "T-1", "--out", "o", "--", "--assessment", "a.yaml"],   # no --cost-limit
                 ["--ids", "T-1", "--out", "o", "--", *VERIFY[:-1], "0"],          # --cost-limit 0
                 ["--ids", "T-1", "--out", "o"],                                    # no verify options
                 ["--ids", "T-1", "--out", "o", "--levels", "low,normal", "--", *VERIFY],
                 ["--ids", "T-1", "--out", "o", "--levels", "low,low", "--", *VERIFY],
                 ["--ids", "T-1", "--out", "o", "--rounds", "0", "--", *VERIFY],
                 *(["--ids", "T-1", "--out", "o", "--", *VERIFY, opt, "x"] for opt in poc.OWNED),
                 ["--ids", "T-1", "--out", "o", "--", *VERIFY, "--effort=high"]):
        with pytest.raises(SystemExit) as exc:
            poc.parse(argv)
        assert exc.value.code == 2, argv
    assert "set by this script" in capsys.readouterr().err


def test_the_runner_alternates_the_order_and_adds_only_what_is_missing(tmp_path):
    assert poc.plan(["low", "medium", "high"], 2) == [
        (1, "low"), (1, "medium"), (1, "high"), (2, "high"), (2, "medium"), (2, "low")]
    args = poc.parse(["--ids", "T-1, T-2", "--out", str(tmp_path), "--", *VERIFY, "--cost-limit=15", "--yes"])
    assert args.ids == "T-1,T-2" and args.cost_limit == 15.0
    cmd = poc.verify_command(["av"], args.verify_args, args.ids, "low", tmp_path / "r1-low")
    assert cmd[:2] == ["av", "verify"] and cmd[cmd.index("--only") + 1] == "T-1,T-2"
    assert cmd[cmd.index("--effort") + 1] == "low" and cmd.count("--yes") == 1
    assert "--no-earlier-hints" in cmd and "--non-interactive" in cmd and "--overwrite" not in cmd
    default = poc.verify_command(["av"], args.verify_args, args.ids, "default", tmp_path / "r1-default", True)
    assert "--effort" not in default and "--overwrite" in default


FAKE_VERIFIER = textwrap.dedent("""\
    import sys, pathlib, yaml
    a = sys.argv[1:]
    out = pathlib.Path(a[a.index("--output") + 1]); out.mkdir(parents=True, exist_ok=True)
    effort = a[a.index("--effort") + 1] if "--effort" in a else None
    with open(pathlib.Path(sys.argv[0]).with_name("calls.log"), "a") as log:
        log.write(" ".join(a) + "\\n")
    meta = {"model": "m", "interrupted": effort == "high" and "{interrupt_high}" == "1", "model_calls": 3}
    if effort:
        meta["model_effort"] = effort
    verdict = "confirmed" if effort in ("medium", "high") else "inconclusive"
    rationale = "Claude CLI call failed: quota_exhausted" if effort == "high" else "no proof"
    results = [{"finding_ref": {"id": "T-1", "variant": "v1"}, "class": "injection", "verdict": verdict,
                "rationale": rationale,
                "timing": {"started": "2026-12-12T10:00:00Z", "finished": "2026-12-12T10:03:00Z"}}]
    (out / "verification.yaml").write_text(yaml.safe_dump({"meta": meta, "results": results}))
    tokens = {"low": 400, "medium": 1400, "high": 1100}.get(effort, 1900)
    (out / "agent-log.jsonl").write_text(
        '{"finding": "T-1", "step": 1, "tool": "plan_test", "model": [{"usd": 0.03, "output_tokens": %d}]}\\n'
        '{"finding": "T-1", "evidence_review": "ok", "model": [{"usd": 0.02, "output_tokens": 300}]}\\n'
        '{"finding": "T-1", "step": 1, "tool": "http_request", "refused": "request failed: ConnectError"}\\n'
        % tokens)
""")


def _fake(tmp_path, monkeypatch, interrupt_high="0") -> Path:
    script = tmp_path / "bin" / "fake_verifier.py"
    script.parent.mkdir()
    script.write_text(FAKE_VERIFIER.replace("{interrupt_high}", interrupt_high))
    monkeypatch.setenv("APPSEC_VERIFIER", f"{sys.executable} {script}")
    return script.with_name("calls.log")


def test_the_runner_runs_each_level_once_skips_finished_runs_and_records_them(tmp_path, monkeypatch, capsys):
    calls = _fake(tmp_path, monkeypatch)
    out = tmp_path / "poc"
    argv = ["--ids", "T-1", "--out", str(out), "--prepare", "true", "--yes", "--", *VERIFY]
    assert poc.main(argv) == 0
    lines = calls.read_text().splitlines()
    assert [ln.split("--effort ")[1].split()[0] for ln in lines] == ["low", "medium", "high"]
    assert all("--only T-1" in ln and "--cost-limit 15" in ln for ln in lines)
    manifest = json.loads((out / "effort-poc.json").read_text())
    assert [r["dir"] for r in manifest["runs"]] == ["r1-low", "r1-medium", "r1-high"]
    assert all(r["exit_code"] == 0 for r in manifest["runs"]) and "cost-limit" not in json.dumps(manifest)
    assert "at most $45.00 (3 runs x $15.00)" in capsys.readouterr().out

    assert poc.main(argv) == 0                                  # everything done: nothing runs again
    assert len(calls.read_text().splitlines()) == 3
    assert f"Compare with: {sys.executable} " in capsys.readouterr().out   # not the system python3


def test_the_runner_runs_an_interrupted_run_again_and_stops_when_prepare_fails(tmp_path, monkeypatch):
    calls = _fake(tmp_path, monkeypatch, interrupt_high="1")
    out = tmp_path / "poc"
    argv = ["--ids", "T-1", "--out", str(out), "--prepare", "true", "--yes", "--", *VERIFY]
    assert poc.main(argv) == 1                                  # r1-high stays interrupted
    assert poc.main(argv) == 1
    lines = calls.read_text().splitlines()
    assert len(lines) == 4 and "--overwrite" in lines[-1] and "--effort high" in lines[-1]

    failing = ["--ids", "T-1", "--out", str(tmp_path / "other"), "--prepare", "false", "--yes", "--", *VERIFY]
    assert poc.main(failing) == 1
    assert len(calls.read_text().splitlines()) == 4             # no verify after a failed prepare


def test_the_comparison_reads_the_runs_of_the_runner_per_level_class_and_finding(tmp_path, monkeypatch):
    _fake(tmp_path, monkeypatch)
    out = tmp_path / "poc"
    assert poc.main(["--ids", "T-1", "--out", str(out), "--levels", "default,low,medium,high", "--rounds", "2",
                     "--prepare", "true", "--yes", "--", *VERIFY]) == 0
    c = cmp.compare([cmp.load_run(d) for d in cmp.run_dirs([out])])
    assert c["levels"] == ["low", "medium", "high", "default"]
    low, medium = c["levels_total"]["low"], c["levels_total"]["medium"]
    assert low["runs"] == 2 and low["confirmed"] == 0 and low["inconclusive"] == 2 and low["usd"] == 0.1
    assert medium["confirmed"] == 2 and medium["output_tokens_max"] == 1400
    assert c["kinds"]["step"]["low"]["output_tokens_mean"] == 400
    assert c["kinds"]["review"]["default"]["calls"] == 2
    assert c["classes"]["injection"]["high"]["minutes_per_finding"] == 3.0
    assert c["findings"]["T-1"]["differs"] is True
    assert {r["unlogged_calls"] for r in c["runs"]} == {1}      # 3 counted by verify, 2 in the action log
    assert [r["model_failed"] for r in c["runs"] if r["level"] == "high"] == [1, 1]
    text = cmp.markdown(c)
    assert "| r1-low | low | m | 1 | 0 | 1 | 0 | 0.05 | 0.05 | 3.00 | 2 | 1 | 1 | 0 | 350 |" in text
    assert "| T-1 * | injection | inc $0.05 1st 3m / inc $0.05 1st 3m | conf $0.05 1st 3m" in text


def test_the_comparison_takes_a_findings_best_variant_and_skips_untested_findings():
    run = cmp.load_run(FIXTURE / "verification")
    assert run["level"] == "default"
    t008 = run["findings"]["T-008"]
    assert t008["verdict"] == "confirmed" and t008["variants"] == ["confirmed", "not-attempted"]
    total = cmp.compare([run])["levels_total"]["default"]
    # verification.yaml counts 4 confirmed and 5 inconclusive results (variants); per finding it is 4 and 4.
    assert (total["findings"], total["confirmed"], total["inconclusive"]) == (9, 4, 4)
    doc = yaml.safe_load((FIXTURE / "verification/verification.yaml").read_text())
    assert doc["meta"]["summary"]["confirmed"] == 4
    only = cmp.load_run(FIXTURE / "verification", {"T-037"})
    assert list(only["findings"]) == ["T-037"]
    assert cmp.main([str(FIXTURE), "--ids", "T-037"]) == 0


seed = _load("juice_seed")


class FakeShop(seed.Shop):
    """Juice Shop's answers for one account; records the calls, sends nothing."""

    def __init__(self, basket=(), checkout=200):
        super().__init__("http://shop.invalid")
        self.basket, self.checkout, self.calls, self.orders, self.complaints = list(basket), checkout, [], [], []

    def call(self, method, path, body=None):
        self.calls.append((method, path))
        if path == "/rest/user/login":
            ok = body == {"email": "jim@juice-sh.op", "password": "pw"}
            return (200, {"authentication": {"token": "t", "bid": 2}}) if ok else (401, "Invalid email or password.")
        assert self.token == "t", path
        if path == "/rest/user/whoami":
            return 200, {"user": {"id": 2}}
        if path == "/rest/basket/2":
            return 200, {"data": {"Products": self.basket}}
        if path == "/api/BasketItems":
            self.basket.append(body["ProductId"])
            return 200, {"status": "success"}
        if path == "/rest/basket/2/checkout":
            if self.checkout != 200:
                return self.checkout, "error"
            self.orders.append("o"), self.basket.clear()
            return 200, {"orderConfirmation": "ad9b-1"}
        if path == "/api/Complaints" and method == "POST":
            self.complaints.append({"UserId": body["UserId"]})
            return 201, {"status": "success"}
        if path == "/api/Complaints":
            return 200, {"data": [{"UserId": 1}, *self.complaints]}
        if path == "/rest/order-history":
            return 200, {"data": self.orders}
        raise AssertionError(path)


def test_seeding_gives_the_account_an_order_and_a_complaint_and_fills_only_an_empty_basket():
    shop = FakeShop()
    assert seed.seed(shop, "jim@juice-sh.op", "pw") == ["order ad9b-1", "1 order(s) in history", "1 own complaint(s)"]
    assert ("POST", "/api/BasketItems") in shop.calls and shop.token is None
    full = FakeShop(basket=[7])
    seed.seed(full, "jim@juice-sh.op", "pw")
    assert ("POST", "/api/BasketItems") not in full.calls


def test_seeding_reports_a_wrong_password_and_a_failed_checkout(monkeypatch, capsys):
    with pytest.raises(RuntimeError, match="sign-in failed"):
        seed.seed(FakeShop(), "jim@juice-sh.op", "wrong")
    with pytest.raises(RuntimeError, match="checkout failed"):
        seed.seed(FakeShop(checkout=500), "jim@juice-sh.op", "pw")
    monkeypatch.delenv("NO_SUCH_PW", raising=False)
    assert seed.main(["--url", "http://shop.invalid", "jim@juice-sh.op=NO_SUCH_PW"]) == 1
    assert "NO_SUCH_PW is not set" in capsys.readouterr().err


finder = _load("find_assessment")


def _run(runs: Path, name: str, assessment: Path, base_url: str, mtime: int) -> None:
    report = runs / "proj" / name / "verification.yaml"
    report.parent.mkdir(parents=True)
    meta = {"source_assessment": str(assessment), "target": {"base_url": base_url}}
    report.write_text(yaml.safe_dump({"meta": meta}))
    os.utime(report, (mtime, mtime))


def test_the_assessment_is_that_of_the_newest_run_against_the_same_target_with_all_the_ids(tmp_path):
    juice = FIXTURE / "assessment/appsec-assessment.yaml"
    dvwa = tmp_path / "dvwa.yaml"
    dvwa.write_text(yaml.safe_dump({"threats": [{"id": "T-001"}, {"id": "T-072"}]}))
    runs = tmp_path / "runs"
    _run(runs, "2026-12-09T10-00-00", juice, "http://127.0.0.1:3000/", 1_000)
    _run(runs, "2026-12-11T10-00-00", dvwa, "http://localhost:8080", 3_000)      # newer, another target
    _run(runs, "2026-12-10T10-00-00", tmp_path / "gone.yaml", "http://localhost:3000", 2_000)  # assessment gone
    assert finder.find("http://localhost:3000", {"T-072", "T-130"}, runs) == str(juice)
    assert finder.find("http://localhost:8080", {"T-072"}, runs) == str(dvwa)
    assert finder.find("http://localhost:8080", {"T-130"}, runs) is None           # dvwa lacks T-130
    assert finder.find("http://localhost:3001", {"T-072"}, runs) is None


def test_without_a_fitting_run_the_fallback_is_taken_only_if_it_has_the_ids(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(finder, "data_base", lambda: tmp_path / "no-runs")
    juice = FIXTURE / "assessment/appsec-assessment.yaml"
    assert finder.main(["http://localhost:3000", "T-072,T-130", "--fallback", str(juice)]) == 0
    out = capsys.readouterr()
    assert out.out.strip() == str(juice.resolve()) and "recorded Juice Shop assessment" in out.err
    assert finder.main(["http://localhost:3000", "T-999", "--fallback", str(juice)]) == 1
    assert finder.main(["http://localhost:3000", "T-072"]) == 1
