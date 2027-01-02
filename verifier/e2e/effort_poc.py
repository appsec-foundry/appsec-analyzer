"""Run the same findings once per reasoning effort, for comparing verdicts, cost and time (effort PoC).

    python3 e2e/effort_poc.py --ids T-072,T-130,T-137 --out effort-poc [--levels low,medium,high] [--rounds 1]
        [--prepare 'CMD'] [--yes] -- VERIFY_OPTIONS...

Everything after `--` goes to `appsec-verifier verify` unchanged and must be the same for every run: assessment,
scope, URL, accounts, profile and model, and a `--cost-limit` (required: every run gets it). The script adds
`--only IDS`, `--effort LEVEL` (`default` sends none, so the CLI's own effort applies), `--output OUT/rN-LEVEL`,
and `--no-earlier-hints --non-interactive --yes` where missing. It refuses VERIFY_OPTIONS that set `--only`,
`--effort`, `--output`, `--resume` or `--overwrite`, because those belong to the script.

Only the findings in --ids are tested; without --ids nothing runs. With --rounds 2 the second round runs the
levels in reverse order, so no level always runs first. Before each run the target must be in the same state:
--prepare runs a shell command of yours (e.g. restart Juice Shop and seed the test accounts' records) and the run
starts only if it succeeds; without --prepare the script waits for Enter. Before the first run it shows the plan
and the most it can cost (runs x --cost-limit) and asks once; --yes skips that question.

A run whose directory already holds a complete verification.yaml is skipped, so an interrupted PoC continues
where it stopped; a run that was itself interrupted runs again (with --overwrite). OUT/effort-poc.json records
the order, start, end, duration and exit code of each run (no options, no credentials). Compare the runs with
e2e/effort_compare.py OUT.
"""

import argparse
import json
import os
import shlex
import shutil
import subprocess
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

import yaml

LEVELS = ("low", "medium", "high", "xhigh", "max", "default")
OWNED = ("--only", "--effort", "--output", "--resume", "--overwrite")
ADDED = ("--no-earlier-hints", "--non-interactive", "--yes")


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _option(args: list[str], name: str) -> str | None:
    """The value of `name` in verify options (`--x V` or `--x=V`), or None."""
    for i, a in enumerate(args):
        if a == name and i + 1 < len(args):
            return args[i + 1]
        if a.startswith(name + "="):
            return a.split("=", 1)[1]
    return None


def _has(args: list[str], name: str) -> bool:
    return any(a == name or a.startswith(name + "=") for a in args)


def state(out: Path) -> str:
    """`done` (a complete report), `interrupted` (a report of a stopped run, run again) or `new`."""
    report = out / "verification.yaml"
    if not report.exists():
        return "new"
    try:
        meta = (yaml.safe_load(report.read_text()) or {}).get("meta") or {}
    except yaml.YAMLError:
        return "interrupted"
    return "interrupted" if meta.get("interrupted") else "done"


def plan(levels: list[str], rounds: int) -> list[tuple[int, str]]:
    """(round, level) in run order; even rounds run the levels backwards."""
    return [(r, lvl) for r in range(1, rounds + 1) for lvl in (levels if r % 2 else list(reversed(levels)))]


def verify_command(verifier: list[str], verify_args: list[str], ids: str, level: str, out: Path,
                   overwrite: bool = False) -> list[str]:
    cmd = [*verifier, "verify", *verify_args, "--only", ids, "--output", str(out)]
    if overwrite:
        cmd.append("--overwrite")
    if level != "default":
        cmd += ["--effort", level]
    return cmd + [a for a in ADDED if not _has(verify_args, a)]


def run(cmd: list[str]) -> int:
    """Run verify in the foreground. On Ctrl-C verify gets the signal too; wait until it has written its report
    of the stopped run (subprocess.run would kill it after a quarter second), a second Ctrl-C kills it."""
    proc = subprocess.Popen(cmd)
    try:
        return proc.wait()
    except KeyboardInterrupt:
        print("\nwaiting for verify to stop and write its report (Ctrl-C again kills it)", file=sys.stderr)
        try:
            proc.wait()
        except KeyboardInterrupt:
            proc.kill()
            proc.wait()
        raise


def parse(argv: list[str]) -> argparse.Namespace:
    own, verify_args = (argv[: argv.index("--")], argv[argv.index("--") + 1:]) if "--" in argv else (argv, [])
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0],
                                 usage="effort_poc.py --ids IDS --out DIR [options] -- VERIFY_OPTIONS...")
    ap.add_argument("--ids", required=True, help="finding ids, comma-separated, e.g. T-072,T-130")
    ap.add_argument("--out", required=True, type=Path, help="directory for the runs, one subdirectory each")
    ap.add_argument("--levels", default="low,medium,high",
                    help=f"comma-separated, from {', '.join(LEVELS)} (default: low,medium,high)")
    ap.add_argument("--rounds", type=int, default=1, help="how often each level runs (default 1)")
    ap.add_argument("--prepare", help="shell command run before every run, e.g. reset and seed the target")
    ap.add_argument("--yes", action="store_true", help="start without asking")
    args = ap.parse_args(own)
    args.verify_args = verify_args
    args.ids = ",".join(i.strip() for i in args.ids.split(",") if i.strip())
    args.levels = [lvl.strip() for lvl in args.levels.split(",") if lvl.strip()]
    if not args.ids:
        ap.error("--ids names no finding")
    if bad := [lvl for lvl in args.levels if lvl not in LEVELS]:
        ap.error(f"unknown level {', '.join(bad)}; known: {', '.join(LEVELS)}")
    if len(set(args.levels)) != len(args.levels):
        ap.error("--levels names a level twice")
    if args.rounds < 1:
        ap.error("--rounds must be at least 1")
    if not verify_args:
        ap.error("give the verify options after --, e.g. -- --assessment a.yaml --scope s.yaml --cost-limit 15 ...")
    if owned := [o for o in OWNED if _has(verify_args, o)]:
        ap.error(f"{', '.join(owned)} after -- is set by this script; remove it")
    limit = _option(verify_args, "--cost-limit")
    try:
        args.cost_limit = float(limit) if limit is not None else None
    except ValueError:
        ap.error(f"--cost-limit {limit} is not a number")
    if not args.cost_limit or args.cost_limit <= 0:
        ap.error("the verify options need a --cost-limit above 0; every run gets it")
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse(sys.argv[1:] if argv is None else argv)
    verifier = shlex.split(os.environ.get("APPSEC_VERIFIER", "appsec-verifier"))
    if not shutil.which(verifier[0]):
        print(f"{verifier[0]} not found; install the Verifier or set APPSEC_VERIFIER", file=sys.stderr)
        return 2
    runs = plan(args.levels, args.rounds)
    args.out.mkdir(parents=True, exist_ok=True)
    manifest_path = args.out / "effort-poc.json"
    manifest = json.loads(manifest_path.read_text()) if manifest_path.exists() else {"runs": []}
    manifest.update({"ids": args.ids.split(","), "levels": args.levels, "rounds": args.rounds})

    todo = [(r, lvl) for r, lvl in runs if state(args.out / f"r{r}-{lvl}") != "done"]
    print(f"Effort PoC: {len(args.ids.split(','))} findings ({args.ids})")
    print(f"  runs   {', '.join(f'r{r}-{lvl}' for r, lvl in runs)}"
          + (f"; {len(runs) - len(todo)} already done" if len(todo) < len(runs) else ""))
    print(f"  cost   at most ${args.cost_limit * len(todo):.2f} ({len(todo)} runs x ${args.cost_limit:.2f})")
    print(f"  reset  {args.prepare or 'by hand: the script waits for Enter before each run'}")
    print(f"  output {args.out}")
    if not todo:
        print(f"Nothing to run. Compare with: {_compare_hint(args.out)}")
        return 0
    if not args.yes and input("Start? [y/N] ").strip().lower() not in ("y", "yes", "j", "ja"):
        print("Not started.")
        return 1

    failed = 0
    try:
        for n, (r, lvl) in enumerate(todo, 1):
            out = args.out / f"r{r}-{lvl}"
            print(f"\n=== run {n}/{len(todo)}: round {r}, effort {lvl} -> {out}", flush=True)
            if args.prepare:
                print(f"--- prepare: {args.prepare}", flush=True)
                if (rc := subprocess.run(args.prepare, shell=True).returncode) != 0:
                    print(f"prepare failed with exit code {rc}; stopping before this run", file=sys.stderr)
                    return 1
            else:
                input("Reset and prepare the target, then press Enter (Ctrl-C stops) ")
            record = {"round": r, "level": lvl, "dir": out.name, "started": _now()}
            start = time.monotonic()
            redo = state(out) == "interrupted"
            rc = run(verify_command(verifier, args.verify_args, args.ids, lvl, out, redo))
            record.update(finished=_now(), seconds=round(time.monotonic() - start, 1), exit_code=rc)
            manifest["runs"] = [x for x in manifest["runs"] if x.get("dir") != out.name] + [record]
            manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
            if state(out) != "done":
                failed += 1
                print(f"run r{r}-{lvl} wrote no complete verification.yaml (exit code {rc})", file=sys.stderr)
    except KeyboardInterrupt:
        print("\nStopped. Runs with a verification.yaml are kept; start the same command again to continue.")
        return 130
    print(f"\nDone. Compare with: {_compare_hint(args.out)}")
    return 1 if failed else 0



def _compare_hint(out: Path) -> str:
    """The comparison command with this interpreter: the system python3 may be older than the Verifier's 3.12."""
    script = Path(__file__).with_name("effort_compare.py")
    return " ".join(shlex.quote(str(x)) for x in (sys.executable, script, out))


if __name__ == "__main__":
    sys.exit(main())
