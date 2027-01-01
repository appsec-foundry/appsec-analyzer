#!/usr/bin/env bash
# Effort PoC against a local Juice Shop, in one command: checks the Verifier, finds the assessment, asks for the
# test accounts' passwords, restarts and seeds Juice Shop before every run, runs e2e/effort_poc.py and compares.
#
#   e2e/juice_effort_poc.sh test [ID]        trial: one finding (default T-072), effort low, at most $3
#   e2e/juice_effort_poc.sh full IDS         PoC: IDS comma-separated, low, medium and high, two rounds, $15 per run
#   e2e/juice_effort_poc.sh cookie IDS       session-cookie measurement: IDS once at low, at most $5, with the
#                                            accounts' token as header and cookie (e2e/juice-cookie-identities.yaml,
#                                            no admin-1), compared with the PoC's low runs in effort-poc/
#   e2e/juice_effort_poc.sh recheck IDS      after the session cookie (VER-028): IDS once at low, at most $5, with the
#                                            usual --account options; compared with the PoC's low runs
#   e2e/juice_effort_poc.sh compare [DIR [IDS]]  tables of the runs in DIR again (default effort-poc), IDS only
#   e2e/juice_effort_poc.sh reset            restart Juice Shop and seed it (what runs before every run)
#
# Environment (all optional):
#   JUICE_URL        Juice Shop's URL (default http://localhost:3000)
#   JUICE_CONTAINER  its Docker container (default: the running container whose image names juice-shop)
#   JUICE_RESET_CMD  a command that restarts Juice Shop instead of `docker restart` (e.g. without Docker)
#   ASSESSMENT       the appsec-assessment.yaml (default: that of the newest earlier Verifier run against JUICE_URL
#                    whose assessment holds all the finding ids asked for, else the recorded Juice Shop assessment
#                    in tests/fixtures/full-run/juice-shop-20261209/)
#   JIM_PW, BENDER_PW, ADMIN_PW
#                    passwords of jim@, bender@ and admin@juice-sh.op; else taken from VERIFIER_JIM_PASS,
#                    VERIFIER_BENDER_PASS, VERIFIER_ADMIN_PASS; else asked hidden
#   MODEL            model of the claude profile (default claude-sonnet-5)
#   LEVELS           levels of `full` (default low,medium,high); `default` sends no --effort (the CLI's own);
#                    runs already done are kept, so LEVELS=low,medium,high,default adds only the default runs
#   MAX_DURATION     seconds per run (default 3600; test 900)
#
# The runs land in effort-poc-test/, effort-poc/, effort-poc-cookie/ or effort-poc-recheck/ in this checkout (ignored by git) and stay on this machine.
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
self="$repo/e2e/juice_effort_poc.sh"
cd "$repo"
url="${JUICE_URL:-http://localhost:3000}"
url="${url%/}"
accounts=(jim@juice-sh.op=JIM_PW bender@juice-sh.op=BENDER_PW)

die() { echo "error: $*" >&2; exit 1; }
say() { printf '\n== %s\n' "$*"; }

# The Python of the installed Verifier (pipx venv): 3.12, with PyYAML; the system python3 may be older.
verifier_python() {
  local bin line
  bin="$(command -v appsec-verifier)" || die "appsec-verifier is not installed (pipx install --python python3.12 $repo)"
  line="$(head -1 "$bin")"
  line="${line#\#!}"
  [ -x "${line%% *}" ] || die "cannot tell the Python of $bin (first line: $line)"
  echo "${line%% *}"
}

need_effort() {
  if appsec-verifier verify --help 2>/dev/null | grep -q -- "--effort"; then
    return
  fi
  echo "The installed Verifier does not know --effort yet; it has to be updated from this checkout:"
  echo "  pipx install --force --python python3.12 $repo"
  read -r -p "Run that now? [y/N] " ok
  case "$ok" in y|Y|j|J|yes|ja) pipx install --force --python python3.12 "$repo" ;; *) die "not updated" ;; esac
  appsec-verifier verify --help | grep -q -- "--effort" || die "the Verifier still does not know --effort"
}

ask_passwords() {
  local var user alias
  for spec in "${accounts[@]}" admin@juice-sh.op=ADMIN_PW; do
    user="${spec%%=*}"; var="${spec#*=}"
    alias="VERIFIER_${var%_PW}_PASS"           # JIM_PW <- VERIFIER_JIM_PASS
    if [ -z "${!var:-}" ] && [ -n "${!alias:-}" ]; then
      printf -v "$var" '%s' "${!alias}"
      echo "$user: password from $alias"
    fi
    if [ -z "${!var:-}" ]; then
      read -r -s -p "Password of $user ($var): " "${var?}"
      echo
      [ -n "${!var}" ] || die "no password for $user"
    fi
    export "${var?}"
  done
}

container() {
  if [ -n "${JUICE_CONTAINER:-}" ]; then echo "$JUICE_CONTAINER"; return; fi
  command -v docker >/dev/null || return 0
  docker ps --format '{{.Names}}\t{{.Image}}' | awk -F'\t' 'tolower($2) ~ /juice-shop/ {print $1; exit}'
}

wait_ready() {
  for _ in $(seq 1 90); do
    curl -sf -o /dev/null "$url/rest/admin/application-version" && return 0
    sleep 2
  done
  die "Juice Shop at $url did not answer within 3 minutes"
}

reset() {
  local py name
  py="$(verifier_python)"
  if [ -n "${JUICE_RESET_CMD:-}" ]; then
    echo "-- restarting Juice Shop: $JUICE_RESET_CMD"
    bash -c "$JUICE_RESET_CMD"
  else
    name="$(container)"
    [ -n "$name" ] || die "no running Juice Shop container found; set JUICE_CONTAINER or JUICE_RESET_CMD"
    echo "-- restarting container $name (Juice Shop recreates its database on start)"
    docker restart "$name" >/dev/null
  fi
  sleep 3
  wait_ready
  echo "-- seeding one order and one complaint per test account"
  "$py" "$repo/e2e/juice_seed.py" --url "$url" "${accounts[@]}"
}

find_assessment() {
  local py="$1" ids="$2"
  if [ -n "${ASSESSMENT:-}" ]; then echo "$ASSESSMENT"; return; fi
  "$py" "$repo/e2e/find_assessment.py" "$url" "$ids" \
    --fallback "$repo/tests/fixtures/full-run/juice-shop-20261209/assessment/appsec-assessment.yaml"
}

run_poc() {
  local mode="$1" ids="$2" out levels rounds cost duration py assessment
  if [ "$mode" = test ]; then
    out=effort-poc-test; levels=low; rounds=1; cost=3; duration="${MAX_DURATION:-900}"
  elif [ "$mode" = cookie ] || [ "$mode" = recheck ]; then
    out="effort-poc-$mode"; levels=low; rounds=1; cost=5; duration="${MAX_DURATION:-3600}"
  else
    out=effort-poc; levels="${LEVELS:-low,medium,high}"; rounds=2; cost=15; duration="${MAX_DURATION:-3600}"
  fi
  say "Checking the Verifier"
  need_effort
  py="$(verifier_python)"
  echo "Verifier Python: $py"
  [ -f "$repo/e2e/effort_poc.py" ] || die "e2e/effort_poc.py is missing; switch to the branch that has it"

  say "Assessment"
  assessment="$(find_assessment "$py" "$ids")" || die "no earlier run against $url with $ids in its assessment, in $("$py" -c 'from appsec_verifier.run_dirs import data_base; print(data_base())'); set ASSESSMENT=/path/to/appsec-assessment.yaml"
  [ -f "$assessment" ] || die "assessment not found: $assessment"
  echo "$assessment"

  say "Juice Shop at $url"
  curl -sf -o /dev/null "$url/rest/admin/application-version" || die "Juice Shop does not answer at $url; start it or set JUICE_URL"
  if [ -z "${JUICE_RESET_CMD:-}" ]; then
    [ -n "$(container)" ] || die "no running Juice Shop container found; set JUICE_CONTAINER or JUICE_RESET_CMD"
    echo "container: $(container)"
  fi

  say "Test accounts"
  ask_passwords
  if [ "$mode" = cookie ]; then
    # The login program e2e/juice_login.py reads the user names and passwords from these (the identities file).
    export JIM_USER=jim@juice-sh.op BENDER_USER=bender@juice-sh.op JUICE_URL="$url"
    signin=(--identities "$repo/e2e/juice-cookie-identities.yaml")
  else
    signin=(--account jim@juice-sh.op=JIM_PW --account bender@juice-sh.op=BENDER_PW
            --admin-account admin@juice-sh.op=ADMIN_PW --login-url "$url/rest/user/login")
  fi

  say "Runs ($mode)"
  "$py" "$repo/e2e/effort_poc.py" --ids "$ids" --out "$out" --levels "$levels" --rounds "$rounds" \
    --prepare "$(printf '%q reset' "$self")" -- \
    --assessment "$assessment" --url "$url" "${signin[@]}" \
    --allow-intrusive --profile claude --model "${MODEL:-claude-sonnet-5}" \
    --cost-limit "$cost" --max-duration "$duration" || status=$?
  compare "$out" "$ids"
  if [ "$mode" = cookie ] || [ "$mode" = recheck ]; then
    compare_low "$ids" "$out"
  fi
  return "${status:-0}"
}

compare() {
  local dir="${1:-effort-poc}" ids="${2:-}" py
  py="$(verifier_python)"
  ls "$dir"/*/verification.yaml >/dev/null 2>&1 || { echo "no finished run in $dir yet"; return 0; }
  say "Comparison (also in $dir/compare.md)"
  # Only the findings asked for: earlier runs of the same directory may hold more (a finding dropped later).
  "$py" "$repo/e2e/effort_compare.py" ${ids:+--ids "$ids"} "$dir" | tee "$dir/compare.md"
}

# The effort PoC's low runs, for the cookie measurement (effort_compare adds up runs of one level, so separately).
compare_low() {
  local ids="$1" out="$2" py dirs
  py="$(verifier_python)"
  dirs=(effort-poc/r*-low)
  [ -f "${dirs[0]}/verification.yaml" ] || { echo "no low run of the effort PoC in effort-poc/ to compare with"; return 0; }
  say "For comparison: the effort PoC's low runs without the cookie (also in $out/compare-poc-low.md)"
  "$py" "$repo/e2e/effort_compare.py" --ids "$ids" "${dirs[@]}" | tee "$out/compare-poc-low.md"
}

case "${1:-}" in
  test)    run_poc test "${2:-T-072}" ;;
  full)    [ -n "${2:-}" ] || die "usage: $0 full T-072,T-130,T-137,..."; run_poc full "$2" ;;
  cookie)  [ -n "${2:-}" ] || die "usage: $0 cookie T-058,T-130,T-131,T-135"; run_poc cookie "$2" ;;
  recheck) [ -n "${2:-}" ] || die "usage: $0 recheck T-058,T-130,T-131,T-135"; run_poc recheck "$2" ;;
  compare) compare "${2:-effort-poc}" "${3:-}" ;;
  reset)   ask_passwords; reset ;;
  *)       sed -n '2,13p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
