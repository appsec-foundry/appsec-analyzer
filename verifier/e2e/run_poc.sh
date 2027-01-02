#!/usr/bin/env bash
# Runs one PoC against one variant of its target app: build the image, start it on this machine's loopback,
# run the Verifier, keep the target's log, remove the container, compare the verdicts with expected.yaml.
#
#   e2e/run_poc.sh POC VARIANT [OUTDIR]       e.g. e2e/run_poc.sh idor-orders vulnerable
#
# Environment:
#   E2E_MODE      live (default): verify with the model; dry: preflight and --dry-run only, no model, no key
#   E2E_PROFILE   model profile for live runs: anthropic-api (default, needs ANTHROPIC_API_KEY), claude
#                 (the Claude CLI: its login, or a subscription's CLAUDE_CODE_OAUTH_TOKEN), kimi (needs
#                 MOONSHOT_API_KEY) or copilot-cli / codex-cli (their login; bounded by E2E_MAX_CALLS, not cost)
#   E2E_MODEL     model of that profile (default: the profile's model), e.g. kimi-k3.1-pro
#   E2E_MAX_CALLS model calls per run for copilot-cli and codex-cli, which report no cost (default 60)
#   E2E_COST      cost limit per run in USD; with a subscription it caps the calls at API prices
#   E2E_STRICT    1: a hoped-for verdict that is missing fails the run as well
#
# poc.sh sets the PoC's port per variant (POC_PORT_<variant>) and may set:
#   POC_CATEGORY              verify only this category (default: all)
#   POC_IMAGE                 a ready-made image to pull instead of building app/
#   POC_ASSESSMENT            the assessment, relative to the repository (default: the PoC's assessment.yaml)
#   POC_VERIFY_ARGS_<variant> more options for verify in this variant, e.g. --allow-intrusive
#   POC_MARKER                path in the container for a file with a random token (MARKER_PATH, MARKER_TOKEN
#                             in scope.yaml), for path-traversal proofs
#   POC_SOURCE_REPO, POC_SOURCE_COMMIT
#                             the app's source, fetched once into e2e/out/src and passed as --source
#   POC_SOURCE_DIR            the app's source inside the PoC's directory, passed as --source
#   POC_COST                  default cost limit in USD for this PoC (E2E_COST wins)
#   POC_LIVE_ON_REQUEST       1: live runs in CI only when this PoC is named, never with "all" (the workflow)
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
poc="${1:?usage: run_poc.sh POC VARIANT [OUTDIR]}"
variant="${2:?usage: run_poc.sh POC VARIANT [OUTDIR]}"
dir="$here/pocs/$poc"
out="$(mkdir -p "${3:-$here/out/$poc-$variant}" && cd "${3:-$here/out/$poc-$variant}" && pwd)"
mode="${E2E_MODE:-live}"
[ -d "$dir" ] || { echo "no PoC $poc in $here/pocs" >&2; exit 2; }
# shellcheck source=/dev/null
source "$dir/poc.sh"
port_var="POC_PORT_$variant"; port="${!port_var:?variant $variant has no port in poc.sh}"

repo="$(cd "$here/.." && pwd)"
export TARGET="http://127.0.0.1:$port" PORT="$port"
if [ -n "${POC_MARKER:-}" ]; then
  export MARKER_PATH="$POC_MARKER" MARKER_TOKEN="e2e$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
fi
export WINDOW_FROM="$(date -u -d '-5 min' +%Y-%m-%dT%H:%M:%SZ)" WINDOW_UNTIL="$(date -u -d '+3 hours' +%Y-%m-%dT%H:%M:%SZ)"
work="$out/input"; mkdir -p "$work"
for f in scope.yaml identities.yaml; do
  python3 -c 'import os,string,sys; sys.stdout.write(string.Template(open(sys.argv[1]).read()).substitute(os.environ))' \
    "$dir/$f" > "$work/$f"
done
cp "$repo/${POC_ASSESSMENT:-e2e/pocs/$poc/assessment.yaml}" "$work/appsec-assessment.yaml"

name="appsec-e2e-$poc-$variant"
if [ -n "${POC_IMAGE:-}" ]; then
  image="$POC_IMAGE"; docker pull -q "$image" >/dev/null
else
  image="appsec-e2e-$poc:latest"; docker build -q -t "$image" "$dir/app" >/dev/null
fi
docker rm -f "$name" >/dev/null 2>&1 || true
# Host network: the target then reaches the Verifier's callback listener on loopback (SSRF, out-of-band).
docker run -d --name "$name" --network host -e VARIANT="$variant" -e PORT="$port" "$image" >/dev/null
trap 'docker logs "$name" > "$out/target.log" 2>&1 || true; docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
for _ in $(seq 1 60); do
  curl -fs --noproxy '*' -o /dev/null "$TARGET/" && break; sleep 1
done
curl -fs --noproxy '*' -o /dev/null "$TARGET/" || { echo "target did not start" >&2; exit 1; }
if [ -n "${MARKER_TOKEN:-}" ]; then
  # docker cp, not exec: images such as Juice Shop's have no shell. The token never reaches the model.
  printf '%s\n' "$MARKER_TOKEN" > "$out/marker.txt"
  docker cp "$out/marker.txt" "$name:$MARKER_PATH" >/dev/null
  rm -f "$out/marker.txt"
fi
if [ -f "$dir/check.py" ]; then
  python3 "$dir/check.py" "$TARGET" "$variant" | tee "$out/target-check.log"
fi

verify_args_var="POC_VERIFY_ARGS_$variant"
read -r -a verify_args <<< "${!verify_args_var:-}"
category=(); [ -n "${POC_CATEGORY:-}" ] && category=(--category "$POC_CATEGORY")
common=(--assessment "$work/appsec-assessment.yaml" --scope "$work/scope.yaml" --identities "$work/identities.yaml")
if [ -n "${POC_SOURCE_REPO:-}" ]; then
  src="$here/out/src/$poc-${POC_SOURCE_COMMIT:0:12}"
  if [ ! -d "$src/.git" ]; then
    rm -rf "$src"; git init -q "$src"
    git -C "$src" fetch -q --depth 1 "$POC_SOURCE_REPO" "$POC_SOURCE_COMMIT"
    git -C "$src" checkout -q FETCH_HEAD
  fi
  common+=(--source "$src")
fi
if [ -n "${POC_SOURCE_DIR:-}" ]; then common+=(--source "$dir/$POC_SOURCE_DIR"); fi
plan_args=(); [[ " ${verify_args[*]} " == *" --allow-intrusive "* ]] && plan_args=(--allow-intrusive)
profile="${E2E_PROFILE:-anthropic-api}"
model_args=(); [ -n "${E2E_MODEL:-}" ] && model_args=(--model "$E2E_MODEL")
case "$profile" in
  copilot-cli|codex-cli) bound_args=(--max-calls "${E2E_MAX_CALLS:-60}") ;;
  *) bound_args=(--cost-limit "${E2E_COST:-${POC_COST:-3}}") ;;
esac
if [ "$mode" = dry ]; then
  # No model and no key: the files and the test plan offline. check.py above has already exercised the target
  # and its logins. (verify --dry-run is no help here: it checks the model's credentials online.)
  ANTHROPIC_API_KEY=offline-placeholder appsec-verifier preflight "${common[@]}" --profile anthropic-api \
    --offline "${plan_args[@]}" | tee "$out/preflight.log"
  echo "dry run of $poc/$variant done: $out"
  exit 0
fi

# Preflight first: target, the Verifier's own logins and the model, before any money is spent on findings.
if ! appsec-verifier preflight "${common[@]}" "${plan_args[@]}" --profile "$profile" "${model_args[@]}" --non-interactive --yes | tee "$out/preflight.log"; then
  echo "preflight failed; nothing was verified" >&2; exit 1
fi
set +e
appsec-verifier verify "${common[@]}" "${category[@]}" "${verify_args[@]}" --profile "$profile" "${model_args[@]}" \
  --non-interactive --yes "${bound_args[@]}" --screenshots none \
  --output "$out/verification" --overwrite --console-log plain --log-reasoning
status=$?
set -e
echo "verifier exit status: $status" | tee "$out/verifier-exit.txt"
python3 "$here/gaps.py" "$out/verification/verification.yaml" > "$out/gaps.md" || true
set +e
python3 "$here/evaluate.py" "$dir/expected.yaml" "$variant" "$out/verification/verification.yaml" \
  ${E2E_STRICT:+--strict} | tee "$out/evaluation.md"
status=${PIPESTATUS[0]}
set -e
cat "$out/gaps.md"
exit "$status"
