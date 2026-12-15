#!/usr/bin/env bash
set -euo pipefail

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"
check_only=false
audit_options=()
for option in "$@"; do
  case "$option" in
    --check) check_only=true ;;
    --evidence-only) audit_options+=(--evidence-only) ;;
    --help|-h)
      printf '%s\n' 'Usage: bash scripts/run_wpmc.sh [--check] [--evidence-only]' \
        'WPMC_PROFILE=reference|portable selects the model set.' \
        '--check validates the host and model endpoint without running the benchmark.' \
        '--evidence-only skips model-written explanations after the benchmark.'
      exit 0
      ;;
    *) printf 'Unknown option: %s\n' "$option" >&2; exit 2 ;;
  esac
done
[[ "$(uname -s)" == Linux ]] || { printf 'Run this script on the Linux Mininet host.\n' >&2; exit 1; }
for tool in docker ovs-vsctl ovs-ofctl mn iperf3 ip ping python3 flock sudo; do
  command -v "$tool" >/dev/null || { printf 'Missing command: %s\n' "$tool" >&2; exit 1; }
done
python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else "Python 3.9 or newer is required.")'
url="${WPMC_OLLAMA_URL:-http://127.0.0.1:11434}"
export WPMC_PROFILE="${WPMC_PROFILE:-reference}"
export PYTHONPATH="$root${PYTHONPATH:+:$PYTHONPATH}"

printf '\n=== HOST AND MODEL PREFLIGHT ===\n'
if [[ -n "${DOCKER_CONTEXT:-}" || -z "${DOCKER_HOST:-}" ]]; then
  endpoint="$(docker context inspect --format '{{(index .Endpoints "docker").Host}}')"
else
  endpoint="$DOCKER_HOST"
fi
[[ "$endpoint" == unix:///* ]] ||
  { printf 'Use a local Docker Unix socket on the Mininet host.\n' >&2; exit 1; }
engine="$(docker info --format '{{.OSType}}|{{.OperatingSystem}}|{{json .SecurityOptions}}')" || {
  printf 'Start Docker Engine and verify permission with docker info. See the installation guide.\n' >&2
  exit 1
}
if [[ "$engine" != linux\|* || "$engine" == *"Docker Desktop"* || "$engine" == *"name=rootless"* ]]; then
  printf 'Use rootful Docker Engine directly on the Linux Mininet host.\n' >&2
  exit 1
fi
python3 -B benchmark/preflight.py check --ollama-url "$url"
sudo -v
bridges="$(sudo -n ovs-vsctl --timeout=4 list-br)"
if grep -Eq '^wm[[:xdigit:]]{4}s[0-9]+$' <<< "$bridges"; then
  printf 'Existing WPMC-shaped OVS bridges need an ownership check.\n%s\n' "$bridges" >&2
  exit 1
fi
if [[ "$(uname -m)" == aarch64 ]]; then
  default_etcd="quay.io/coreos/etcd@sha256:d967d98a12dc220a1a290794711dba7eba04b8ce465e12b02383d1bfbb33e159"
else
  default_etcd="quay.io/coreos/etcd:v3.5.16"
fi
etcd="${WPMC_ETCD_IMAGE:-$default_etcd}"
printf 'Host architecture: %s\nETCD image: %s\n' "$(uname -m)" "$etcd"
if $check_only; then
  printf 'Preflight passed. No images or trial resources were created.\n'
  exit 0
fi

# Keep the existing lock path on machines with the previous WPMC installation.
lock_path="${XDG_CACHE_HOME:-$HOME/.cache}/comas-wpmc/lab.lock"
if [[ -d "$HOME/comas-demo-wpmc/laboratorio" ]]; then
  lock_path="$HOME/comas-demo-wpmc/laboratorio/laboratorio.lock"
fi
mkdir -p "${lock_path%/*}"
exec 9>>"$lock_path"
flock -n 9 || { printf 'Another WPMC run is active.\n' >&2; exit 1; }

commit=""
if command -v git >/dev/null &&
   [[ "$(git rev-parse --show-toplevel 2>/dev/null || true)" == "$root" ]]; then
  commit="$(git rev-parse --verify HEAD)"
  test -z "$(GIT_OPTIONAL_LOCKS=0 git status --porcelain --untracked-files=no)" ||
    { printf 'Commit tracked source changes before running the benchmark.\n' >&2; exit 1; }
fi

mkdir -p "$root/results"
run_root="$(mktemp -d "$root/results/run.XXXXXXXX")"
tag="${run_root##*.}"
export WPMC_TRIAL_PATH="$run_root/trials"
export WPMC_IMAGE_MANIFEST="$run_root/images.json"
export WPMC_COMMIT="$commit"
export WPMC_ENVIRONMENT="$run_root/environment.json"
printf '\n=== BUILD FOUR CoMAS SERVICES ===\n'
build() {
  docker build --tag "comas-wpmc/$1:$tag" --file "$2" "$3"
}
build predictor "$root/Dockerfile.flow_predictor" "$root"
build switch "$root/rest_client/Dockerfile" "$root/rest_client"
build ryu "$root/ryu_apps/Dockerfile" "$root/ryu_apps"
build blocker "$root/flow_blocker/Dockerfile" "$root/flow_blocker"
docker pull "$etcd"
python3 -B - "$tag" "$etcd" <<'PY'
import json
import os
from pathlib import Path
import platform
import subprocess
import sys

def command(*args):
    result = subprocess.run(args, text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, timeout=15, check=True)
    return result.stdout.strip()


tag, etcd = sys.argv[1:]
images = {role: f"comas-wpmc/{role}:{tag}" for role in ("predictor", "switch", "ryu", "blocker")}
images["etcd"] = etcd
resolved = {role: command("docker", "image", "inspect", "--format", "{{.Id}}", image)
            for role, image in images.items()}
Path(os.environ["WPMC_IMAGE_MANIFEST"]).write_text(json.dumps(resolved, indent=2) + "\n")
environment = {
    "architecture": platform.machine(),
    "kernel": platform.release(),
    "python": platform.python_version(),
    "docker_engine": command("docker", "version", "--format", "{{.Server.Version}}"),
    "mininet": command("mn", "--version"),
    "ovs": command("ovs-vsctl", "--version").splitlines()[0],
    "etcd_reference": etcd,
}
Path(os.environ["WPMC_ENVIRONMENT"]).write_text(json.dumps(environment, indent=2) + "\n")
PY
bash "$root/scripts/test_runtime_image.sh" "comas-wpmc/predictor:$tag"
sudo -v

printf '\n=== FRESH MININET BENCHMARK ===\n'
python3 -Bu benchmark/launch.py --ollama-url "$url" | tee "$run_root/benchmark.log"
summary="$(sed -n 's/^\[FINAL\] //p' "$run_root/benchmark.log" | tail -1)"
trial="${summary%/*}"
[[ "$trial" == "$WPMC_TRIAL_PATH/benchmark-"* && "$summary" == "$trial/summary.json" && -s "$summary" ]]
exec 9>&-

printf '\n=== POST-RUN AUDIT ===\n'
python3 -Bu benchmark/launch.py --report "$(basename "$trial")" > "$run_root/benchmark.txt"
status=0
python3 -Bu benchmark/audit.py "$trial" "$url" "${audit_options[@]}" | tee "$run_root/audit.txt" || status=$?
{ cat "$run_root/benchmark.txt"; printf '\n'; cat "$run_root/audit.txt"; } > "$run_root/results.txt"
printf '\nResults: %s/results.txt\n' "$run_root"
exit "$status"
