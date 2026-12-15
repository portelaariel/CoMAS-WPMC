#!/usr/bin/env bash
set -euo pipefail

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ $# -gt 1 ]]; then
  printf 'Usage: bash scripts/pull_models.sh [reference|portable]\n' >&2
  exit 2
fi
export WPMC_PROFILE="${1:-${WPMC_PROFILE:-reference}}"
command -v ollama >/dev/null || {
  printf 'Install Ollama on this machine and start its local service first.\n' >&2
  exit 1
}
models="$(python3 -B "$root/benchmark/preflight.py" models)"
printf 'Downloading the models for profile: %s\n' "$WPMC_PROFILE"
while IFS= read -r model; do
  ollama pull "$model"
done <<< "$models"
python3 -B "$root/benchmark/preflight.py" check
