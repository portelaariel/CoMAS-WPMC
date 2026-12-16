#!/usr/bin/env bash
set -euo pipefail

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
# Accept the old arguments so existing installation commands still work.
if [[ $# -gt 1 || ( $# -eq 1 && "$1" != reference && "$1" != portable ) ]]; then
  printf 'Usage: bash scripts/pull_models.sh\n' >&2
  exit 2
fi
command -v ollama >/dev/null || {
  printf 'Install Ollama on this machine and start its local service first.\n' >&2
  exit 1
}
models="$(python3 -B "$root/benchmark/preflight.py" models)"
printf 'Downloading the CoMAS-WPMC models.\n'
while IFS= read -r model; do
  ollama pull "$model"
done <<< "$models"
python3 -B "$root/benchmark/preflight.py" check
