#!/usr/bin/env bash
# One-command Runfoil lab: runs the 15 scenarios under research/lab/scenarios/ against a
# runfoil binary and writes results.json and results.md.
#
#   research/run-lab.sh --cli PATH [--out DIR] [run_lab.py options...]
#
# Thin wrapper around research/lab/run_lab.py (python3, standard library only). Every
# argument is passed through unchanged; see `research/run-lab.sh --help`.
# Exit status: 0 every scenario passed; 1 at least one scenario failed or was blocked;
# 2 usage or environment error.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
runner="$here/lab/run_lab.py"

if ! command -v python3 >/dev/null 2>&1; then
  echo "run-lab: error: python3 is required (standard library only)" >&2
  exit 2
fi
if [[ ! -f "$runner" ]]; then
  echo "run-lab: error: runner not found next to this script (lab/run_lab.py)" >&2
  exit 2
fi

# -I: isolated mode (ignore PYTHON* variables and user site-packages, and do not put the
# current directory on sys.path), so nothing outside the runner is imported implicitly.
exec python3 -I "$runner" "$@"
