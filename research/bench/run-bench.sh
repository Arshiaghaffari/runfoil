#!/usr/bin/env bash
# Runfoil benchmark harness (wrapper around run_bench.py, Python 3.8+ standard library only).
#
# Usage: research/bench/run-bench.sh --cli PATH [--out DIR] [--quick] [more options]
#
#   --cli PATH   runfoil binary to measure (build it with: cargo build --release --locked -p runfoil)
#   --out DIR    results directory to create (must not exist or be empty);
#                default ./runfoil-bench-<UTC timestamp>
#   --quick      smallest dataset size only, 3 measured runs
#   --help       every option (sizes, runs, warm-up, work directory, timeout, labels)
#
# Exit status: 0 every measurement completed as expected; 1 at least one measurement
# failed or was skipped (see summary.md); 2 usage or environment error.
# See research/bench/README.md for the method and the timing boundary.
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)

if ! command -v python3 >/dev/null 2>&1; then
    printf 'run-bench.sh: python3 is required (standard library only)\n' >&2
    exit 2
fi
if ! python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 8) else 1)'; then
    printf 'run-bench.sh: python3 3.8 or newer is required\n' >&2
    exit 2
fi

# -I: isolated mode (no user site-packages, no PYTHON* variables, script directory not on sys.path).
exec python3 -I "$here/run_bench.py" "$@"
