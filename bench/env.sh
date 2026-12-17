# Shared environment for the bench scripts (source me). Runs inside WSL as pgdev.
export PGBIN=/usr/lib/postgresql/17/bin
export PGDATA=/home/pgdev/bench-data
export PGPORT=55417
export PGHOST=/home/pgdev/bench-sock
export PGUSER=pgdev
export PGDATABASE=bench
export PATH="$PGBIN:$PATH"
BENCH_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WORK=/home/pgdev/bench-work        # compiled guests, raw logs (not in the repo)
RESULTS="${RESULTS_DIR:-$BENCH_DIR/results}"
mkdir -p "$WORK" "$RESULTS"
FUEL=10000000000
