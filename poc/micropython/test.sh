#!/bin/bash
# test.sh: build every scripts/*.py and run test.sql against the bench cluster (run as the bench cluster's owner).
# It drops and recreates schema x and truncates os.audit in that database: use a scratch cluster only.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
OUTDIR="${OUTDIR:-$HOME/mpy-poc}"
export PGHOST="${PGHOST:-$HOME/bench-sock}" PGPORT="${PGPORT:-55417}" PGDATABASE="${PGDATABASE:-bench}"
mkdir -p "$OUTDIR"
for s in "$HERE"/scripts/*.py; do
  n=$(basename "$s" .py)
  "$HERE/build.sh" "$s" "$OUTDIR/$n.wasm" >/dev/null
  rm -f "$OUTDIR/$n.wasm.raw"
done
BUILD="$HOME/wasmlab/mpy/build-bigheap" HEAP_BYTES=83886080 "$HERE/build.sh" "$HERE/scripts/d3e_alloc.py" "$OUTDIR/big_heap.wasm" >/dev/null; rm -f "$OUTDIR/big_heap.wasm.raw"
ls -l "$OUTDIR"/*.wasm
bash "$REPO/bench/cluster.sh" status >/dev/null || bash "$REPO/bench/cluster.sh" start
stdbuf -o0 -e0 psql -X -v dir="$OUTDIR" -f "$HERE/test.sql"
# timing in a fresh session: first call is cold
stdbuf -o0 -e0 psql -X -v dir="$OUTDIR" -f "$HERE/timing.sql"
psql -X -q -c 'DROP SCHEMA x CASCADE' 2>&1 | grep -v NOTICE || true
