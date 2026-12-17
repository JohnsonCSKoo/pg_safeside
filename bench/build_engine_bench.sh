#!/bin/bash
# Run as pgdev. Builds and runs the stand-alone wasmtime harness against the compiled guests.
set -euo pipefail
. ~/.cargo/env
export CARGO_TARGET_DIR=/home/pgdev/target/engine-bench
cd "$(dirname "$0")/engine-bench"
cargo build --release 2>&1 | tail -3
W=/home/pgdev/bench-work
"$CARGO_TARGET_DIR/release/engine-bench" $W/trivial.wasm $W/big.wasm $W/loop10m.wasm | tee ../results/engine_bench.txt
