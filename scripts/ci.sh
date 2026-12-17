#!/usr/bin/env bash
# Build + test pg_safeside. Run inside WSL as the build user (pgdev):
#   wsl -d Ubuntu-24.04 -u pgdev -- bash -lc '/mnt/c/projects/pg_safeside/scripts/ci.sh'
# fmt/clippy problems only warn; a test failure makes the script exit non-zero.
set -u
. "$HOME/.cargo/env" 2>/dev/null || true
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/target/pg_safeside}"
cd "$(dirname "$0")/../pg_safeside" || exit 2

fmt=ok; clippy=ok; tests=ok
echo "== cargo fmt --check"
cargo fmt --check || fmt=WARN
echo "== cargo clippy"
cargo clippy 2>&1 || clippy=WARN
echo "== cargo pgrx test pg17"
cargo pgrx test pg17 "$@" || tests=FAIL

echo
echo "=========== summary ==========="
echo "fmt:    $fmt"
echo "clippy: $clippy"
echo "tests:  $tests"
[ "$tests" = ok ] || exit 1
