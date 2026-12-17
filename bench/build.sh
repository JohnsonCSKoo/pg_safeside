#!/bin/bash
# Run as pgdev. Builds the release package against the bench pg_config (never the pgrx install).
set -euo pipefail
. ~/.cargo/env
export CARGO_TARGET_DIR=/home/pgdev/target/pg_safeside-bench
cd "$(dirname "$0")/../pg_safeside"
# cargo decides freshness by file mtime; sources checked out or copied with old timestamps would be skipped
find src Cargo.toml -type f -exec touch {} +
cargo pgrx package --pg-config /usr/lib/postgresql/17/bin/pg_config
echo "package: $CARGO_TARGET_DIR/release/pg_safeside-pg17"
find "$CARGO_TARGET_DIR/release/pg_safeside-pg17" -type f
