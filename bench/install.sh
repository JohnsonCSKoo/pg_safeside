#!/bin/bash
# Run as root in WSL. Copies the packaged files into the PGDG install (not ~/.pgrx).
set -euo pipefail
PKG=/home/pgdev/target/pg_safeside-bench/release/pg_safeside-pg17
cp -v "$PKG"/usr/lib/postgresql/17/lib/pg_safeside.so /usr/lib/postgresql/17/lib/
cp -v "$PKG"/usr/share/postgresql/17/extension/pg_safeside* /usr/share/postgresql/17/extension/
