# Build environment

Build and test run inside WSL2 (Ubuntu 24.04) as the non-root user `pgdev`.

## Versions

| Component | Version |
|---|---|
| pgrx / cargo-pgrx | 0.20.1 (supports PG15-PG19; PG17 and PG18 both OK; we target PG17) |
| wasmtime | 51.0.1 stable (MSRV 1.97; 52.0.0 is only rc) |
| Postgres | 17.12 (pgrx-managed, `~/.pgrx/17.12/pgrx-install`) |
| rustc | stable 1.100.1 (pgrx 0.20.1 needs >= 1.99.1), plus `wasm32-unknown-unknown` |
| Tools | wabt (`wat2wasm`), binaryen (`wasm-opt`), clang/libclang, ccache |

## Why WSL, not native Windows

pgrx lists x86_64 Windows as tested (MSVC + LLVM, EDB prebuilt PG), but it is
the least-trodden path: PG must come from EDB binaries, `cargo pgrx run/test`
need Windows-specific setup, and Wasmtime/PG extension symbol export is far
smoother on Linux. Linux also matches deployment targets. Builds from `/mnt/c`
are slow, so artifacts go to the WSL ext4 disk via `CARGO_TARGET_DIR`.

## One-time setup (already done on this machine)

As root in WSL:

    apt-get update && apt-get install -y build-essential pkg-config libclang-dev clang \
      libreadline-dev zlib1g-dev flex bison libxml2-dev libxslt-dev libssl-dev \
      libicu-dev git ccache wabt binaryen curl ca-certificates
    useradd -m -s /bin/bash pgdev

As pgdev:

    curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain stable \
      -t wasm32-unknown-unknown
    . ~/.cargo/env
    cargo install --locked cargo-pgrx --version 0.20.1
    cargo pgrx init --pg17 download      # builds PG 17.12 in ~/.pgrx, a few minutes
    git config --global --add safe.directory /mnt/c/projects/pg_safeside

Smoke-tested with a throwaway `cargo pgrx new` + `cargo pgrx test pg17` (passed).

## Running commands in the repo

From Git Bash on Windows (repo is /mnt/c/projects/pg_safeside in WSL):

    wsl -d Ubuntu-24.04 -u pgdev -- bash -lc '. ~/.cargo/env; export CARGO_TARGET_DIR=/home/pgdev/target/pg_safeside; cd /mnt/c/projects/pg_safeside && <command>'

Do not interpolate `$PATH` in the outer shell; Windows PATH entries contain
spaces and parentheses. Pipe output through `tr -d '\0'` if garbled.

Inside that shell (cd to the crate dir):

    cargo build                    # plain build
    cargo pgrx test pg17           # run #[pg_test] and unit tests
    cargo pgrx run pg17            # builds, installs, opens psql on pgrx PG17
    cargo pgrx install --pg-config ~/.pgrx/17.12/pgrx-install/bin/pg_config

In `cargo pgrx run pg17`, use `CREATE EXTENSION pg_safeside;`. Test PG data lives
in `~/.pgrx/data-17` (run) and `target/pgrx-test-data-*` (test).

## Notes

- Docker is not used. pgdev has read/write access to /mnt/c/projects/pg_safeside.
- WSL git there needs the `safe.directory` entry above; prefer running git from Windows.
- Compile `.wat` fixtures with `wat2wasm x.wat -o x.wasm`; optimise with `wasm-opt -O2`.
