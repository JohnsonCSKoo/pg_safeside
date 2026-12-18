# Build and test guide

`pg_safeside` builds and runs on Linux (native Linux or WSL2 on Windows). Native Windows builds are not supported here: pgrx on Windows/MSVC requires EDB binaries and extra symbol-export setup, and the A14 `RLIMIT_AS` SQL memory cap (`memlimit.rs`) is Linux-only (a no-op on other OSes).

## Tested versions

| Component | Version |
|---|---|
| `pgrx` / `cargo-pgrx` | `0.20.1` (pinned in `pg_safeside/Cargo.toml`; default feature `pg17`) |
| `wasmtime` | `51.0.1` (pinned; features `runtime`, `cranelift`, `std` only) |
| `wasmparser` | `0.263.0` (pinned) |
| PostgreSQL | `17.12` (pgrx-managed or system PG 17) |
| `rustc` | `1.100.1` (`pgrx 0.20.1` requires `>= 1.99.1`), plus target `wasm32-unknown-unknown` |
| Tools | `wabt` (`wat2wasm`), `binaryen` (`wasm-opt`), `clang` / `libclang-dev`, `ccache` |

## Setup on plain Linux (Debian / Ubuntu)

Run as a **non-root** user (PostgreSQL refuses to run as root). Install system dependencies with `sudo`:

```bash
sudo apt-get update && sudo apt-get install -y \
  build-essential pkg-config libclang-dev clang \
  libreadline-dev zlib1g-dev flex bison libxml2-dev libxslt-dev libssl-dev \
  libicu-dev git ccache wabt binaryen curl ca-certificates
```

Install Rust, `cargo-pgrx`, and initialize a pgrx-managed PostgreSQL 17 instance:

```bash
curl -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal \
  --default-toolchain stable -t wasm32-unknown-unknown
. "$HOME/.cargo/env"
cargo install --locked cargo-pgrx --version 0.20.1
cargo pgrx init --pg17 download
```

`cargo pgrx init --pg17 download` builds PostgreSQL 17 under `~/.pgrx/` (a few minutes). If you already have system PostgreSQL 17 with development headers (`postgresql-server-dev-17`), you can point pgrx at it instead with `cargo pgrx init --pg17 /usr/lib/postgresql/17/bin/pg_config`.

## Additional setup for WSL2 (Windows hosts)

1. If your WSL distro runs as `root` by default, create a non-root user for PostgreSQL and builds:

   ```bash
   useradd -m -s /bin/bash pgdev
   ```

2. Put `CARGO_TARGET_DIR` on the Linux ext4 filesystem (for example, `export CARGO_TARGET_DIR="$HOME/target/pg_safeside"`). Building directly on `/mnt/c/...` is very slow.
3. If the git checkout lives on the Windows filesystem, mark it safe for Linux `git`:

   ```bash
   git config --global --add safe.directory /mnt/c/path/to/pg_safeside
   ```

4. When invoking WSL from Windows (PowerShell or Git Bash), do not interpolate the Windows `$PATH` into the WSL command (Windows paths often contain spaces and parentheses). Example from PowerShell:

   ```powershell
   wsl -d Ubuntu-24.04 -u pgdev -- bash -lc '. ~/.cargo/env; export CARGO_TARGET_DIR="$HOME/target/pg_safeside"; cd /mnt/c/path/to/pg_safeside/pg_safeside && cargo pgrx test pg17'
   ```

## Building and running tests

All `cargo` commands run inside `pg_safeside/`:

```bash
cd pg_safeside

# Debug build
cargo build

# Release build
cargo build --release

# Run all 101 #[pg_test] tests (automatically preloads pg_safeside via pg_test::postgresql_conf_options)
cargo pgrx test pg17
```

You can also run the wrapper script from the repository root:

```bash
./scripts/ci.sh
```

`scripts/ci.sh` runs `cargo fmt --check`, `cargo clippy`, and `cargo pgrx test pg17`. Formatting and clippy issues only warn; any test failure exits non-zero. Extra arguments are forwarded to `cargo pgrx test pg17` (for example, `./scripts/ci.sh rt_h1` to filter tests).

## Installing and running interactively

**`wasm_run` refuses to execute (SQLSTATE `55000`) unless `pg_safeside` is loaded via `shared_preload_libraries`.**

### With `cargo pgrx run`

`cargo pgrx run pg17` uses the pgrx-managed data directory (`~/.pgrx/data-17`). Add `pg_safeside` to its `postgresql.conf` before calling `wasm_run`:

```bash
# Once, after the first `cargo pgrx run pg17` creates ~/.pgrx/data-17:
echo "shared_preload_libraries = 'pg_safeside'" >> ~/.pgrx/data-17/postgresql.conf
cargo pgrx stop pg17
cargo pgrx run pg17
```

Then inside `psql`:

```sql
CREATE EXTENSION pg_safeside;
```

### Installing into an existing PostgreSQL 17 cluster

```bash
cd pg_safeside
cargo pgrx install --release --pg-config /path/to/pg_config
```

Or build a relocatable package directory with `cargo pgrx package --pg-config /path/to/pg_config` (this is how `bench/build.sh` builds against a separate PGDG Postgres 17 install).

After installing the shared library and extension SQL/control files:

1. Add `shared_preload_libraries = 'pg_safeside'` to `postgresql.conf`.
2. Restart PostgreSQL.
3. Run `CREATE EXTENSION pg_safeside;` in the target database as a superuser.

## Compiling guest `.wat` files

The test suite compiles `pg_safeside/guests/*.wat` automatically using the Rust `wat` crate (enabled under feature `pg_test`). To assemble standalone `.wat` modules from the command line:

```bash
wat2wasm guest.wat -o guest.wasm
wasm-opt -O2 guest.wasm -o guest.opt.wasm   # optional
```
