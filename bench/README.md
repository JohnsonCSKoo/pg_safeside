# pg_safeside benchmarks

This directory holds the benchmark harness, guest modules, SQL drivers, standalone Wasmtime microbenchmark (`engine-bench`), and raw measurement logs. Analysis and tables are in [docs/bench.md](../docs/bench.md).

The harness runs against a **separate** PGDG PostgreSQL 17 installation so it never modifies a pgrx-managed install (`~/.pgrx/`). The shell scripts are written for Debian/Ubuntu (or WSL2 Ubuntu 24.04) using user `pgdev`, `/usr/lib/postgresql/17`, and `/home/pgdev/bench-*`. On another Linux host, adjust the paths in `env.sh`, `build.sh`, `install.sh`, `cluster.sh`, and `build_engine_bench.sh` as needed.

| Item | Default in scripts |
|---|---|
| PostgreSQL | 17.12 from apt.postgresql.org (`postgresql-17`, `postgresql-server-dev-17`) in `/usr/lib/postgresql/17` |
| Cluster | `/home/pgdev/bench-data`, port `55417`, unix socket `/home/pgdev/bench-sock` (no TCP) |
| Extension build | `cargo pgrx package --pg-config /usr/lib/postgresql/17/bin/pg_config` (release profile: `opt-level = 3`, fat LTO, 1 CGU), `CARGO_TARGET_DIR=/home/pgdev/target/pg_safeside-bench` |
| Database | `bench` (`pg_safeside`, `pg_stat_statements`, schema `bench`, non-superuser role `bench_user`) |

## One-time setup

1. Install PGDG PostgreSQL 17 (without creating a default cluster) and `perf` (as `root`):

   ```bash
   bash bench/setup_root.sh
   ```

2. Build the release package (as the non-root build user, e.g. `pgdev`, ~2 minutes):

   ```bash
   bash bench/build.sh
   ```

3. Copy the packaged extension files into `/usr/lib/postgresql/17` and `/usr/share/postgresql/17` (as `root`):

   ```bash
   bash bench/install.sh
   ```

   Re-run steps 2 and 3 after any change to `pg_safeside/src/**`, then restart the cluster (the library is preloaded). If the extension SQL schema changes, stop the cluster, remove `$PGDATA`, and re-run step 4.

4. Initialize the benchmark cluster (runs `initdb`, writes `postgresql.conf`, loads `bench/sql/init.sql`, and stops the cluster):

   ```bash
   bash bench/cluster.sh init
   ```

   Key `postgresql.conf` settings: `shared_preload_libraries = 'pg_safeside,pg_stat_statements'`, `shared_buffers = 512MB`, `synchronous_commit = off`, `fsync = on`, `autovacuum = off`, `pg_stat_statements.track = all`, `listen_addresses = ''`.

On Windows with WSL2, invoke each script with `wsl -d Ubuntu-24.04 -u <pgdev|root> -- bash /mnt/c/<repo>/bench/<script>`. From Git Bash, wrap with `powershell.exe -c '...'` so Git Bash does not rewrite `/mnt/...` paths, and do not interpolate Windows `$PATH`.

## Running the benchmarks

```bash
bash bench/cluster.sh start
bash bench/run.sh load                      # compile guests and populate bench.mods
bash bench/run.sh                           # load, cold, warm, breakdown, sql, fuel, conc
bash bench/run.sh coldhost plancache        # extra cold-start and ResetPlanCache experiments
bash bench/build_engine_bench.sh            # standalone Wasmtime harness (no Postgres)

# Profiling steps (run as root for kernel samples; requires perf and strace):
bash bench/run.sh perf coldperf strace

bash bench/cluster.sh stop
```

Interactive `psql`:

```bash
psql -h /home/pgdev/bench-sock -p 55417 -U pgdev bench
```

## Re-running after a code change

- `bench/build.sh` touches `pg_safeside/src` and `pg_safeside/Cargo.toml` before calling `cargo pgrx package` so old checkout mtimes cannot silently skip recompilation.
- Set `RESULTS_DIR=/path/to/dir` to write outputs outside `bench/results/` (the baseline).
- Verify the active library before measuring (for example, `psql -c 'SHOW pg_safeside.module_cache_mb'`).

## Files

| Path | Purpose |
|---|---|
| `env.sh` | Shared paths, port, socket, `WORK`, `RESULTS`, and `FUEL` |
| `setup_root.sh` | Installs PGDG Postgres 17 (no default cluster) and `linux-tools` (`perf`) |
| `build.sh` | Touches sources and runs `cargo pgrx package` against `/usr/lib/postgresql/17/bin/pg_config` |
| `install.sh` | Copies packaged `pg_safeside.so` and extension files into `/usr/{lib,share}/postgresql/17` |
| `cluster.sh` | `init \| start \| stop \| status` for the benchmark cluster |
| `run.sh` | Driver for steps `load cold coldhost warm breakdown sql fuel conc plancache perf coldperf strace` |
| `build_engine_bench.sh` | Builds and runs `engine-bench` against `$WORK/{trivial,big,loop10m}.wasm` |
| `engine-bench/` | Standalone Wasmtime 51.0.1 harness with the same `Config` and A12 pre-pass as `engine.rs` |
| `guests/` | `trivial.wat`, `loop10m.wat`, `sql_n.wat.in`, `sql_n_alloc.wat.in`, `gen_big.py` (~100 KB module) |
| `sql/` | `init.sql` plus `pgbench` and `psql` drivers (`warm.sql`, `cold*.sql`, `lookup.sql`, `sha_only.sql`, `hostsim.sql`, `plancache.sql`) |
| `stats.py`, `perf_cat.py` | Median/p95/p99 latency summaries and `perf report` category aggregator |
| `results/` | Raw tab-separated summaries from the initial baseline |
| `results_before_rerun/` | Same-session baseline re-run |
| `results_after/` | Raw summaries for the optimized code (`conc_rerun.txt` replaces the stalled `conc` run) |
| `results_after_step1_cache/`, `results_after_step2_prepared/` | Per-step warm and cold summaries for O1 and O3 |

## Method summary

- Guests are compiled with `wat2wasm` and stored as `bytea` in `bench.mods`, so every `wasm_run` benchmark includes the table lookup (`lookup.sql` measures that baseline separately).
- Warm tests use `pgbench -n -M simple -l` with persistent connections, discarding the first 20 transactions; every transaction commits with `synchronous_commit = off` (except the explicit `synchronous_commit = on` case).
- Cold tests run 300 fresh `psql` sessions with `\timing` around the statement (excluding backend fork/auth and postmaster `dlopen`).
- Timing runs set `pg_stat_statements.track = none`; only `breakdown` enables `track = all`.
