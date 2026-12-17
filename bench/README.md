# pg_safeside benchmarks

Everything runs in WSL2 (Ubuntu 24.04) against a **separate** PGDG Postgres 17 install, so it never
touches the pgrx-managed install in `~/.pgrx/17.12` or `~/.pgrx/config.toml` (no `cargo pgrx init`,
no `cargo pgrx run/test/install`). Results and analysis: `docs/bench.md`.

| Item | Value |
|---|---|
| Postgres | 17.12 from apt.postgresql.org (`postgresql-17`, `postgresql-server-dev-17`), binaries in `/usr/lib/postgresql/17` |
| Cluster | `/home/pgdev/bench-data`, owner `pgdev`, port 55417, unix socket in `/home/pgdev/bench-sock` (no TCP) |
| Extension | `cargo pgrx package --pg-config /usr/lib/postgresql/17/bin/pg_config`, release profile (opt 3, fat LTO, 1 CGU), `CARGO_TARGET_DIR=/home/pgdev/target/pg_safeside-bench` |
| Database | `bench` (extension `pg_safeside`, `pg_stat_statements`, schema `bench` holding the compiled guests) |

## One-time setup

1. As root (installs PGDG Postgres 17 without creating a default cluster, plus `perf`):

       wsl -d Ubuntu-24.04 -u root -- bash /mnt/c/projects/pg_safeside/bench/setup_root.sh

2. Build the release package (about 2 minutes) as pgdev:

       wsl -d Ubuntu-24.04 -u pgdev -- bash /mnt/c/projects/pg_safeside/bench/build.sh

3. Copy the artifacts into the bench install (root; only writes `pg_safeside*` files under
   `/usr/lib/postgresql/17` and `/usr/share/postgresql/17`):

       wsl -d Ubuntu-24.04 -u root -- bash /mnt/c/projects/pg_safeside/bench/install.sh

   Redo steps 2 and 3 after every change to `pg_safeside/src/**`. Restart the cluster afterwards (the
   library is preloaded). The extension SQL is baked into the install script, so for a schema change
   run `cluster.sh stop`, delete `/home/pgdev/bench-data` and `init` again.

4. Create the cluster (initdb, config, `CREATE EXTENSION`, roles, helper objects, then stops it):

       wsl -d Ubuntu-24.04 -u pgdev -- bash /mnt/c/projects/pg_safeside/bench/cluster.sh init

   `postgresql.conf` additions: `shared_preload_libraries = 'pg_safeside,pg_stat_statements'`
   (required: `wasm_run` refuses otherwise), `shared_buffers = 512MB`, `synchronous_commit = off`,
   `autovacuum = off`, `pg_stat_statements.track = all`, no TCP.

From Git Bash use `powershell.exe -c 'wsl -d Ubuntu-24.04 -u pgdev -- bash ...'` (Git Bash rewrites
`/mnt/...` paths otherwise). Do not interpolate the Windows `$PATH`.

## Start, run, stop

    wsl -d Ubuntu-24.04 -u pgdev -- bash /mnt/c/projects/pg_safeside/bench/cluster.sh start
    wsl -d Ubuntu-24.04 -u pgdev -- bash /mnt/c/projects/pg_safeside/bench/run.sh load           # compile guests, fill bench.mods
    wsl -d Ubuntu-24.04 -u pgdev -- bash /mnt/c/projects/pg_safeside/bench/run.sh                # cold warm breakdown sql fuel conc
    wsl -d Ubuntu-24.04 -u root  -- bash /mnt/c/projects/pg_safeside/bench/run.sh perf coldperf strace   # profiles; root for kernel samples (needs perf, strace)
    wsl -d Ubuntu-24.04 -u pgdev -- bash /mnt/c/projects/pg_safeside/bench/run.sh coldhost plancache    # extra cold-start and plan-cache experiments
    wsl -d Ubuntu-24.04 -u pgdev -- bash /mnt/c/projects/pg_safeside/bench/cluster.sh stop       # leave it stopped

Interactive: `psql -h /home/pgdev/bench-sock -p 55417 -U pgdev bench`.

## Files

| Path | Purpose |
|---|---|
| `run.sh` | driver; one step per benchmark (`load cold coldhost warm breakdown sql fuel conc plancache perf coldperf strace`); raw summaries go to `results/` |
| `guests/*.wat`, `guests/*.wat.in` | guest sources: `trivial` (returns 42), `loop10m`, templates `sql_n` / `sql_n_alloc` (N calls to `sys_sql`; the `_alloc` one exports `sys_alloc` so results are marshalled into guest memory); `gen_big.py` generates the ~100 KB module |
| `sql/*.sql` | pgbench / psql scripts (`warm.sql` is the standard call: `wasm_run((SELECT bytes FROM bench.mods WHERE name = :mod), 'run', :fuel)`) |
| `stats.py`, `perf_cat.py` | median / p95 / p99 summary; perf report to category aggregation |
| `engine-bench/` | stand-alone wasmtime harness (same version and `Config` as `engine.rs`, no Postgres) for the compile / instantiate / fuel split; `cd bench/engine-bench && cargo run --release -- trivial.wasm big.wasm loop10m.wasm` (compiled guests are in `/home/pgdev/bench-work/`) |
| `results/` | raw summaries of the baseline run (tab separated) |

## Method notes

- Guests are assembled with `wat2wasm` and stored as `bytea` in `bench.mods`, so the module is fetched
  inside the same statement (`lookup.sql` measures that cost alone; it is part of every `wasm_run` number).
- Warm numbers: `pgbench -n -M simple -l` (per-transaction latency log), one persistent connection per
  client, first 20 transactions discarded; median / p95 / p99 computed from the log. Throughput is
  pgbench's `tps`. Every call is its own transaction, so each one commits (`synchronous_commit = off`).
- Cold numbers: one fresh `psql` process per sample (300 samples); `\timing` around the first
  `wasm_run` of the session. Backend start-up (fork, auth) is excluded; the library is already loaded
  by the postmaster, so there is no `dlopen` in the number.
- Timing runs set `pg_stat_statements.track = none`; only the `breakdown` step turns on `track = all`.
- Caller is the `pgdev` superuser unless stated; `bench_user` (member of `safeside_user`) is used for the
  non-superuser comparison.

## Re-running after a code change

- `bench/build.sh` touches the sources before `cargo pgrx package`: cargo judges freshness by mtime, and a checkout older than the previous build would otherwise be skipped and the old library benchmarked (this happened once, see docs/bench.md "After optimization").
- Set `RESULTS_DIR=/path` to write the raw summaries somewhere other than `bench/results/` (the baseline). Directories used for the optimization run: `results_after/` (final code; `conc_rerun.txt` replaces the stalled `conc` data point), `results_after_step1_cache/` and `results_after_step2_prepared/` (warm and cold only, per step) and `results_before_rerun/` (old code, same session).
- Check that the installed library is the new one before measuring: `psql -c 'SHOW pg_safeside.module_cache_mb'` (exists from the module cache on).
