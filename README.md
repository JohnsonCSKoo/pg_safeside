<img src="assets/icon.svg" width="64" height="64" alt="">

# pg_safeside

An experimental PostgreSQL 17 extension that runs untrusted WebAssembly programs inside your database transaction via `wasm_run`.

Use it when you want to run user-supplied or third-party code next to your data without giving that code access to the server or to unrelated tables. The program has no access to files or the network; its only way to reach the outside world is to ask PostgreSQL to run SQL as a low-privilege role you choose, so your existing table permissions and row rules decide what it can see and change. If anything goes wrong, its table writes are undone. The name is provisional.

## Status

**Experimental proof of concept (`v0.0.1`). Not for production use.**

- Independent security reviews found serious holes that the extension's own tests missed. They include a critical escape to superuser found while 71 of 73 tests passed, and a high-severity read of the caller's open cursor rows found after every test passed. Expect more holes of this kind. All 18 holes (H1–H18) and their residuals are tracked in [docs/STATUS.md](docs/STATUS.md).
- All 101 integration tests pass (64 red-team, 6 documented-gap, 26 correctness, 5 smoke).
- Only `wasm_run` and its single SQL interface exist. A scheduler, file layer, and pipes are **not built**.

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/overview-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/images/overview-light.svg">
  <img alt="Overview of pg_safeside: your app calls wasm_run inside a PostgreSQL transaction; the untrusted WebAssembly program runs in a sandbox with time, memory, and work limits; its only door out is SQL only, running as a low-privilege role that can reach only the tables and rows you granted; files, network, and other tables are out of reach. Marked Experimental." src="docs/images/overview-light.svg">
</picture>

- **One door out.** The program runs in a WebAssembly sandbox with no access to files or the network. Its only way out is to ask PostgreSQL to run one regular data query or write at a time (`SELECT`, `INSERT`, `UPDATE`, `DELETE`, or `MERGE`); administrative commands and risky built-in functions are blocked.
- **Your permissions decide.** Every statement runs as one low-privilege database role that you choose. Your existing table grants and row-level security rules control what the program can read or change, and it is not allowed to switch roles or change your session settings.
- **Limits on time, memory, and work.** You cap how long a program may run, how much memory and work it may use, and how many queries it may send. Going over a cap stops the run, with one exception: a `SELECT` that returns too many rows is cut short instead.
- **All or nothing, with a run log.** The program runs inside your active transaction. If it finishes normally, its table writes stay in the transaction and the run is recorded in the database. If it fails, runs too long, uses too much, or tries something not allowed, it stops with an error, its table writes are undone (except sequence numbers and random-number generator state), and only a single line is written to the server log.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/outcomes-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/images/outcomes-light.svg">
  <img alt="Two outcomes of a wasm_run call inside a transaction: if the program finishes normally within its limits, its table writes stay in the transaction and the run is recorded in the database; if it crashes, hits a SQL error, exceeds time, memory, or work limits, or tries an action that is not allowed, it stops with an error, its table writes are undone, no run record is saved in the database, and one line is written to the server log. Sequence numbers and random-number generator state are not undone on failure." src="docs/images/outcomes-light.svg">
</picture>

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for how each layer works, the detailed architecture diagram, and the exact checks.

## Minimal example

1. Build and install the extension ([docs/build.md](docs/build.md)), preload it in `postgresql.conf`, and restart PostgreSQL (`wasm_run` fails with SQLSTATE `55000` otherwise):

   ```ini
   shared_preload_libraries = 'pg_safeside'
   ```

2. As a superuser, create the extension, a caller role, and a table. `CREATE EXTENSION` creates `safeside_user` (`EXECUTE` on `wasm_run`) and `safeside_guest` (default guest role, granted to `safeside_user`):

   ```sql
   CREATE EXTENSION pg_safeside;
   CREATE ROLE app_caller LOGIN IN ROLE safeside_user;

   CREATE SCHEMA app;
   CREATE TABLE app.items (id int PRIMARY KEY, label text);
   INSERT INTO app.items VALUES (1, 'alpha'), (2, 'beta');

   GRANT USAGE ON SCHEMA app TO safeside_guest;
   GRANT SELECT ON app.items TO safeside_guest;
   ```

3. Write `count_items.wat` (names must be schema-qualified because guest `search_path` is forced to `"$user"`):

   ```wat
   (module
     (import "env" "sys_sql" (func $sql (param i32 i32) (result i64)))
     (memory (export "memory") 1)
     (data (i32.const 0) "SELECT id, label FROM app.items")
     (func (export "run") (result i64)
       (call $sql (i32.const 0) (i32.const 31))))
   ```

4. Assemble with `wat2wasm` (from `wabt`) and run as `app_caller`:

   ```bash
   wat2wasm count_items.wat -o count_items.wasm
   HEX=$(od -An -tx1 count_items.wasm | tr -d ' \n')
   psql -d mydb -v hex="$HEX" <<'SQL'
   SET ROLE app_caller;
   SELECT wasm_run(decode(:'hex', 'hex'), 'run', 1000000);
   RESET ROLE;
   SQL
   ```

Sample result (`pid`, `fuel_used`, and `elapsed_ms` vary; `result` is `2`, the row count):

```json
{"pid": 1, "result": 2, "fuel_used": 4, "sql_calls": 1, "elapsed_ms": 0}
```

## Guest ABI

A WebAssembly module exports an entry function named in the `wasm_run` call (returning nothing, a 32-bit integer, or a 64-bit integer) and imports a single SQL function to send UTF-8 queries and receive either a row count or JSON rows. Any protocol error, SQL error, or policy violation aborts the run and rolls back the transaction; see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#4-guest-abi-and-envsys_sql) for the full ABI specification.

## MicroPython guest (proof of concept)

Guests do not have to be written in a low-level language. [poc/micropython/](poc/micropython/README.md) compiles MicroPython v1.29.0 into a 134 KB module whose only import is `env.sys_sql`. A Python script is baked in at build time and calls `sql("...")`, which returns a list of dicts:

```python
sql("INSERT INTO x.t VALUES (1)")
rows = sql("SELECT count(*) AS c FROM x.t")
result = int(rows[0]["c"])   # returned to the caller
```

It is experimental, like the rest of the project, and has two known limits:

- **Every Python exception ends the run**, even inside `try/except`, and rolls everything back. This build replaces `setjmp`/`longjmp` with an abort. The proper fix is WebAssembly exception handling, which the host currently rejects; accepting it is the next step and needs its own security review.
- **Garbage collection is disabled.** The 3 MiB heap is a plain arena, so a script that allocates more than that in total gets a `MemoryError`.

The first call in a connection took about 330 to 390 ms, because it compiles the module. Later calls took about 1 to 1.3 ms.

## Settings

Superusers can tune the guest role, execution and memory caps, SQL call and result limits, and the per-connection compiled-module cache through 16 PostgreSQL settings. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#5-limits-engine-configuration-and-gucs) for the full settings table and defaults.

## Known limitations

- **Uncancellable first-time compile:** compiling a new module cannot be stopped mid-way (worst measured at default caps: ~1.65 s CPU and ~265 MB memory per new module per connection).
- **Session settings blocked:** guest SQL cannot read session settings, which breaks row-level security policies that depend on custom session settings (key policies on the database role instead).
- **Caller query plans are reset:** after every run, PostgreSQL re-plans the caller's cached statements (~17–19 ms per 200 plans).
- **Server preload required:** the extension must be listed in `shared_preload_libraries` before PostgreSQL starts.
- **Linux-only SQL memory cap:** the extra address-space cap on guest queries works only on Linux, running out of memory during its error handling can crash and restart the database, and JSON result formatting runs outside that cap (bounded instead by the result-size limit).
- **Not everything rolls back:** sequence increments survive a failed run, and random-number calls from a guest still advance the connection's random generator.
- **Unbounded history tables:** stored modules and run records in the extension's tables grow without automatic cleanup.
- **Standard PostgreSQL visibility:** system catalog names, table sizes, duplicate-key errors (which can confirm a key exists), and database clock queries (the sandbox has no clock of its own, but SQL can ask for the time) remain available to the guest.
- **Owner-privilege database functions:** any public function configured to run with its owner's privileges bypasses the guest's low-privilege role.

See [docs/STATUS.md](docs/STATUS.md) for the full hole register (H1–H18) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#9-residual-risks-and-known-gaps) for technical details.

## Build and test

Requires Linux (or WSL2), Rust `>= 1.99.1` with `wasm32-unknown-unknown`, `cargo-pgrx 0.20.1`, and PostgreSQL 17 ([docs/build.md](docs/build.md)):

```bash
cargo install --locked cargo-pgrx --version 0.20.1
cargo pgrx init --pg17 download
cd pg_safeside && cargo pgrx test pg17
```

Or run `./scripts/ci.sh` from the repository root.

## Performance headline

PostgreSQL 17.12 in WSL2, release build, `synchronous_commit = off`, shared desktop VM (<10% is noise; [docs/bench.md](docs/bench.md)). Caching compiled modules per connection and streamlining host queries remove compilation from repeated runs:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/performance-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/images/performance-light.svg">
  <img alt="Bar charts with separate zero-based y-axes showing median warm wasm_run latency before and after optimization: trivial 36 B module dropped from 1.198 ms to 0.406 ms (2.9x faster), and ~100 KB 100-function module dropped from 49.72 ms to 0.665 ms (75x faster)." src="docs/images/performance-light.svg">
</picture>

- **Warm cached throughput (1 client):** 2,320 tx/s for the 36 B trivial module; 1,444 tx/s for the ~100 KB / 100-function module.
- **Cold first call in a fresh connection:** 3.09 ms (trivial), 53.8 ms (~100 KB, compiles once per connection).
- **Per SQL statement inside a run:** 5.7 us for `SELECT 1` (vs. 2.0 us native); 47.5 us for 100 rows as JSON (vs. 21.5 us native).

## Repository layout

- `pg_safeside/` — Rust extension crate (`src/`), control file, `.wat` test guests (`guests/`).
- `scripts/ci.sh` — `fmt`/`clippy` checks (warnings) and `cargo pgrx test pg17`.
- `bench/` — benchmark scripts, standalone `engine-bench`, and raw results ([bench/README.md](bench/README.md)).
- `poc/micropython/` — MicroPython guest proof of concept.
- `docs/` — living docs and dated review/research records.

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — current design, ABI, limits, residual risks, A1–A16 / O1–O4 index
- [docs/STATUS.md](docs/STATUS.md) — D1–D10 decisions, test runs, H1–H18 hole register, Phase 1 verdict
- [docs/build.md](docs/build.md) — Linux and WSL2 setup, build, install, and test guide
- [docs/redteam-plan.md](docs/redteam-plan.md) — inventory of all 101 integration tests
- [docs/bench.md](docs/bench.md) — benchmark results, breakdown, and caveats
- [bench/README.md](bench/README.md) — benchmark reproduction instructions
- Dated records (unmodified): [docs/review-security-1.md](docs/review-security-1.md), [docs/review-security-2.md](docs/review-security-2.md), [docs/research-isolation-gaps.md](docs/research-isolation-gaps.md), [docs/research-pgwasm.md](docs/research-pgwasm.md)
