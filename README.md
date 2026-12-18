<img src="assets/icon.svg" width="64" height="64" alt="">

# pg_safeside

An experimental PostgreSQL 17 extension (Rust, `pgrx 0.20.1`, `wasmtime 51.0.1`) that runs untrusted WebAssembly inside the caller's transaction via `wasm_run(module bytea, entry text, fuel bigint)`.

Guest modules have no WASI (WebAssembly System Interface) and only one host import, `env.sys_sql`. The project tests one claim: guest code should have only the authority granted through PostgreSQL `GRANT`s and Row-Level Security (RLS) to one configured low-privilege role, and nothing more. The name is provisional.

## Status

**Experimental proof of concept (`v0.0.1`). Not for production use.**

- Independent security reviews found serious holes that the extension's own tests missed. They include a critical guest-to-superuser escape via `UPDATE pg_settings` (H1), found while 71 of 73 tests passed, and a high-severity read of caller cursor rows via `cursor_to_xml` (H17), found after every test passed. Expect more holes of this kind. All 18 holes (H1–H18) and their residuals are tracked in [docs/STATUS.md](docs/STATUS.md).
- All 101 `#[pg_test]` tests pass (64 red-team, 6 documented-gap, 26 correctness, 5 smoke).
- Only `wasm_run` and `env.sys_sql` exist. A scheduler, file layer, and pipes are **not built**.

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

- **Entry point:** exported function named by `entry` (`^[A-Za-z_][A-Za-z0-9_]{0,63}$`), with signature `() -> ()`, `() -> i32`, or `() -> i64`.
- **Single import:** `env.sys_sql(ptr: i32, len: i32) -> i64`. Reads `len` UTF-8 bytes (no NUL) from exported `memory` at `ptr` and runs one SQL statement.
- **Return value:** without `sys_alloc`, returns `SPI_processed` (row count). If the guest exports `sys_alloc(len: i32) -> i32`, the host formats rows as a JSON array of `{col: text | null}` objects, allocates guest memory via `sys_alloc`, copies the JSON in, and returns `(ptr << 32) | len`.
- **Errors:** every violation or SQL error is a fatal trap that aborts `wasm_run` and rolls back the caller's transaction. Only SQLSTATE and the primary message survive (`DETAIL`, `HINT`, and `CONTEXT` are dropped).

## How the sandbox works

- **Role validation and restricted context:** `pg_safeside.guest_role` is validated twice (including immediately before switching) to reject superuser, `BYPASSRLS`, `REPLICATION`, `pg_*` memberships (including `INHERIT FALSE`), database owners, and roles stronger than the caller. Switching uses `SetUserIdAndSecContext` with `SECURITY_RESTRICTED_OPERATION`, not `SET LOCAL ROLE`.
- **GUC rollback:** 11 GUCs are forced inside a nested level (`work_mem`, `hash_mem_multiplier`, `maintenance_work_mem`, `logical_decoding_work_mem`, `temp_file_limit`, `search_path = '"$user"'`, `statement_timeout = 0`, `row_security = on`, `session_replication_role = origin`, and parallel workers `0`). `AtEOXact_GUC(false, nest)` discards all guest GUC changes on every exit before host SQL runs.
- **Statement gate and denylist:** `pg_parse_query` permits one `SELECT` (no `INTO`), `INSERT`, `UPDATE`, `DELETE`, or `MERGE`. A function denylist (`set_config`, `current_setting`, advisory locks, `pg_sleep`, `lo_*`, file/WAL/replication functions, `pg_cursors`, `cursor_to_xml*`, `setseed`, `dblink*`, `wasm_run`, etc.) is enforced at parse-analysis time and execution time (`OAT_FUNCTION_EXECUTE` for builtins + `fmgr_hook` for non-builtins), with `ResetPlanCache()` at sandbox entry.
- **Resource limits:** Wasmtime fuel, two PostgreSQL `RegisterTimeout` handlers driving epoch interruption and `QueryCancelPending` (no backend threads), `StoreLimits`, a `wasmparser` pre-compile complexity check, and a Linux `RLIMIT_AS` cap during `SPI_execute`.
- **Transactional audit:** successful runs write `os.blob`, `os.process`, and `os.audit` (owned by the extension owner, inaccessible to guests). Failures log one server `LOG` line and raise `ERROR`, rolling back guest writes and `os.*` rows together.

## Settings (`SUSET`)

| Setting | Default | Controls |
|---|---|---|
| `pg_safeside.guest_role` | `safeside_guest` | Role guest SQL runs as |
| `pg_safeside.max_fuel` | `1e10` | Max `fuel` argument |
| `pg_safeside.max_runtime_ms` | `5000` | Wall-clock deadline (ms) |
| `pg_safeside.max_memory_mb` | `64` | Guest linear memory (MB) |
| `pg_safeside.max_module_bytes` | `1048576` (1 MiB) | Max Wasm binary size (bytes) |
| `pg_safeside.max_functions` | `10000` | Max functions (pre-compile) |
| `pg_safeside.max_function_body_bytes` | `131072` (128 KiB) | Max function body (bytes, pre-compile) |
| `pg_safeside.max_function_locals` | `10000` | Max locals per function (pre-compile) |
| `pg_safeside.max_sql_bytes` | `65536` (64 KiB) | Max SQL length per `sys_sql` |
| `pg_safeside.max_sql_calls` | `1000` | Max `sys_sql` calls per run |
| `pg_safeside.max_rows` | `10000` | Max rows per `sys_sql` (`SELECT` truncates; DML traps) |
| `pg_safeside.max_result_bytes` | `1048576` (1 MiB) | Max JSON result bytes per `sys_sql` |
| `pg_safeside.max_sql_memory_mb` | `256` | Extra Linux `RLIMIT_AS` during SPI (`0` disables) |
| `pg_safeside.guest_work_mem` | `4096` (4 MB) | Forced guest `work_mem` (kB) |
| `pg_safeside.guest_temp_file_limit` | `65536` (64 MB) | Forced guest `temp_file_limit` (kB) |
| `pg_safeside.module_cache_mb` | `64` | Per-backend compiled-module LRU cache (`0` disables) |

## Known limitations

- **Uncancellable compile:** Cranelift is not interruptible; worst measured at default caps is ~1.65 s CPU and ~265 MB backend RSS per first-seen module per backend (H2).
- **`current_setting` denied:** breaks RLS policies using `current_setting(...)`; key policies on `current_user` instead (H8).
- **Plan-cache reset:** `ResetPlanCache()` forces caller statements to re-plan after every run (~17–19 ms per 200 plans).
- **Preload and Linux-only cap:** `shared_preload_libraries` is mandatory; `RLIMIT_AS` is Linux-only, a Rust error-path OOM aborts the backend (H7), and result marshalling runs outside `RLIMIT_AS` (H15).
- **Non-transactional and Postgres gaps:** sequence `nextval()` survives rollback (H6); `random()` advances backend PRNG (H18); `os.*` tables grow without bound (H12); catalog names, table sizes, `23505` existence oracles, `clock_timestamp()` timing, and `PUBLIC` `SECURITY DEFINER` functions remain visible.

## Build and test

Requires Linux (or WSL2), Rust `>= 1.99.1` with `wasm32-unknown-unknown`, `cargo-pgrx 0.20.1`, and PostgreSQL 17 ([docs/build.md](docs/build.md)):

```bash
cargo install --locked cargo-pgrx --version 0.20.1
cargo pgrx init --pg17 download
cd pg_safeside && cargo pgrx test pg17
```

Or run `./scripts/ci.sh` from the repository root.

## Performance headline

PostgreSQL 17.12 in WSL2, release build, `synchronous_commit = off`, shared desktop VM (<10% is noise; [docs/bench.md](docs/bench.md)):

- **Warm cached `wasm_run` (1 client):** 0.41 ms median (2,320 tx/s) for a 36 B trivial module; 0.67 ms (1,444 tx/s) for a ~100 KB / 100-function module (down from 49.7 ms before caching).
- **Cold first call in a fresh connection:** 3.09 ms (trivial), 53.8 ms (~100 KB, compiles once per backend).
- **`sys_sql` per statement:** 5.7 us for `SELECT 1` (2.0 us native plpgsql `EXECUTE`); 47.5 us for 100 rows as JSON (21.5 us native).

## Repository layout

- `pg_safeside/` — Rust extension crate (`src/`), control file, `.wat` test guests (`guests/`).
- `scripts/ci.sh` — `fmt`/`clippy` checks (warnings) and `cargo pgrx test pg17`.
- `bench/` — benchmark scripts, standalone `engine-bench`, and raw results ([bench/README.md](bench/README.md)).
- `docs/` — living docs and dated review/research records.

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — current design, ABI, limits, residual risks, A1–A16 / O1–O4 index
- [docs/STATUS.md](docs/STATUS.md) — D1–D10 decisions, test runs, H1–H18 hole register, Phase 1 verdict
- [docs/build.md](docs/build.md) — Linux and WSL2 setup, build, install, and test guide
- [docs/redteam-plan.md](docs/redteam-plan.md) — inventory of all 101 `#[pg_test]` tests
- [docs/bench.md](docs/bench.md) — benchmark results, breakdown, and caveats
- [bench/README.md](bench/README.md) — benchmark reproduction instructions
- Dated records (unmodified): [docs/review-security-1.md](docs/review-security-1.md), [docs/review-security-2.md](docs/review-security-2.md), [docs/research-isolation-gaps.md](docs/research-isolation-gaps.md), [docs/research-pgwasm.md](docs/research-pgwasm.md)
