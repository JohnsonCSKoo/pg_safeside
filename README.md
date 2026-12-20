<img src="assets/icon.svg" width="64" height="64" alt="">

# pg_safeside

An experimental PostgreSQL 17 extension (Rust, `pgrx 0.20.1`, `wasmtime 51.0.1`) that runs untrusted WebAssembly inside the caller's transaction via `wasm_run(module bytea, entry text, fuel bigint)`.

Guest modules have no WASI (WebAssembly System Interface) and only one host import, `env.sys_sql`. The project tests one claim: guest code should have only the authority granted through PostgreSQL `GRANT`s and Row-Level Security (RLS) to one configured low-privilege role, and nothing more. The name is provisional.

## Status

**Experimental proof of concept (`v0.0.1`). Not for production use.**

- Independent security reviews found serious holes that the extension's own tests missed. They include a critical guest-to-superuser escape via `UPDATE pg_settings` (H1), found while 71 of 73 tests passed, and a high-severity read of caller cursor rows via `cursor_to_xml` (H17), found after every test passed. Expect more holes of this kind. All 18 holes (H1–H18) and their residuals are tracked in [docs/STATUS.md](docs/STATUS.md).
- All 101 `#[pg_test]` tests pass (64 red-team, 6 documented-gap, 26 correctness, 5 smoke).
- Only `wasm_run` and `env.sys_sql` exist. A scheduler, file layer, and pipes are **not built**.

## Overview

Each `wasm_run` call executes untrusted WebAssembly inside the caller's PostgreSQL 17 backend transaction, confining guest SQL to one low-privilege role through `env.sys_sql` while keeping host audit writes outside the sandbox.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/architecture-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/images/architecture-light.svg">
  <img alt="pg_safeside architecture overview: a caller SQL session calls wasm_run inside a PostgreSQL 17 backend; the untrusted Wasm guest runs inside a sandbox boundary with no WASI and no filesystem, network, or clock imports, and its only import env.sys_sql passes a parse gate, three-hook function denylist, and Linux RLIMIT_AS cap before executing through SPI as guest_role under GRANT and RLS; host audit tables (os.blob, os.process, os.audit) are written only by the host as extension owner." src="docs/images/architecture-light.svg">
</picture>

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

## How the sandbox works

- **Role validation and restricted context:** `pg_safeside.guest_role` is validated twice (including immediately before switching) to reject superuser, `BYPASSRLS`, `REPLICATION`, `pg_*` memberships (including `INHERIT FALSE`), database owners, and roles stronger than the caller. Switching uses `SetUserIdAndSecContext` with `SECURITY_RESTRICTED_OPERATION`, not `SET LOCAL ROLE`.
- **GUC rollback:** 11 GUCs are forced inside a nested level (`work_mem`, `hash_mem_multiplier`, `maintenance_work_mem`, `logical_decoding_work_mem`, `temp_file_limit`, `search_path = '"$user"'`, `statement_timeout = 0`, `row_security = on`, `session_replication_role = origin`, and parallel workers `0`), and `AtEOXact_GUC(false, nest)` discards all guest GUC changes on every exit before host SQL runs.
- **Statement gate and denylist:** `pg_parse_query` permits one `SELECT` (no `INTO`), `INSERT`, `UPDATE`, `DELETE`, or `MERGE`. The function denylist (`set_config`, `current_setting`, advisory locks, `pg_sleep`, `lo_*`, file/WAL/replication functions, `pg_cursor`, `cursor_to_xml*`, `setseed`, `dblink*`, `wasm_run`, etc.) is enforced at parse-analysis time and execution time (`OAT_FUNCTION_EXECUTE` for builtins + `fmgr_hook` for non-builtins), with `ResetPlanCache()` at sandbox entry.
- **Resource limits:** Wasmtime fuel, two PostgreSQL `RegisterTimeout` handlers driving epoch interruption and `QueryCancelPending` (no backend threads), `StoreLimits`, a `wasmparser` pre-compile complexity check, and a Linux `RLIMIT_AS` cap during `SPI_execute`.
- **Transactional audit:** `os.blob`, `os.process`, and `os.audit` are owned by the extension owner and inaccessible to guests; failed runs leave no `os.*` rows, only one server `LOG` line (sequence increments still survive rollback).

### One run, step by step

A single `wasm_run` call runs entirely inside the caller's transaction, either committing the host audit rows on success or rolling back guest writes and `os.*` rows together on any failure.

```mermaid
sequenceDiagram
    participant C as Caller session
    participant H as wasm_run host
    participant P as PostgreSQL
    participant G as Wasm guest

    C->>H: wasm_run(module, entry, fuel)
    Note over H: Check preload, fuel,<br/>entry name and module size
    H->>P: Validate the guest role

    alt Module already cached
        Note over H: Reuse compiled module
    else Cache miss
        Note over H: Compile module<br/>(cannot be cancelled)
    end

    H->>P: Write os.blob and os.process (as extension owner)
    H->>P: Enter sandbox: recheck role, reset plan cache,<br/>force settings, switch role, start timers
    H->>G: Start a fresh instance and call entry

    loop Each sys_sql call, up to max_sql_calls
        G->>H: env.sys_sql(ptr, len)
        H->>P: Check the statement, run it as the guest role
        P-->>H: Rows (GRANT + RLS) or SQL error
        H-->>G: Row count / JSON (or fatal trap)
    end

    G-->>H: Return value or fatal trap
    H->>P: Leave sandbox: disarm timers, restore role,<br/>discard all guest setting changes

    alt Run succeeded (no caught SQL error)
        H->>P: Write os.audit (as extension owner)
        H-->>C: Result as JSONB
    else Violation, limit, timeout, trap, or SQL error
        Note over H: Write one server LOG line
        H--xC: Raise ERROR (mapped SQLSTATE)
        Note over P: Guest writes and os.* rows roll back<br/>(sequence increments do not)
    end
```

### What happens to one SQL statement

Every `env.sys_sql` call passes these checks in order. Each box lists the SQLSTATEs it can fail with, and any failure becomes an uncatchable Wasmtime trap that aborts `wasm_run` and rolls back the transaction.

```mermaid
%%{init: {"flowchart": {"wrappingWidth": 460, "rankSpacing": 28}}}%%
flowchart TD
    S(["Guest calls env.sys_sql(ptr, len)"])
    A["<b>Call limits and memory bounds</b><br/>54000: too many calls<br/>38000: text too long, bad pointer, bad UTF-8 or NUL"]
    B["<b>Statement gate</b><br/>42601: syntax error<br/>42501: not exactly one SELECT, INSERT,<br/>UPDATE, DELETE or MERGE"]
    C["<b>Function denylist, before execution</b><br/>42501: denied function in the query"]
    D["<b>Run as the guest role</b><br/>42501: no GRANT, RLS check failed,<br/>or denied function reached indirectly<br/>53200: memory cap, 53400: temp file limit<br/>57014: deadline, or the SQL error's own code"]
    E["<b>Result limits</b><br/>54000: result too large, or a write<br/>returned more than max_rows<br/>38000: bad sys_alloc"]
    OK(["Row count or JSON goes back to the guest"])
    S --> A --> B --> C --> D --> E --> OK
```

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

PostgreSQL 17.12 in WSL2, release build, `synchronous_commit = off`, shared desktop VM (<10% is noise; [docs/bench.md](docs/bench.md)). Per-backend module caching, kept host plans, and direct catalog denylist lookups (O1/O3/O4) remove Cranelift compilation from warm hits:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/performance-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/images/performance-light.svg">
  <img alt="Bar charts with separate zero-based y-axes showing median warm wasm_run latency before (same-session re-run) and after optimization (O1, O3, O4): trivial 36 B module dropped from 1.198 ms to 0.406 ms (2.9x faster), and ~100 KB 100-function module dropped from 49.72 ms to 0.665 ms (75x faster)." src="docs/images/performance-light.svg">
</picture>

- **Warm cached throughput (1 client):** 2,320 tx/s for the 36 B trivial module; 1,444 tx/s for the ~100 KB / 100-function module.
- **Cold first call in a fresh connection:** 3.09 ms (trivial), 53.8 ms (~100 KB, compiles once per backend).
- **`sys_sql` per statement:** 5.7 us for `SELECT 1` (2.0 us native plpgsql `EXECUTE`); 47.5 us for 100 rows as JSON (21.5 us native).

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
- [docs/redteam-plan.md](docs/redteam-plan.md) — inventory of all 101 `#[pg_test]` tests
- [docs/bench.md](docs/bench.md) — benchmark results, breakdown, and caveats
- [bench/README.md](bench/README.md) — benchmark reproduction instructions
- Dated records (unmodified): [docs/review-security-1.md](docs/review-security-1.md), [docs/review-security-2.md](docs/review-security-2.md), [docs/research-isolation-gaps.md](docs/research-isolation-gaps.md), [docs/research-pgwasm.md](docs/research-pgwasm.md)
