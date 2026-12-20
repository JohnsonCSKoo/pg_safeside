# pg_safeside architecture

This document describes the current design of `pg_safeside` (`v0.0.1`), a PostgreSQL 17 extension that runs untrusted WebAssembly modules inside the caller's transaction via `wasm_run`.

The project name is provisional. Rust code derives the GUC prefix and error message prefix from the crate name (`EXT_NAME = env!("CARGO_PKG_NAME")`). The guest ABI (`env.sys_sql`, `sys_alloc`) is name-neutral.

Background and dated records: [research-pgwasm.md](research-pgwasm.md), [research-isolation-gaps.md](research-isolation-gaps.md), [review-security-1.md](review-security-1.md), [review-security-2.md](review-security-2.md), [STATUS.md](STATUS.md), and [bench.md](bench.md).

**High-level overview:**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/overview-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="images/overview-light.svg">
  <img alt="Overview of pg_safeside: your app calls wasm_run inside a PostgreSQL transaction; the untrusted WebAssembly program runs in a sandbox with time, memory, and work limits; its only door out is SQL only, running as a low-privilege role that can reach only the tables and rows you granted; files, network, and other tables are out of reach. Marked Experimental." src="images/overview-light.svg">
</picture>

**Detailed view:**

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/architecture-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="images/architecture-light.svg">
  <img alt="pg_safeside architecture overview: a caller SQL session calls wasm_run inside a PostgreSQL 17 backend; the untrusted Wasm guest runs inside a sandbox boundary with no WASI and no filesystem, network, or clock imports, and its only import env.sys_sql passes a parse gate, three-hook function denylist, and Linux RLIMIT_AS cap before executing through SPI as guest_role under GRANT and RLS; host audit tables (os.blob, os.process, os.audit) are written only by the host as extension owner." src="images/architecture-light.svg">
</picture>

## 1. Threat model

- **Attacker:** the author of the WebAssembly module, and the tenant calling `wasm_run`.
- **Assets:** other tenants' rows, the server's filesystem and programs, the caller's privileges (often a superuser), the caller's session state (custom GUCs, cursors, prepared statements), the integrity of the audit log, and server availability.
- **Claim under test:** guest authority equals the `GRANT`s and Row-Level Security (RLS) policies of one configured low-privilege role, and nothing more.
- **Out of scope:** Spectre-class CPU side channels, bugs in Wasmtime or Cranelift itself, and an intentionally hostile superuser.
- **Not built:** a scheduler, file layer, and pipes are deferred and do not exist in this codebase.

## 2. SQL surface and schema

```sql
wasm_run(module bytea, entry text, fuel bigint) RETURNS jsonb
```

On success, `wasm_run` returns a JSONB object:

```json
{"pid": 1, "result": 42, "fuel_used": 2, "sql_calls": 0, "elapsed_ms": 0}
```

`result` is the `i64` (or sign-extended `i32`) returned by `entry`, or JSON `null` when `entry` returns no value. `elapsed_ms` covers sandbox entry, instantiation, guest execution, and sandbox exit; it excludes compilation and host bookkeeping.

### Roles and grants

Extension installation (`CREATE EXTENSION pg_safeside`) creates two `NOLOGIN` roles if they do not exist:

- `safeside_user`: granted `EXECUTE` on `wasm_run(bytea, text, bigint)` and membership in `safeside_guest`. `EXECUTE` is revoked from `PUBLIC`.
- `safeside_guest`: the default low-privilege guest role (`pg_safeside.guest_role`).

### Host tables

Extension installation creates schema `os`, owned by the extension owner, with all privileges on the schema, tables, and sequences revoked from `PUBLIC`. Guests cannot access `os.*`.

- `os.blob(hash bytea PRIMARY KEY, bytes bytea NOT NULL, size int NOT NULL, created_at timestamptz NOT NULL DEFAULT now())` — content-addressed by SHA-256 of the raw module bytes (`ON CONFLICT DO NOTHING`).
- `os.process(pid bigserial PRIMARY KEY, owner_role name NOT NULL, module_hash bytea NOT NULL REFERENCES os.blob (hash), fuel_budget bigint NOT NULL, entry text NOT NULL, invoker name NOT NULL, created_at timestamptz NOT NULL DEFAULT now())` — one row per run.
- `os.audit(id bigserial PRIMARY KEY, pid bigint, owner_role name, invoker name, module_hash bytea, entry text, fuel_budget bigint, fuel_used bigint, sql_calls int, status text, detail text, started_at timestamptz, finished_at timestamptz)` — one row per committed successful run (`status = 'ok'`, `detail = NULL`).

## 3. Execution sequence

Everything runs inside the caller's transaction.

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

1. **Preconditions (`lib.rs`).**
   - Reject nested calls: if the per-backend `IN_GUEST` flag is set, raise `42501`.
   - Require postmaster preload (**A11**): if `_PG_init` did not run during `shared_preload_libraries` loading (`PRELOADED` is false), raise `55000`. Without preloading, cached `FmgrInfo` structs built before the library loaded would skip `needs_fmgr_hook`.
   - Clear `PG_ERROR_CAUGHT` and lazily register the two backend timeout handlers (`TICK` and `DEADLINE`, **A8**).

2. **Input caps and module complexity pre-pass (`lib.rs`, `engine::precheck`, A12).**
   - Require `0 <= fuel <= pg_safeside.max_fuel` (`54000`) and `length(module) <= pg_safeside.max_module_bytes` (`54000`).
   - Require `entry` to match `^[A-Za-z_][A-Za-z0-9_]{0,63}$` (`22023`).
   - Run a linear `wasmparser` pre-pass (no full validation, no code generation) before compiling or checking the cache (**O1**). Reject non-core modules (such as components) and unparsable binaries with `22023`. Enforce `max_functions`, `max_function_body_bytes`, `max_function_locals`, and a fixed 10,000-item cap on each of the type, import, export, global, element, and data sections (`54000`).

3. **Host catalog reads (`sandbox::host_scope`, A1, A10, A11, A15, O3, O4).**
   - Enter `host_scope`: open a GUC nest level, force `search_path = pg_catalog`, and roll all GUC changes back with `AtEOXact_GUC(false, nest)` when leaving.
   - Refresh the execution-time denylist OID vector if the `PROCOID` syscache callback marked it dirty (**O4**).
   - Look up the extension owner once via a kept prepared plan (**O3**).
   - Validate `pg_safeside.guest_role` (**A1**, **A15**): refuse with `42501` unless all of the following hold:
     - the role exists (and contains no NUL byte);
     - it is not, and is not a member of (checked via `pg_has_role(oid, r.oid, 'MEMBER')`, which covers `INHERIT FALSE` memberships that could still `SET ROLE`), any role with `rolsuper`, `rolbypassrls`, `rolreplication`, or a `pg_*` name;
     - it does not own the current database;
     - the caller is a superuser or holds `has_privs_of_role(caller, owner)` (prevents privilege gain by running code as a stronger role).
   - `CREATEROLE` and `CREATEDB` are not refused because a DML-only guest cannot execute DDL.

4. **Compile or look up in the per-backend cache (`modcache.rs`, O1).**
   - Compute `sha256(module)` and look up `(hash, byte_length)` in the process-local LRU cache.
   - On a miss, compile with Wasmtime/Cranelift (`engine::compile`; errors raise `22023`) and insert if the estimated size fits `pg_safeside.module_cache_mb`. Compilation runs outside the sandbox and is not interruptible (see Section 9).

5. **Host bookkeeping writes (`host.rs`, A10, O3).**
   - Inside `host_scope`, switch to the extension owner with `SECURITY_LOCAL_USERID_CHANGE | SECURITY_RESTRICTED_OPERATION`.
   - Execute one kept data-modifying CTE that upserts `os.blob` (`ON CONFLICT DO NOTHING`) and inserts `os.process ... RETURNING pid`. Restore the caller's user id and security context.

6. **Enter the sandbox (`Sandbox::enter`, A2, A10, A11, A15, H14).**
   - Re-validate `guest_role` inside `host_scope` and verify the resolved OID matches Step 3 (**A15**, closes validation-to-use TOCTOU).
   - Call `ResetPlanCache()` (**A11**) so that any plpgsql simple-expression `ExprState` warmed by the caller earlier in the transaction is rebuilt inside the sandbox and checked by the execution hooks.
   - Call `NewGUCNestLevel()` and force 11 GUCs via `set_config_option(..., PGC_SUSET, PGC_S_SESSION, GUC_ACTION_SAVE)`:
     - `work_mem = pg_safeside.guest_work_mem`
     - `hash_mem_multiplier = 1`
     - `maintenance_work_mem = max(guest_work_mem, 1024kB)`
     - `logical_decoding_work_mem = max(guest_work_mem, 64kB)`
     - `temp_file_limit = pg_safeside.guest_temp_file_limit`
     - `search_path = '"$user"'`
     - `statement_timeout = 0` (the extension's own deadline replaces it; an already-armed caller statement timer still fires)
     - `row_security = on`
     - `session_replication_role = origin` (prevents a caller in `replica` mode from letting guest writes bypass triggers and foreign keys)
     - `max_parallel_workers_per_gather = 0` and `max_parallel_maintenance_workers = 0` (**H14**: parallel workers are separate processes without `IN_GUEST`, denylist hooks, or `RLIMIT_AS`)
   - Switch user id and security context to `owner_role` with `SECURITY_LOCAL_USERID_CHANGE | SECURITY_RESTRICTED_OPERATION` (**A2**). Unlike `SET LOCAL ROLE`, `SECURITY_RESTRICTED_OPERATION` (SRO) cannot be undone by `RESET ROLE` or `set_config('role', ...)`, and also blocks temp tables, `PREPARE`, `LISTEN`, and `WITH HOLD` cursors.
   - Arm `DEADLINE` and `TICK` timeouts (**A8**) and set `IN_GUEST = true`.

7. **Instantiate and execute (`engine::execute`, O2).**
   - Create a fresh `Store` with `StoreLimits`, fuel budget, and epoch callback, and a `Linker` providing only `env.sys_sql` (any other import fails instantiation with `38000`).
   - Instantiate inside the sandbox so any WebAssembly `start` function runs under guest restrictions.
   - Call exported function `entry`. Accepted signatures are `() -> ()`, `() -> i32`, and `() -> i64`; anything else traps with `38000`.

8. **Leave the sandbox (`Sandbox::leave`, A10, H9).**
   - Runs on both success and failure before any further host work: clear `IN_GUEST`, disarm timeouts, restore `RLIMIT_AS` (if lowered), restore the caller's user id and security context, and call `AtEOXact_GUC(false, nest)` so every GUC change made during the run (including indirect ones via rules or function `SET` clauses) is discarded.
   - Call `engine::finish_deadline()` (**H9**): swap `DEADLINE_HIT` and `OUR_CANCEL`, and clear `QueryCancelPending` only if our `DEADLINE` handler raised it, `STATEMENT_TIMEOUT` did not fire, and `ProcDiePending` is clear.

9. **Finish or fail (`lib.rs`, A3, H10).**
   - **On success:** assert `!PG_ERROR_CAUGHT` (if set, raise `XX000` without touching SPI, **H10**), write the `os.audit` row (`status = 'ok'`) via a kept plan inside `host_scope` as the extension owner with SRO, and return the JSONB result.
   - **On any failure:** run no host SPI (**H10**), write a server `LOG` line (`pg_safeside: run failed pid=<pid> role=<role> module=<sha256_hex> status=<status>`), call `CHECK_FOR_INTERRUPTS()` if cancelled externally, and raise `ERROR` with the mapped SQLSTATE. Transaction abort rolls back guest DML, `os.blob`, and `os.process` together (**A3**; see Section 9 for non-transactional effects).

## 4. Guest ABI and `env.sys_sql`

`env.sys_sql(ptr: i32, len: i32) -> i64` is the guest's only import.

- **Exports used by the host:**
  - `entry` (named in the `wasm_run` call): `() -> ()`, `() -> i32`, or `() -> i64`.
  - `memory` (linear memory): required whenever the guest calls `sys_sql`.
  - `sys_alloc(len: i32) -> i32` (optional): when exported, `sys_sql` marshals result rows as JSON into guest memory; when absent, `sys_sql` returns the row count (`SPI_processed`, clamped to `i64::MAX`).
- **Fatal-on-violation rule (A4):** every ABI violation, limit violation, denied statement, denied function, or SQL error becomes an uncatchable Wasmtime trap and fails the run. There are no error codes returned to the guest to probe.

### Per-call processing (`syscall.rs`, `gate.rs`)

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

1. **Pre-checks and bounds:** verify `IN_GUEST` (`42501`), increment `sql_calls` and check `<= max_sql_calls` (`54000`), check `len <= max_sql_bytes` (`38000`), verify `(ptr as u32) + (len as u32)` does not overflow or exceed exported `memory` size (`38000`), and verify valid UTF-8 with no NUL byte (`38000`).

2. **Statement gate (A5):** call `pg_parse_query`. Require exactly one `RawStmt` whose root node is `SelectStmt` (with no `intoClause` anywhere in its set-operation tree), `InsertStmt`, `UpdateStmt`, `DeleteStmt`, or `MergeStmt`. Everything else (`SET`, `RESET`, `COPY`, `DO`, `CALL`, transaction control, `EXPLAIN`, `LOCK`, `LISTEN`, `NOTIFY`, `PREPARE`, `DECLARE`, DDL, `SELECT INTO`, multi-statement strings, empty SQL) is rejected with `42501`. Data-modifying CTEs are allowed.

3. **Function denylist (A6, A11, O4, D10):** `GRANT` and RLS remain the primary access control. The denylist closes `PUBLIC`-executable functions that leak session state, mutate backend state across rollback, bypass the statement gate, or cause denial of service. Enforcement has three chained hooks installed in `_PG_init`:
   - `post_parse_analyze_hook`: walks every `Query` while `IN_GUEST`, rejecting any `utilityStmt` and any denylisted function with `42501`. Provides an early error; not the security boundary.
   - `object_access_hook` (`OAT_FUNCTION_EXECUTE`): fires from executor initialisation (`ExecInitFunc`, aggregates, window functions, set-returning functions) for **both builtins and non-builtins**, catching calls through views, rules, column defaults, RLS policies, inlined SQL functions, plpgsql expressions, and nested SPI. Raises `42501` while `IN_GUEST`. This hook is required because PostgreSQL's `fmgr_info()` takes a fast path for `fmgr_builtins[]` *before* checking `needs_fmgr_hook`.
   - `needs_fmgr_hook` / `fmgr_hook` (`FHET_START`): covers non-builtin functions (such as extension functions and `wasm_run`) at call time.

   **Current denylist (`gate.rs`):**
   - Exact names in `pg_catalog` (23): `set_config`, `current_setting`, `pg_show_all_settings`, `pg_notify`, `pg_terminate_backend`, `pg_cancel_backend`, `pg_reload_conf`, `pg_rotate_logfile`, `pg_logical_emit_message`, `pg_switch_wal`, `pg_create_restore_point`, `pg_stat_file`, `loread`, `lowrite`, `pg_prepared_statement`, `pg_cursor`, `pg_listening_channels`, `current_query`, `cursor_to_xml`, `cursor_to_xmlschema`, `setseed`, `pg_current_xact_id_if_assigned`, `txid_current_if_assigned`.
   - Prefixes in `pg_catalog` (18): `pg_advisory`, `pg_try_advisory`, `lo_`, `pg_read_file`, `pg_read_binary_file`, `pg_ls_`, `pg_sleep`, `pg_stat_reset`, `pg_logical_slot_`, `pg_replication_origin`, `pg_replication_slot`, `pg_create_physical_replication_slot`, `pg_create_logical_replication_slot`, `pg_drop_replication_slot`, `pg_copy_physical_replication_slot`, `pg_copy_logical_replication_slot`, `pg_get_replication_slots`, `pg_stat_get_xact_`.
   - Any schema: `dblink*`, `pg_stat_statements_reset`, `wasm_run`.

   **OID resolution (O4):** `gate::refresh_denylist` resolves exact names with `SearchSysCacheList(PROCNAMEARGSNSP)` and prefixes with an index range scan on `ProcedureNameArgsNspIndexId` (`proname >= prefix`, stopping at the first non-matching name; if the scan is not an index scan, e.g. under `ignore_system_indexes`, it scans to completion). Every candidate is filtered through `denied_name`. A `PROCOID` syscache callback sets a dirty flag so newly created functions are picked up on the next `wasm_run`.

   **Reviewed builtin surface (D10):** test `rt_builtin_surface_reviewed` enforces that every non-immutable `PUBLIC`-executable `pg_catalog` function (excluding `internal`-typed functions) is either denylisted or listed in `pg_safeside/src/tests/builtin_reviewed.txt` (546 names), so a PostgreSQL upgrade cannot introduce an unreviewed builtin silently.

   **Side effect of denying `current_setting`:** RLS policies, views, or defaults that call `current_setting(...)` (such as `USING (tenant = current_setting('app.tenant'))`) fail with `42501` under a guest. There is no way to distinguish a policy's call from a guest's own call; policies must key on `current_user` or similar instead.

4. **SPI execution and memory cap (A7, A14, H10, H13):**
   - Runs inside `PgTryBuilder` in a temporary `sys_sql` memory context so no PostgreSQL `longjmp` or Rust panic can unwind across WebAssembly frames.
   - On Linux, `memlimit::lower` reads `/proc/self/statm` (`VmSize`) and lowers `RLIMIT_AS` to `VmSize + max_sql_memory_mb` immediately before `SPI_execute` (`max_sql_memory_mb = 0` disables it; failure to read `statm` or call `setrlimit` fails closed; non-Linux is a no-op). The guard restores `RLIMIT_AS` on normal return, on unwind, first thing in the catch handler, and via transaction/subtransaction callbacks in `lib.rs`. The subtransaction callback restores only on `SUBXACT_EVENT_ABORT_SUB` when `subxid <= lowered_at`, so a plpgsql `EXCEPTION` block inside guest SQL cannot lift the cap (**H13**).
   - `SPI_execute` runs non-read-only with `tcount = max_rows + 1`. If `SPI_processed > max_rows`: a plain `SELECT` (`SPI_OK_SELECT`) is truncated to `max_rows`; any other statement (such as `UPDATE ... RETURNING`) traps with `54000` so a partial write cannot commit silently.
   - `SPI_finish()` runs on every non-error exit. After a caught PostgreSQL error, `PG_ERROR_CAUGHT` is set and `SPI_finish()` is skipped; transaction abort cleans up SPI state, locks, and buffer pins (**H10**).
   - Caught PostgreSQL errors preserve only the SQLSTATE and primary message (**A7**). `DETAIL`, `HINT`, and `CONTEXT` are dropped because unique-violation `DETAIL` leaks hidden key values.

5. **Result marshalling (A13):**
   - When `sys_alloc` is exported, `build_json` formats rows as a JSON array of `{col: text | null}` objects using PostgreSQL type output functions (`SPI_getvalue`).
   - For varlena columns (`attlen == -1`), `toast_raw_datum_size` checks the raw payload size against the remaining `max_result_bytes` budget *before* detoasting or running the output function.
   - Output bytes are escaped into a buffer bounded by `max_result_bytes` grown with `try_reserve_exact`; crossing the cap or failing allocation returns a `54000` fault instead of aborting the process.
   - The host calls `sys_alloc(len)`, re-fetches `memory` (in case `sys_alloc` grew linear memory), bounds-checks `[ptr, ptr + len)`, copies the JSON, and returns `((ptr as u64) << 32) | (len as u64)` as `i64`.

## 5. Limits, engine configuration, and GUCs

### Extension GUCs (all `SUSET`)

| Setting | Type / units | Default | Range | Purpose |
|---|---|---|---|---|
| `pg_safeside.guest_role` | string | `safeside_guest` | any role name | Role guest SQL runs as (validated by A1/A15) |
| `pg_safeside.max_fuel` | real | `1e10` | `0.0` .. `1e15` | Maximum `fuel` argument accepted by `wasm_run` |
| `pg_safeside.max_runtime_ms` | int (ms) | `5000` | `1` .. `i32::MAX` | Wall-clock deadline for Wasm and SPI combined |
| `pg_safeside.max_memory_mb` | int (MB) | `64` | `1` .. `4096` | Guest linear memory cap (`StoreLimits`) |
| `pg_safeside.max_module_bytes` | int (bytes) | `1048576` (1 MiB) | `1` .. `i32::MAX` | Maximum WebAssembly binary size |
| `pg_safeside.max_functions` | int | `10000` | `1` .. `1000000` | Maximum functions in a module (A12 pre-pass) |
| `pg_safeside.max_function_body_bytes` | int (bytes) | `131072` (128 KiB) | `1` .. `i32::MAX` | Maximum size of one function body (A12 pre-pass) |
| `pg_safeside.max_function_locals` | int | `10000` | `0` .. `1000000` | Maximum locals in one function (A12 pre-pass) |
| `pg_safeside.max_sql_bytes` | int (bytes) | `65536` (64 KiB) | `1` .. `i32::MAX` | Maximum length of one `sys_sql` statement |
| `pg_safeside.max_sql_calls` | int | `1000` | `0` .. `i32::MAX` | Maximum `sys_sql` calls per run |
| `pg_safeside.max_rows` | int | `10000` | `0` .. `i32::MAX - 1` | Maximum rows per `sys_sql` statement (`SELECT` truncates; DML traps) |
| `pg_safeside.max_result_bytes` | int (bytes) | `1048576` (1 MiB) | `1` .. `i32::MAX` | Maximum JSON result size per `sys_sql` call |
| `pg_safeside.max_sql_memory_mb` | int (MB) | `256` | `0` .. `1048576` | Extra `RLIMIT_AS` allowed during `SPI_execute` (`0` disables; Linux only) |
| `pg_safeside.guest_work_mem` | int (kB) | `4096` (4 MB) | `64` .. `i32::MAX` | `work_mem` forced inside the sandbox |
| `pg_safeside.guest_temp_file_limit` | int (kB) | `65536` (64 MB) | `0` .. `i32::MAX` | `temp_file_limit` forced inside the sandbox |
| `pg_safeside.module_cache_mb` | int (MB) | `64` | `0` .. `4096` | Per-backend compiled-module LRU budget (`0` disables) |

### Wasmtime engine and store configuration

- **Crate features:** `wasmtime = "=51.0.1"` with `runtime`, `cranelift`, `std` only (no WASI, no threads, no component model, no disk cache). `wasmparser = "=0.263.0"`.
- **Engine (`engine.rs`, A9):** one `Engine` per backend in a `OnceLock`. Configured with `consume_fuel(true)`, `epoch_interruption(true)`, `max_wasm_stack(512 KiB)`, `signals_based_traps(false)`, `memory_reservation(0)`, `memory_guard_size(0)`, `memory_reservation_for_growth(0)`, `guard_before_linear_memory(false)`. This avoids installing `SIGSEGV` handlers and avoids multi-GiB virtual memory reservations inside a PostgreSQL backend, at the cost of explicit bounds checks.
- **Per-run `StoreLimits`:** `memory_size(max_memory_mb << 20)`, 1 memory, 1 table, 10,000 table elements, 1 instance, `trap_on_grow_failure(true)`.
- **Wall-clock enforcement (A8):** two `RegisterTimeout(USER_TIMEOUT, ...)` handlers, with no extra threads in the backend:
  - `TICK` (10 ms): async-signal-safe atomic `engine.increment_epoch()`. The epoch-deadline callback runs on the backend thread, traps on `DEADLINE_HIT || QueryCancelPending || ProcDiePending` or `Instant::now() >= deadline`, and otherwise re-arms `TICK`.
  - `DEADLINE` (`max_runtime_ms`): sets `DEADLINE_HIT`, records `OUR_CANCEL` if `QueryCancelPending` was clear, sets `QueryCancelPending` and `InterruptPending` (so SPI cancels at the next `CHECK_FOR_INTERRUPTS`), and bumps the epoch.

### Measured compile cost at the A12 caps

Compilation runs outside fuel and epoch limits. Measured in a release build (`opt-level = 3`, fat LTO, WSL2, Wasmtime 51.0.1) through `wasm_run` on the second call of a session (first call warms the engine; `VmHWM` is peak backend RSS across the session):

| Module shape (within default caps) | Size | `wasm_run` wall time | Backend `VmHWM` |
|---|---|---|---|
| Dependent `i64` arithmetic chain, 1 / 8 bodies | 128 KiB / 1.0 MiB | 56 ms / 358 ms | 54 / 59 MB |
| Sibling `block`/`br_if`, 1 / 8 bodies | 128 KiB / 1.0 MiB | 89 ms / 657 ms | 122 / 158 MB |
| 64-bit load/store chain (explicit bounds checks, A9), 1 / 8 bodies | 128 KiB / 1.0 MiB | 236 ms / **1652 ms** | 211 / **265 MB** |
| `call` chain across 100 functions, 1 / 8 bodies (traps on stack) | 139 KiB / 903 KiB | 166 ms / 932 ms | 133 / 171 MB |
| 10,000 tiny functions | 780 KB | 750 ms | 91 MB |
| `v128` shuffle chain, 1 / 8 bodies | 128 KiB / 1.0 MiB | 20 ms / 111 ms | 42 / 50 MB |
| 10,000 locals, scattered use, 1 / 8 bodies | 126 KiB / 1.0 MiB | 12 ms / 56 ms | 35 / 36 MB |
| `br_table` with 60,000 targets, 1 / 8 bodies | 59 KiB / 474 KiB | 8 ms / 34 ms | 31 / 32 MB |

A standalone harness using the same `Config` agreed (worst case 1745 ms for the 8-body load/store chain). Prior to A12, a 3.9 MB module took 18 s and 1.5 GB per call ([review-security-1.md](review-security-1.md), H2).

## 6. Error handling and SQLSTATEs

- `wasm_run` is `#[pg_extern]` (`pg_guard`).
- Every PostgreSQL call inside `sys_sql` runs under `PgTryBuilder`, turning PostgreSQL `ERROR`s and Rust panics into `Fault` values and Wasmtime traps so neither `longjmp` nor unwind crosses WebAssembly frames.
- On a fault, `Sandbox::leave()` restores user id, security context, timeouts, `RLIMIT_AS`, and GUCs (`AtEOXact_GUC(false, nest)`), `fail()` emits a `LOG` line, and `wasm_run` raises `ERROR`. No host SPI runs after a caught guest SQL error (**H10**; checked by a `debug_assert!` in `host_scope` and a runtime guard on the success path).

| Condition | SQLSTATE |
|---|---|
| Library not loaded via `shared_preload_libraries` | `55000` |
| Invalid `entry` name, unparsable or non-core module, compile error | `22023` |
| `fuel` out of range, module exceeds `max_module_bytes` or A12 complexity caps | `54000` |
| Out of fuel, `max_sql_calls`, DML `max_rows`, `max_result_bytes` exceeded | `54000` |
| Wall-clock deadline (`pg_safeside: wall-clock limit exceeded`) or user cancel | `57014` |
| Guest linear memory/table limit, or PostgreSQL OOM under A14 `RLIMIT_AS` | `53200` |
| Role validation failure, nested `wasm_run`, denied statement or function | `42501` |
| Bad pointer/length, `max_sql_bytes`, bad UTF-8/NUL, bad `sys_alloc`, missing `memory`/entry, wrong signature, foreign import, stack overflow, other Wasm trap | `38000` |
| Guest SQL error (message only; unknown non-standard codes map to `XX000` with `[SQLSTATE xxxxx]`) | original SQLSTATE |
| Guest `temp_file_limit` exceeded (forwarded guest SQL error) | `53400` |
| Internal error (e.g. `PG_ERROR_CAUGHT` on success path, host SPI failure) | `XX000` |

## 7. Optimization and caching

Four optimization decisions (**O1**–**O4**) target the hotspots measured in [bench.md](bench.md) without weakening any security check:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="images/performance-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="images/performance-light.svg">
  <img alt="Bar charts with separate zero-based y-axes showing median warm wasm_run latency before and after optimization: trivial 36 B module dropped from 1.198 ms to 0.406 ms (2.9x faster), and ~100 KB 100-function module dropped from 49.72 ms to 0.665 ms (75x faster)." src="images/performance-light.svg">
</picture>

- **O1 — Per-backend compiled-module cache (`modcache.rs`):** LRU `HashMap<[u8; 32], Entry>` behind a `Mutex` never held across a call that can raise `ERROR`. Keyed by SHA-256 plus byte length; hits clone the `wasmtime::Module` (`Arc`). Bounded by `pg_safeside.module_cache_mb` using `Module::image_range().len() + wasm_len + 4096` as a size estimate (`0` disables and drops all entries; lowering the GUC evicts on the next call; modules larger than the budget are compiled without caching). **Never persisted or shared across backends** (`Module::serialize`/`deserialize` are not used, because loading native code from a tamperable source would give backend code execution). The A12 `wasmparser` pre-pass still runs on every call, so lowering caps blocks previously cached modules (`rt_cache_respects_lowered_caps`).
- **O2 — No instance reuse:** a fresh `Store` and `Instance` are built on every run. Instantiation costs 0.4–1.1 us, and reusing an instance would carry linear memory, globals, tables, and fuel state across runs.
- **O3 — Kept host plans (`host.rs`):** the four host queries (extension owner, role validation, merged `os.blob` + `os.process` CTE, `os.audit` insert) are prepared once per backend with `SPI_prepare` + `SPI_keepplan` and leaked for the backend's lifetime. Extension owner is looked up once per run instead of twice; both role validations remain (first in `wasm_run`, second in `Sandbox::enter`). All still run inside `host_scope` with schema-qualified names and SRO on writes. `ResetPlanCache()` invalidates them every run, so PostgreSQL re-analyzes and re-plans from the stored raw parse tree on the next run; O3 saves raw parsing, `SPI_prepare`, and two redundant statements.
- **O4 — Direct catalog lookups for the denylist (`gate.rs`):** replaces the `pg_proc` SPI scan with `SearchSysCacheList` and index range scans (see Section 4).

**Deliberately not changed:** `/proc/self/statm` is still read per `sys_sql` call so `RLIMIT_AS` tracks current virtual size; `ResetPlanCache()` remains at sandbox entry; compiled code is never serialized or shared across processes.

## 8. Test policy

- Every red-team test (`rt_*`) asserts the **safe** outcome.
- A failing red-team test is a confirmed hole. It stays enabled (never `#[ignore]`) and is logged in [STATUS.md](STATUS.md).
- When an attack succeeds by PostgreSQL design (for example, `PUBLIC` visibility of system catalog names), the test asserts the current behaviour, is named `known_gap_*`, and the gap is documented.

See [redteam-plan.md](redteam-plan.md) for the complete inventory of all 101 `#[pg_test]` tests.

## 9. Residual risks and known gaps

- **Uncancellable compilation (H2, A12):** Cranelift has no `CHECK_FOR_INTERRUPTS` and allocates outside PostgreSQL accounting. At default caps, worst measured compile cost is about **1.65 s CPU and 265 MB backend peak RSS** per first-seen module per backend (and a stronger adversary may find heavier shapes). Concurrent `safeside_user` sessions submitting distinct modules can still saturate CPUs.
- **Error-path abort under `RLIMIT_AS` (A14, Linux-only):** between a failing `palloc`/`malloc` inside `SPI_execute` and `memlimit::restore()` in the catch handler, PostgreSQL error handling (pre-allocated 8 KiB `ErrorContext`, safe) and pgrx's `CaughtPostgresError::catch` (a small memory context plus small Rust allocations) run while `RLIMIT_AS` is still lowered. A failing Rust allocation aborts the backend and restarts the cluster (requiring the guest to leave under a few KiB of slack; same outcome as the kernel OOM killer). Third-party C libraries that abort on `malloc` failure behave the same. On non-Linux platforms, A14 is a no-op.
- **Result marshalling outside `RLIMIT_AS` (H15):** `build_json` runs after `memlimit::Guard` drops and is bounded only by the A13 raw-size budget and `max_result_bytes`. Also latent: an immutable function injected by rewrite and constant-folded by the planner would bypass the execution hooks (no denylisted function is immutable today).
- **Non-transactional effects (A16, H6, H18):** sequence increments (`nextval`) persist across rollback (`known_gap_sequence_nextval`). A guest calling `random()` still advances the backend's PRNG state (though `setseed` is denied).
- **Unbounded host table growth (H12):** `os.blob`, `os.process`, and `os.audit` have no quotas or garbage collection.
- **External cancel race (H9):** an external `pg_cancel_backend` arriving after `DEADLINE` fired and before `finish_deadline()` clears `QueryCancelPending` is cleared along with ours (the run still fails with `57014`).
- **Per-backend cache memory (O1):** up to roughly `module_cache_mb * max_connections` across a cluster, retained until each backend exits. The size estimate omits some Wasmtime metadata and can exceed the budget by tens of percent. If the `Engine` config ever becomes GUC-dependent, the cache key must include it.
- **Operational trade-offs:** `shared_preload_libraries` is mandatory (`55000` otherwise); `current_setting` is denied, breaking RLS policies that depend on it; `ResetPlanCache()` forces the caller's cached plans to re-plan after every run (~17–19 ms per 200 plans).
- **Deployer-created functions:** any `PUBLIC`-executable `SECURITY DEFINER` function runs as its owner and bypasses RLS (`known_gap_security_definer_runs_as_owner`); a deployer plpgsql function that `FETCH`es a refcursor given by name would reopen H17.
- **PostgreSQL visibility and side channels (`known_gap_*`):** catalog names (`pg_class`, `pg_namespace`, `pg_roles`), relation sizes and `reltuples`, unique-index existence oracle (`23505` / `ON CONFLICT DO NOTHING`, with `DETAIL` scrubbed), `clock_timestamp()` timing, and minor session metadata (text-search config, client address, trigger depth, subtransaction count).
- **Unverified edge cases:** the non-index fallback in O4's denylist range scan (`ignore_system_indexes`) has no dedicated test. Caches of initialised `ExprState` outside plpgsql were not found but are not ruled out.

## 10. Decision index

| ID | Summary | Source |
|---|---|---|
| **A1** | Guest role validation: exists, not superuser/BYPASSRLS/`pg_*`/db owner, caller holds guest privileges (or is superuser). Extended by A15. | `sandbox.rs`, `host.rs` |
| **A2** | Switch to guest role with `SetUserIdAndSecContext(..., SECURITY_LOCAL_USERID_CHANGE \| SECURITY_RESTRICTED_OPERATION)` instead of `SET LOCAL ROLE`. | `sandbox.rs` |
| **A3** | Any failure raises `ERROR` and rolls back guest DML, `os.blob`, and `os.process` together; only a server `LOG` line survives (except non-transactional effects, A16). | `lib.rs` |
| **A4** | Every `sys_sql` violation is a fatal trap; no error codes returned to the guest to probe. | `syscall.rs` |
| **A5** | Parse gate (`pg_parse_query`): exactly one statement, `SELECT` (no `INTO`), `INSERT`, `UPDATE`, `DELETE`, or `MERGE`. | `gate.rs` |
| **A6** | Function denylist in `post_parse_analyze_hook` (plus `utilityStmt` rejection). Execution-time enforcement added in A11. | `gate.rs` |
| **A7** | Guest SQL errors re-raise SQLSTATE and primary message only; `DETAIL`, `HINT`, and `CONTEXT` are dropped. | `syscall.rs`, `engine.rs` |
| **A8** | Wall-clock deadline via two PostgreSQL `RegisterTimeout` handlers (`TICK` 10 ms + `DEADLINE`) driving Wasmtime epoch and `QueryCancelPending`; no backend threads. | `engine.rs` |
| **A9** | `signals_based_traps(false)` with zero memory reservation/guard size (no `SIGSEGV` handlers or 4 GiB reservations per backend). | `engine.rs` |
| **A10** | `AtEOXact_GUC(false, nest)` rolls back all guest GUC changes on every exit before host SPI; 11 forced guest GUCs; host SPI runs in its own `host_scope` (`search_path = pg_catalog`, SRO on writes). | `sandbox.rs`, `lib.rs` |
| **A11** | Execution-time denylist via `OAT_FUNCTION_EXECUTE` (`object_access_hook`, covers builtins) + `needs_fmgr_hook`/`fmgr_hook` (non-builtins) + `ResetPlanCache()` at sandbox entry + mandatory `shared_preload_libraries` (`55000`). | `gate.rs`, `sandbox.rs`, `lib.rs` |
| **A12** | `wasmparser` complexity pre-pass before compiling (`max_module_bytes` 1 MiB, `max_functions` 10k, `max_function_body_bytes` 128 KiB, `max_function_locals` 10k, 10k section items). | `engine.rs`, `lib.rs` |
| **A13** | Result marshalling checks `toast_raw_datum_size` before detoasting and writes into a `try_reserve_exact` buffer capped at `max_result_bytes`. | `syscall.rs` |
| **A14** | Linux `RLIMIT_AS` lowered to `VmSize + max_sql_memory_mb` during `SPI_execute`, restored on all paths (subxact abort restores only when `subxid <= lowered_at`, H13). | `memlimit.rs`, `syscall.rs`, `lib.rs` |
| **A15** | Stricter role validation: rejects `REPLICATION`, checks `pg_has_role(..., 'MEMBER')` (covers `INHERIT FALSE`), re-validates in `Sandbox::enter`. | `sandbox.rs`, `host.rs` |
| **A16** | Non-transactional effects of failed runs: replication slots closed by A15/A11, session advisory locks by A11; sequence `nextval` remains a documented gap (`known_gap_sequence_nextval`). | `gate.rs`, `tests/redteam.rs` |
| **O1** | Per-backend LRU compiled-module cache keyed by SHA-256 + length, budgeted by `module_cache_mb`, never serialized; A12 pre-pass still runs on every call. | `modcache.rs`, `lib.rs` |
| **O2** | Fresh `Store` and `Instance` on every run (no instance reuse). | `engine.rs` |
| **O3** | Kept SPI plans (`SPI_prepare` + `SPI_keepplan`) for host bookkeeping, merged `os.blob` + `os.process` CTE, single extension-owner lookup. | `host.rs`, `lib.rs` |
| **O4** | Denylist OID resolution via `SearchSysCacheList` and `pg_proc` index range scans instead of an SPI SQL scan. | `gate.rs` |

## 11. Source layout

```text
pg_safeside/
  Cargo.toml                 Crate manifest (pgrx 0.20.1, wasmtime 51.0.1, wasmparser 0.263.0)
  pg_safeside.control        Extension control file (superuser = true, trusted = false)
  src/
    lib.rs                   GUCs, _PG_init, xact/subxact callbacks, schema SQL, wasm_run
    sandbox.rs               host_scope, role validation (A1/A15), Sandbox enter/leave (A2/A10)
    engine.rs                Wasmtime Config (A9), precheck (A12), timeouts (A8), execute
    syscall.rs               env.sys_sql, SPI execution, error scrubbing (A7), JSON marshalling (A13)
    gate.rs                  Parse gate (A5), 3-layer denylist hooks (A6/A11), catalog lookups (O4)
    memlimit.rs              Linux RLIMIT_AS guard (A14, H13)
    modcache.rs              Per-backend compiled-module LRU cache (O1)
    host.rs                  Kept SPI plans for host reads and writes (O3)
    tests/
      mod.rs                 #[pg_test] harness, fixtures, guest builders
      smoke.rs               5 smoke tests
      correctness.rs         18 correctness tests
      optimization.rs        9 optimization tests (8 correctness + 1 red-team)
      redteam.rs             69 security tests (63 red-team + 6 known_gap)
      builtin_reviewed.txt   546 reviewed PUBLIC non-immutable pg_catalog functions (D10)
  guests/*.wat               Test guest modules
scripts/ci.sh                fmt/clippy warnings + cargo pgrx test pg17
bench/                       Benchmark harness, SQL drivers, standalone engine-bench, raw results
docs/                        Architecture, status, build, benchmarks, test plan, dated reviews/research
```
