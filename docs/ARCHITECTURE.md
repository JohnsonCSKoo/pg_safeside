# pg_safeside architecture (v0: `wasm_run`)

This is the binding spec for the first deliverable. Decisions are numbered (A*) and mirrored in STATUS.md.
The project name is provisional: Rust code derives it from the crate name (`EXT_NAME = env!("CARGO_PKG_NAME")`); the guest ABI (`env.sys_sql`, `sys_alloc`) is deliberately name-neutral.
Inputs: docs/research-pgwasm.md, docs/research-isolation-gaps.md, docs/build.md.

## 1. Threat model

- **Attacker:** the author of the wasm module, and the tenant who calls `wasm_run`.
- **Assets:** other tenants' rows, the server's files and programs, the caller's privileges (often a superuser), the integrity of the audit log, and server availability.
- **The claim to test:** guest authority equals the GRANTs and RLS of one low-privilege role, and nothing more.
- **Out of scope for v0:** Spectre-class CPU side channels, bugs in Wasmtime/Cranelift itself, and a superuser who is hostile on purpose.

## 2. SQL surface

```
wasm_run(module bytea, entry text, fuel bigint) RETURNS jsonb
  -> {"pid":..,"result":<i64|null>,"fuel_used":..,"sql_calls":..,"elapsed_ms":..}
```
- `EXECUTE` is revoked from PUBLIC and granted to role `safeside_user`.
- `os.blob(hash bytea PK = sha256(bytes), bytes bytea, size int, created_at)`: content-addressed, insert is `ON CONFLICT DO NOTHING`.
- `os.process(pid bigserial PK, owner_role name, module_hash bytea FK os.blob, fuel_budget bigint, entry text, invoker name, created_at)`.
- `os.audit(id bigserial, pid, owner_role, invoker, module_hash, entry, fuel_budget, fuel_used, sql_calls, status text, detail text, started_at, finished_at)`.
- The schema `os` and its tables are owned by the extension owner. They have no PUBLIC grants, and guests can never see them.

## 3. Run sequence (all in the caller's transaction)

1. Reject a nested call. A per-backend `IN_GUEST` flag is set while a guest runs, and if it is set `wasm_run` raises an ERROR.
2. Resolve `owner_role` from the GUC `pg_safeside.guest_role` (SUSET, default `safeside_guest`). This is the "fixed low-privilege role". Validate it:
   - **A1:** refuse to run unless all of the following hold:
     - it exists;
     - it is not superuser and not BYPASSRLS;
     - it does not have the privileges of any role that is superuser, BYPASSRLS, or named `pg_*`;
     - it does not own the current database;
     - the caller has the privileges of `owner_role` (`has_privs_of_role(caller, owner_role)`) or the caller is a superuser.

     The last condition prevents privilege *gain* by running code as a stronger role.
3. Cap the inputs:
   - `fuel <= pg_safeside.max_fuel`;
   - `length(module) <= pg_safeside.max_module_bytes`;
   - `entry` matches `^[A-Za-z_][A-Za-z0-9_]{0,63}$`.
4. Host writes (blob, process row) run as the **extension owner**, via `SetUserIdAndSecContext(extowner, SECURITY_LOCAL_USERID_CHANGE)`, and the previous user id is then restored.
5. Compile the module. Instantiate it with an empty `Linker` that has exactly one import, `env.sys_sql`; any other import fails instantiation. A fresh `Store` is created per run.
6. Enter the sandbox:
   - `NewGUCNestLevel()`.
   - Force these GUCs with `set_config_option(..., PGC_SUSET, PGC_S_SESSION, GUC_ACTION_SAVE)`:
     - `work_mem = pg_safeside.guest_work_mem` (4MB);
     - `temp_file_limit = pg_safeside.guest_temp_file_limit` (64MB);
     - `search_path = '"$user"'`;
     - `statement_timeout = 0` (our own deadline replaces it);
     - `row_security = on`.
   - Then `SetUserIdAndSecContext(owner_role, SECURITY_LOCAL_USERID_CHANGE | SECURITY_RESTRICTED_OPERATION)`.
   - **A2:** we use SRO rather than `SET LOCAL ROLE`. `RESET ROLE` and `set_config('role')` undo a SET LOCAL ROLE, and a superuser caller then escapes. SRO makes `check_role` and `check_session_authorization` fail, and blocks temp tables, PREPARE, LISTEN and WITH HOLD cursors.
7. Call the exported function `entry`. Accepted signatures are `() -> ()`, `() -> i32` and `() -> i64`.
8. Leave the sandbox on success:
   - restore the user id and security context;
   - `AtEOXact_GUC(true, nest)`;
   - disarm the timers;
   - write the audit row with `status='ok'` (as extowner);
   - return the jsonb.
9. On any failure (trap, fuel, deadline, memory, a denied statement, an SQL error), raise an ERROR, so the caller's transaction aborts.
   - **A3:** guest effects, the process row and the audit row all roll back together. "The audit follows commit or rollback": a failed run leaves nothing behind except a `LOG` line in the server log (pid, role, hash, status).
   - Transaction abort itself restores the user id, the GUCs and SPI state.

## 4. `sys_sql(ptr: i32, len: i32) -> i64`, the only syscall

1. **Bounds:** `ptr`, `len` and `ptr+len` are checked as u32 against the guest memory size with no overflow, and `len <= pg_safeside.max_sql_bytes` (64KB). The SQL must be valid UTF-8 with no NUL. A violation traps (the run fails). **A4:** every violation is fatal; there are no error codes to probe.
2. **Statement gate (A5):** `pg_parse_query`. The input must be exactly one RawStmt, and its node must be `SelectStmt` (with no `intoClause`), `InsertStmt`, `UpdateStmt`, `DeleteStmt` or `MergeStmt`.
   - This rejects SET, RESET, COPY, DO, CALL, transaction control, EXPLAIN, LOCK, LISTEN, NOTIFY, PREPARE, DDL and `SELECT INTO`.
   - Data-modifying CTEs are allowed.
3. **Function denylist (A6, defence in depth):** while `IN_GUEST` is set, a `post_parse_analyze_hook` walks every Query, including sublinks, CTEs and RTE subqueries/functions, and rejects calls to `pg_catalog` functions on a denylist:
   - `set_config`;
   - `pg_advisory*` and `pg_try_advisory*`;
   - `lo_*`, `loread`, `lowrite`;
   - `pg_read_file*`, `pg_read_binary_file*`, `pg_ls_*`, `pg_stat_file`;
   - `pg_sleep*`, `pg_notify`;
   - `pg_terminate_backend`, `pg_cancel_backend`, `pg_reload_conf`, `pg_rotate_logfile`;
   - `pg_logical_emit_message`, `pg_switch_wal`, `pg_create_restore_point`;
   - `dblink*`;
   - `pg_stat_reset*`.

   The primary control is still GRANT/RLS. The denylist only exists because some of these functions are PUBLIC-executable by default.
4. **Execute** via SPI, non-read-only, with `tcount = pg_safeside.max_rows` (10000), inside `PgTryBuilder`/`catch_unwind`. A Postgres error is captured and turned into a wasmtime trap that carries the SQLSTATE and **message only**.
   - **A7:** DETAIL, HINT and CONTEXT are dropped when the error is re-raised to the caller. Unique-violation DETAIL leaks hidden keys.
   - There are no subtransactions, so the first SQL error ends the run. No PG call happens between the catch and the re-raise at the `wasm_run` boundary.
5. **Result:** a JSON array of objects `{col: text|null}`, built with the type output functions, at most `pg_safeside.max_result_bytes` (1MB, larger is fatal).
   - If the guest exports `sys_alloc(i32) -> i32`, the host calls it, copies the JSON in (bounds-checked again), and returns `(ptr << 32) | len`.
   - Otherwise it returns `SPI_processed`.
6. `sql_calls <= pg_safeside.max_sql_calls` (1000).

## 5. Limits

| Limit | Mechanism | Default GUC (SUSET) |
|---|---|---|
| CPU | wasmtime fuel = `fuel` arg; out-of-fuel trap -> SQLSTATE 54000 | `pg_safeside.max_fuel` 1e10 |
| Wall clock (wasm and SPI) | **A8:** two Postgres timeouts registered via `RegisterTimeout`. TICK (10ms) does `engine.increment_epoch()` in the handler, which is just an atomic add. The epoch-deadline callback runs on the backend thread: it traps if `InterruptPending` or the deadline has passed, otherwise it re-arms TICK. DEADLINE sets `QueryCancelPending`/`InterruptPending` and bumps the epoch, so SPI is cancelled at its next CHECK_FOR_INTERRUPTS. The result is mapped to SQLSTATE 57014 "pg_safeside: wall-clock limit". There are no threads in the backend. | `pg_safeside.max_runtime_ms` 5000 |
| Guest linear memory | `StoreLimits`: memory_size cap, 1 memory, 1 table, 10k table elements, 1 instance, `trap_on_grow_failure(true)` | `pg_safeside.max_memory_mb` 64 |
| Native stack | `Config::max_wasm_stack(512KiB)` | n/a |
| Postgres-side memory and disk | forced `work_mem`/`temp_file_limit`; guest cannot SET (A5) or `set_config` (A6) | see §3.6 |

Engine config: Cranelift; `consume_fuel(true)`; `epoch_interruption(true)`; `wasm_threads(false)`; no WASI.
**A9:** `signals_based_traps(false)` (with small memory reservations), so we don't install SIGSEGV handlers or reserve 4GB of virtual memory per instance inside a Postgres backend. This is to be re-measured in the optimisation phase.

## 6. Error and unwind discipline

- `wasm_run` is `#[pg_extern]` (pg_guard).
- Inside the host function, every PG call is wrapped so that a PG ERROR or a Rust panic becomes a `wasmtime::Error`. Neither a longjmp nor a panic ever crosses wasm frames.
- After `call()` returns Err, we leave the sandbox scope (no PG calls) and `ereport(ERROR)` with the mapped SQLSTATE.
- SQLSTATEs:

  | Condition | SQLSTATE |
  |---|---|
  | fuel | 54000 |
  | deadline | 57014 |
  | memory | 53200 |
  | denied statement or function | 42501 |
  | bad pointer or other trap | 38000 |
  | guest SQL error | original code, message only |

## 7. Layout

```
pg_safeside/                 pgrx crate (repo subdir)
  src/lib.rs               GUCs, _PG_init, wasm_run, schema SQL (extension_sql!)
  src/sandbox.rs           role/GUC/timeout enter-leave, role validation
  src/engine.rs            Engine config, StoreLimits, epoch/timeout plumbing
  src/syscall.rs           sys_sql: bounds, gate, SPI, result marshalling
  src/gate.rs              parse gate + post_parse_analyze denylist
  src/tests/mod.rs         #[pg_test] harness helpers (roles, fixtures)
  src/tests/correctness.rs
  src/tests/redteam.rs
  guests/*.wat             hostile + benign guest modules (compiled with `wat` under feature pg_test)
scripts/ci.sh              build + `cargo pgrx test pg17` + summary
```

## 8. Test policy

- A red-team test asserts the **safe** outcome.
- A failing red-team test is a confirmed hole. It stays enabled (never `#[ignore]`) and is logged in STATUS.md under "Confirmed security holes".
- If an attack succeeds by design (for example, catalog names are readable by PUBLIC), the test asserts the current behaviour, is named `known_gap_*`, and the gap is documented.

## Implementation notes

Deviations from the spec above. None weakens a security property; the security-relevant ones are marked.

- **Instantiate inside the sandbox (security-relevant, stricter).** Compile happens before the sandbox; instantiation (which runs a module `start` function) happens after the sandbox is entered. Otherwise a `start` function could call `sys_sql` as the caller (often a superuser). `sys_sql` also refuses to run unless the IN_GUEST flag is set.
- **`max_rows` (stricter for DML).** SPI is called with `tcount = max_rows + 1`. A plain SELECT is truncated to `max_rows` rows. Any DML (`... RETURNING`) that would exceed `max_rows` is fatal (54000), because SPI stops an `UPDATE ... RETURNING` early and the rest of the write would silently not happen.
- **`max_sql_bytes` violation traps with 38000** (not 54000), like the other pointer/length violations. `max_sql_calls`, `max_rows` (DML) and `max_result_bytes` give 54000.
- **Nested `wasm_run` gives 42501.** The denylist also rejects `wasm_run` (any schema) and any top-level utility statement (`Query.utilityStmt`, which catches `SELECT ... INTO` hidden in set operations).
- **Guest `sys_alloc`, not `wasmos_alloc`** (renamed for name neutrality).
- **Cancellation.** The epoch callback traps on `QueryCancelPending || ProcDiePending` (not on bare `InterruptPending`, which is also set for unrelated reasons). After a non-deadline interrupt trap, `CHECK_FOR_INTERRUPTS` lets Postgres raise the real error.
- **`statement_timeout = 0` is forced as specified, but an already-armed statement timer still fires** (the GUC is only read when a statement starts).
- **GUC types.** `max_fuel` is a `real` GUC (it exceeds int4). `guest_work_mem` / `guest_temp_file_limit` are kB-unit ints. `max_module_bytes` defaults to 4MiB (spec gave no default).
- **Roles.** `safeside_guest` is granted to `safeside_user`, so non-superuser callers hold the privileges of the default guest role (A1 caller check).
- **Engine config.** wasmtime built with `runtime`, `cranelift`, `std` only (no WASI, no threads, no component model, no cache). `memory_reservation`, `memory_guard_size` and `memory_reservation_for_growth` are 0, `signals_based_traps(false)`. `wasm_threads(false)` is not called because the `threads` crate feature is off (so the proposal is not compiled in). Compile time of a hostile module is not covered by fuel/epoch (bounded only by `max_module_bytes`).
- **Unknown SQLSTATEs.** pgrx's `PgSqlErrorCode` only knows the standard codes; a guest SQL error with another code is re-raised as XX000 with `[SQLSTATE xxxxx]` in the message.
- **Per-statement result memory.** A single huge column value is detoasted before the `max_result_bytes` check runs; Postgres-side memory use per statement is not capped beyond `work_mem` (see `known_gap_pg_side_memory_unbounded`).
- **Test wiring.** `#[pg_schema]` is not allowed on a file module in pgrx 0.20, so `src/lib.rs` declares `mod tests;` and a `finalize` `extension_sql!` block moves the generated `#[pg_test]` wrappers into the schema `tests` (created by the pgrx test framework) under `cfg(feature = "pg_test")`.

## Revision 1 (after security review 1, docs/review-security-1.md)

These decisions supersede the matching parts of §3-§5.

- **A10 (H1, H8, H11): GUC state never leaves the sandbox.**
  - On every exit, call `AtEOXact_GUC(false, nest)`, so every GUC change made during the run is discarded, including changes made indirectly (the `pg_settings` rule, function `SET` clauses).
  - Restore GUCs *before* any host SPI (the audit insert).
  - Host writes run as the extension owner with `search_path = pg_catalog`, set inside their own GUC nest level.
  - The forced guest GUCs grow to: `work_mem`, `hash_mem_multiplier = 1`, `maintenance_work_mem`, `temp_file_limit`, `statement_timeout = 0`, `search_path`, `row_security = on`.
- **A11 (H4, H8): function denylist enforced at execution time.**
  - `needs_fmgr_hook` returns true for denylisted function OIDs. `fmgr_hook` (FHET_START) raises 42501 while `IN_GUEST`.
  - This covers calls through views, rules, defaults, inlined SQL functions and cached plans, because every call through an `FmgrInfo` checks it.
  - Denylist OIDs are resolved once per backend, outside the guest, by name in `pg_catalog`. Names that don't exist are skipped.
  - Added to the denylist: `current_setting`, `pg_show_all_settings`, replication-slot functions, and `pg_stat_statements_reset` (only if it exists).
  - The analyze-time walk stays as an early, clearer error.
  - Because an `FmgrInfo` built before the library loaded would skip the hook, `wasm_run` **refuses to run unless the library is in `shared_preload_libraries`**.
- **A12 (H2): module complexity is capped before compiling.**
  - A `wasmparser` pre-pass enforces `max_module_bytes` (default lowered to 1 MiB), at most 10,000 functions, at most 128 KiB per function body, and at most 10,000 locals per function.
  - The worst-case compile time under these caps is measured and recorded. Compilation itself stays uninterruptible, so this is a residual risk.
  - The compiled-module cache (optimization phase) removes repeated compiles.
- **A13 (H3): result marshalling is budgeted before allocation.**
  - For varlena values, check the raw (toasted) size against the remaining budget before detoasting or running output functions.
  - Escape into a buffer capped at `max_result_bytes`, failing as soon as the cap is crossed.
  - Rust buffers grow with `try_reserve`, so an allocation failure becomes a run error rather than an abort.
- **A14 (H7): Postgres-side memory is capped during SPI.**
  - While SPI executes a guest statement, `RLIMIT_AS` is lowered to the current VmSize plus `pg_safeside.max_sql_memory_mb` (default 256), and it is restored immediately afterwards on every path.
  - A `palloc` failure then becomes a normal `ERROR: out of memory` instead of the OOM killer.
  - This is Linux-only. The residual risk: a third-party library that aborts on `malloc` failure, and the small Rust allocations made on the error path.
- **A15 (H5, H12): stricter guest-role validation.**
  - Reject `REPLICATION` too.
  - Use `is_member_of_role`, which covers members with INHERIT FALSE that can still SET to the role, not only `has_privs_of_role`.
  - Validation runs again immediately before entering the sandbox.
- **A16 (H6): durable effects of a failed run.**
  - Replication slots are closed by A15, and session advisory locks by A11.
  - Sequence increments are non-transactional by Postgres design. This is a documented gap (`known_gap_sequence_nextval`).
- **H9:** the deadline path clears `QueryCancelPending` only if our handler set it and no external cancel arrived (see the review's recommendation). The fix is to be tested.
- **H10:** invariant: after a caught guest SQL error, no host SPI runs and the run always ends in ERROR. A debug assertion and a test cover this.
