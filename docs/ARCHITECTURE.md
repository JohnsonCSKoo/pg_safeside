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
- **Per-statement result memory.** A single huge column value is detoasted before the `max_result_bytes` check runs; Postgres-side memory use per statement is not capped beyond `work_mem` (capped during SPI by A14; see `rt_pg_side_memory_default_cap`).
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

## Implementation notes (revision 1)

Status: A10-A15, H9, H10 and H12 are implemented on branch `safeside-fixes`. The full suite passes (87 of 87, see STATUS.md Run 2).

### Deviations from revision 1 (security-relevant first)

1. **A11 is infeasible for builtin functions as written; an extra hook was added (security-relevant).**
   `fmgr_info()` returns through a fast path for every function in `fmgr_builtins[]` *before* it evaluates `FmgrHookIsNeeded()` (PG 17.12, `src/backend/utils/fmgr/fmgr.c`, `fmgr_info_cxt_security`). `set_config`, `current_setting`, `pg_advisory_lock*`, `pg_notify`, `pg_terminate_backend` and the replication-slot functions are all builtins. `needs_fmgr_hook`/`fmgr_hook` therefore **never fire for them**; they only cover non-builtin functions (extension functions such as `dblink_*` and `pg_stat_statements_reset`, and `wasm_run`).
   The closest safe alternative, implemented in `gate.rs`: an `object_access_hook` handling `OAT_FUNCTION_EXECUTE`. The executor calls it from `ExecInitFunc`, aggregate, window-function and set-returning-function initialisation, for builtins too, so it sees calls that come out of views, rules, column defaults, RLS quals, inlined SQL functions, plpgsql simple expressions and nested SPI. It raises 42501 while `IN_GUEST`. `needs_fmgr_hook`/`fmgr_hook` are installed as specified (chained) and cover the non-builtin call path.
   Gap found by the test suite and closed: both mechanisms act when a function is *initialised*, and plpgsql keeps the ExprState of a simple expression for the whole transaction, so a wrapper the *caller* ran earlier in the same transaction was reused by the guest unchecked (`rt_h4_denylist_bypass_via_indirect_calls`, "cached plpgsql plan taking a lock", failed). `Sandbox::enter` now calls `ResetPlanCache()`, which forces plpgsql to re-plan and rebuild the ExprState inside the sandbox (`rt_h4_caller_warmed_plpgsql_state_is_rechecked`). Cost: every cached plan in the backend is re-planned after each run. Other places that cache an initialised ExprState across statements were not found, but are not ruled out.
2. **`current_setting` is denied (as specified in A11), which breaks RLS policies that use it.** Any RLS policy, view or default that calls `current_setting(...)` fails with 42501 while it is evaluated for the guest, e.g. the usual `USING (tenant = current_setting('app.tenant'))` pattern. This is the price of closing H8 (the guest reading `app.jwt_secret`); there is no way to tell the guest's own call from the policy's. Deployments must key policies on `current_user`/`session_user` or similar instead.
3. **Extra forced guest GUCs** (A10 lists seven; added three more): `logical_decoding_work_mem` (= guest work_mem), `maintenance_work_mem` (= max(guest work_mem, 1MB)) and `session_replication_role = origin`. The last one stops a caller that runs with `replica` from letting the guest's writes skip triggers and foreign keys. Forced values are rolled back with the nest level on every exit.
4. **Host writes also run with `SECURITY_RESTRICTED_OPERATION`** (review H11 suggestion; A10 only asks for the pinned search_path and own GUC nest).
5. **`max_sql_memory_mb` = 0 disables A14** (and the cap is a no-op on non-Linux). On Linux, if `/proc/self/statm` or `setrlimit` fails, the statement is refused (fail closed).
6. **Denylist OIDs are refreshed after `pg_proc` changes**, not only "once per backend": a syscache callback on `PROCOID` marks the list dirty and `wasm_run` re-resolves it (outside the guest, under the host GUC scope). A function created after the first run is therefore covered.
7. **`wasm_run` raises 55000** (`object_not_in_prerequisite_state`) when the library was not loaded by the postmaster. The pgrx test configuration now sets `shared_preload_libraries = 'pg_safeside'` (derived from the crate name).
8. **SPI connection leak fixed (H10 part 2).** `SPI_finish` now runs on every non-error exit of `sys_sql`. After a *caught Postgres error* it still does not run (transaction abort cleans up); that path ends in ERROR by construction.

### What each decision does in the code

- **A10:** `Sandbox::leave` runs `AtEOXact_GUC(false, nest)` after restoring the user id, on success and failure. `wasm_run` no longer keeps a long-lived outer nest. `sandbox::host_scope` wraps each group of host SPI (denylist refresh + role validation; blob/process inserts; audit insert) in its own nest with `search_path = pg_catalog`, rolled back afterwards, and the inserts run as the extension owner inside it. The sandbox's GUC restore always happens before the audit insert.
- **A12:** `engine::precheck` (wasmparser 0.263.0, the version wasmtime 51.0.1 already uses) enforces `max_module_bytes` (1 MiB default), `max_functions` (10,000), `max_function_body_bytes` (128 KiB), `max_function_locals` (10,000), and a fixed 10,000-item cap on types, imports, exports, globals, element and data segments. Cap violations raise 54000; an unparsable binary raises 22023. Compilation stays uninterruptible.
- **A13:** `build_json` reads the datum, calls `toast_raw_datum_size` for varlena columns and fails before detoasting if the payload exceeds the remaining budget, checks the output string length before escaping, and writes into a buffer that never exceeds `max_result_bytes` and grows with `try_reserve_exact` (allocation failure becomes a 54000 fault, not an abort).
- **A14:** `memlimit.rs`. Residual risk, in order of what runs between a failed allocation and the restore: (1) Postgres' `errstart`/`errfinish` (uses the pre-allocated 8 KB `ErrorContext`; fine); (2) pgrx's catch (`CaughtPostgresError::catch`), which creates a small memory context and copies the error data (palloc, so a failure there is another ordinary ERROR), and makes a few small Rust allocations (the `Box`ed error, `String`s); (3) our catch handler, whose first statement is `memlimit::restore()`. The `Drop` of the guard and the transaction/subtransaction abort callbacks restore it on the other paths, so it cannot stay lowered. If a *Rust* allocation in (2) fails, Rust aborts the process (cluster restart); that needs the guest to use up the whole budget and leave under a few KiB of slack, i.e. it degrades to today's OOM-kill outcome, not worse. Third-party C code that aborts on `malloc` failure has the same property. The address space of the whole process counts, including wasm linear memory and wasmtime's heap, which are already part of `VmSize` when the limit is set.
- **A15:** the membership check is `pg_has_role(guest, r.oid, 'MEMBER')` (`is_member_of_role`) over roles with `rolsuper`, `rolbypassrls`, `rolreplication`, or a `pg_*` name; it includes the guest role itself. `CREATEROLE`/`CREATEDB` are not refused (a DML-only guest cannot use them). `Sandbox::enter` validates again before touching GUCs or the user id; the window between that check and the switch contains no SPI.
- **H9:** `OUR_CANCEL` is set by the DEADLINE handler only if `QueryCancelPending` was clear. After the timers are disarmed, `engine::finish_deadline()` swaps both flags and clears `QueryCancelPending` only if we raised it, no statement timeout fired and no shutdown is pending, for every fault type. Residual: an external cancel that lands after DEADLINE fired and before the clear is cleared with ours (the run still fails with 57014).
- **H10:** `syscall::PG_ERROR_CAUGHT` is set in the `catch_others` handler. `host_scope` has a `debug_assert!` that it is clear (no host SPI after a caught guest error), and `wasm_run` raises an internal error if a run "succeeded" with it set. The invariant is also documented at the catch site.
- **H12:** dead denylist entry fixed (`pg_stat_statements_reset` now matches in any schema, as `dblink*` did); memory GUCs forced; TOCTOU closed by re-validation. Not addressed: `os.blob` growth (tenant-driven disk use, needs quotas or GC).
- **Doc corrections:** the A3 sentence "a failed run leaves nothing behind except a LOG line" is wrong for non-transactional effects (sequences, A16). §4.4 "no PG call happens between the catch and the re-raise" is also not literally true: `leave` runs `AtEOXact_GUC`, `disarm_timeouts` and `SetUserIdAndSecContext`, and `fail` runs `elog(LOG)`; none of them is SPI, which is the invariant H10 enforces.

### Module compile time at the caps (A12), release build

Measured with a stand-alone harness (not in the repo) that builds modules at the caps and calls `wasmtime::Module::new` with the same `Config` as `engine::build_engine`; wasmtime 51.0.1, release profile (opt-level 3, fat LTO), WSL2, one run each, wall clock (so the numbers are indicative, not a benchmark). Shapes: one 128 KiB function body, 8 such bodies (about 1 MiB, the module cap), and 10,000 tiny functions (780 KB).

| Shape | Size | Compile time |
|---|---|---|
| dependent i64 arithmetic chain, 1 body | 128 KiB | 53 ms |
| same, 8 bodies | 1.0 MiB | 381 ms |
| sibling `block`/`br_if` (many basic blocks), 1 body | 128 KiB | 100 ms |
| same, 8 bodies | 1.0 MiB | 673 ms |
| 64-bit load/store chain with explicit bounds checks (A9), 1 body | 128 KiB | 247 ms |
| same, 8 bodies | 1.0 MiB | **1745 ms** (worst measured) |
| 128 KiB of `call` instructions in each of 8 bodies, 100 functions | 1.0 MiB | 1119 ms |
| 10,000 tiny functions | 780 KB | 756 ms |
| 10,000 locals, scattered use (partly dead), 1 / 8 bodies | 128 KiB / 1.0 MiB | 7 ms / 45 ms |
| `br_table` with 60,000 targets, 1 / 8 bodies | 60 KiB / 474 KiB | 3 ms / 25 ms |
| v128 shuffle chain, 1 / 8 bodies | 128 KiB / 1.0 MiB | 14 ms / 106 ms |

Peak RSS of the harness process while compiling these was about 145 MB. Worst case at the caps is therefore on the order of **2 s of uncancellable CPU per call** (see the wasm_run re-measurement below for memory), against 18 s and 1.5 GB before (review H2). This is a residual risk (no `CHECK_FOR_INTERRUPTS` in Cranelift, and the heap is outside Postgres accounting); a few concurrent `safeside_user` sessions can still saturate CPUs. The compiled-module cache (optimization phase) or a lower `max_functions`/`max_module_bytes` reduces it further. These shapes were not exhaustive; the loads/stores shape is the heaviest I found per byte, and a better adversary may do worse. The numbers still need to be re-measured through the real `wasm_run` path once the test cluster is free.

### Compile time through `wasm_run` (re-measured, release build)

`cargo pgrx install --release`, a scratch cluster with `shared_preload_libraries = 'pg_safeside'`, superuser caller, psql `\timing` around `wasm_run(module, 'main', 1e9)` on the second call in a session (the first call warms the engine). The time is dominated by `Module::new` (execution of these guests is a few ms at most). `VmHWM` is the backend's peak RSS for the whole session (two calls), so it overstates one call slightly. Same module shapes as above; all are within the default caps.

| Shape | Size | `wasm_run` wall time | backend VmHWM |
|---|---|---|---|
| dependent i64 chain, 1 / 8 bodies | 128 KiB / 1.0 MiB | 56 ms / 358 ms | 54 / 59 MB |
| sibling blocks + `br_if`, 1 / 8 bodies | 128 KiB / 1.0 MiB | 89 ms / 657 ms | 122 / 158 MB |
| load/store chain, 1 / 8 bodies | 128 KiB / 1.0 MiB | 236 ms / **1652 ms** | 211 / **265 MB** |
| calls, 1 body / 8 bodies in 100 functions (1 MB; run traps with "call stack exhausted", timed anyway) | 139 KiB / 903 KiB | 166 ms / 932 ms | 133 / 171 MB |
| 10,000 tiny functions | 780 KB | 750 ms | 91 MB |
| v128 shuffle, 1 / 8 bodies | 128 KiB / 1.0 MiB | 20 ms / 111 ms | 42 / 50 MB |
| 10,000 locals, 1 / 8 bodies | 126 KiB / 1.0 MiB | 12 ms / 56 ms | 35 / 36 MB |
| `br_table`, 1 / 8 bodies | 59 KiB / 474 KiB | 8 ms / 34 ms | 31 / 32 MB |

These agree with the standalone numbers (the extra few ms are SQL, the caps pre-pass and SHA-256). Worst case found at the caps: **about 1.7 s of uncancellable CPU and about 265 MB peak RSS per call** (the earlier "100-150 MB" estimate was too low: that was the harness process before the engine and the backend's baseline). Still a residual risk, as described above.

## Optimization (revision 2)

Decisions O1-O4 follow the ranked hotspots in docs/bench.md. Numbers are in the "After optimization" section there.
None of them changes a security check: `ResetPlanCache()` at sandbox entry, the `RLIMIT_AS` guard around SPI, the A1 and A15 role validation, the GUC nest and rollback, the denylist hooks and the `wasmparser` caps pre-pass are untouched. `ResetPlanCache()` was measured, not changed (see "What did not improve" in bench.md).

### O1. Per-backend compiled-module cache (new GUC `pg_safeside.module_cache_mb`)

- **What.** `modcache.rs` keeps `sha256(module bytes) -> wasmtime::Module` in a per-process `HashMap`, behind a `Mutex` that is never held across a call that can raise an ERROR. A hit clones the `Module` (an `Arc`); a miss compiles as before and inserts.
- **Bound.** LRU by an estimated size: the compiled image length (`Module::image_range`) plus the wasm length plus 4 KiB of fixed overhead. `module_cache_mb` (SUSET, default 64, 0 to 4096) is the budget; `0` disables the cache and drops everything it holds. The GUC is read on every call, so lowering it evicts at once. A module whose estimate exceeds the whole budget is compiled and not cached. The estimate ignores wasmtime's per-module metadata beyond the 4 KiB constant, so real use can exceed the budget by some tens of percent. Worst case across a cluster is `module_cache_mb * max_connections`.
- **Never persisted.** Compiled code is not serialized, not written to `os.blob` or any file, and not read back: `Module::serialize` / `Module::deserialize` are not used anywhere in the crate. Native code loaded from a tamperable source would be code execution in the backend. The cache is not shared between processes (each backend compiles its own, with its own `Engine`).
- **Caps still apply on every call.** The order in `wasm_run` is unchanged: input caps, `wasmparser` caps pre-pass on this call's bytes, role validation, then compile-or-lookup. A module cached under the old caps is therefore refused with 54000 once `max_function_body_bytes`, `max_functions`, `max_function_locals` or `max_module_bytes` is lowered below it (`rt_cache_respects_lowered_caps`). The pre-pass is cheap (measured 0.2 us for a 36-byte module and 3.4 us for the 100 KB one, see bench.md), so it is not skipped on hits.
- **Key.** The SHA-256 of the bytes, the same value as `os.blob.hash`. The entry also records the wasm length and a hit requires it to match, as a sanity check. A different module has a different hash and never gets another module's entry (`c_cache_distinct_hash_never_returns_other_module`). Modules that fail to compile are never cached.
- **What is cached is only the compiled artifact.** `os.blob` and `os.process` are still written on every call, and the role is still validated twice. The cache cannot make a call succeed that would fail validation, caps, or the host writes.

### O2. No instance reuse (decided, not implemented)

A fresh `Store` and a fresh `Instance` are created on every run. Instantiation measured 0.5 to 1.2 microseconds, so reuse would save nothing visible, and a reused instance would carry linear memory, globals, tables and fuel state from one caller to the next. This stays so.

### O3. Host bookkeeping through kept plans

- **What.** `host.rs` prepares the role-validation query, the extension-owner lookup, a merged blob + process insert (`WITH b AS (INSERT INTO os.blob ... ON CONFLICT DO NOTHING) INSERT INTO os.process ... RETURNING pid`) and the audit insert once per backend with `SPI_prepare` + `SPI_keepplan` (through pgrx `prepare` / `keep`) and runs them with parameters. Before, every run parsed and planned 8 statements.
- **Same scope rules.** Everything still runs inside `sandbox::host_scope` (own GUC nest level, `search_path = pg_catalog`), the writes still as the extension owner with `SECURITY_LOCAL_USERID_CHANGE | SECURITY_RESTRICTED_OPERATION`, and never while `IN_GUEST` is set. All names stay schema-qualified. `c_host_statements_survive_invalidation_and_hostile_search_path` cover a decoy `search_path`.
- **Invalidation.** A kept plan is a plan-cache entry. Relcache and syscache invalidations, DDL on `os.*`, a different `search_path` and every `ResetPlanCache()` mark it stale, and the next execution re-analyzes and re-plans from the stored raw parse tree. No code of ours is needed and nothing is reused unchecked. If preparing fails nothing is stored and the next call prepares again. Plans are leaked on purpose (they live as long as the backend).
- **Merged lookups.** The extension owner is looked up once per run (was twice) and reused for the audit insert. The merged blob + process statement replaces two. Both role validations are kept (the first in `wasm_run`, A15 in `Sandbox::enter`), each now one prepared query. They were not replaced with syscache calls: `pg_has_role(..., 'MEMBER')` over `pg_roles` handles the transitive and INHERIT FALSE cases exactly as before, and a hand-written membership walk would be new security code for a few microseconds.
- **Limit of the gain.** `ResetPlanCache()` at sandbox entry invalidates the kept plans every run, so each statement is re-analyzed and re-planned once per run; what is saved is the raw parse and `SPI_prepare` work, the second plan of the validation query, and the duplicate owner lookup.

### O4. Denylist resolution by catalog lookups

- **What.** `gate::refresh_denylist` no longer runs a `SELECT ... FROM pg_proc` through SPI. Exact names (`EXACT`, `pg_stat_statements_reset`, `wasm_run`) use `SearchSysCacheList1(PROCNAMEARGSNSP, name)`, which returns every overload in every schema. Prefixes (`PREFIX`, `dblink`) use one range scan of the `(proname, proargtypes, pronamespace)` index per prefix (`proname >= prefix`, stop at the first name without the prefix; if the scan is not an index scan, for example with `ignore_system_indexes`, it reads to the end instead of stopping). Every candidate still goes through `denied_name(name, in_pg_catalog)`, so the rules are the same as before.
- **Same invalidation.** The `PROCOID` syscache callback still sets the dirty flag; the next `wasm_run` re-resolves outside the guest. If the lookup raises an ERROR the flag is set again.
- **Equivalence is tested.** `c_denylist_lookup_matches_old_scan` runs the old SQL and the new lookups on the same catalog, with look-alike functions in another schema (`dblink*`, `wasm_run`, `pg_stat_statements_reset` outside `pg_catalog` are listed; `lo_*`, `pg_advisory*` and `set_config` outside `pg_catalog` are not), and requires identical OID sets.

### Not done

- `/proc/self/statm` is still read per `sys_sql` statement, because the `RLIMIT_AS` limit must track current usage. Left as is.
- `ResetPlanCache()` stays.
- Sharing compiled code between backends was rejected (O1: never deserialize).

### Risks introduced by revision 2

- **Memory per backend.** Up to `module_cache_mb` of compiled code plus metadata per connection, retained until the backend exits; the size is an estimate and can be exceeded by some tens of percent. Set `module_cache_mb = 0` where backends are many and modules are large and distinct.
- **A cache hit skips compilation, not checks.** Anything that could make compile fail for a given module depends only on the bytes and the fixed `Engine` config, so a hit cannot differ from a fresh compile. If the engine config ever depends on a GUC, the cache key must include it (today it does not).
- **Kept plans** depend on plan-cache invalidation being complete for the objects they use. They use only `os.*` and `pg_catalog` objects by qualified name, so DDL on them, a `search_path` change and `ResetPlanCache()` all force a re-plan; a test covers DDL and a decoy `search_path`. The merged blob + process statement relies on the FK check running at end of statement (it does for data-modifying CTEs; the existing tests that count blob/process/audit rows cover it).
- **Denylist range scans** rely on the `(proname, ...)` index order to stop early; a non-index scan falls back to reading everything. That fallback is not exercised by a test.
- **Timing-sensitive test** `rt_memory_grow_loop_traps` (pre-existing) can fail under heavy machine load; see STATUS.md Run 4.
