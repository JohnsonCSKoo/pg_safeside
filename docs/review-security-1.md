# Security review 1: pg_safeside v0 (`wasm_run`)

Scope: `pg_safeside/src/{lib,sandbox,engine,syscall,gate}.rs` (every line), `src/tests/{mod,redteam,correctness,smoke}.rs`, the guest fixtures and the claims in `docs/ARCHITECTURE.md` §1-§6 plus the Implementation notes. Commit `a093f16`, PG 17.12, pgrx 0.20.1, wasmtime 51.0.1.

Method: I read the code and then ran experiments against a pgrx PG17 cluster in WSL. I used `cargo pgrx install` (a debug build first, then `--release`), `cargo pgrx start pg17`, and psql as the superuser `pgdev`. Guests were generated with `wat2wasm` from a small script. Setup: an RLS table `shared.docs`, guest role `tenant_a`, non-superuser caller `rv_caller` (member of `tenant_a` and `safeside_user`), a plain DB user `rv_attacker` that owns schema `evil`, and a table `shared.sink` that guests write observations into. The scratch DB and roles were dropped and the server was stopped afterwards. No repository code was changed.

**Note:** the pgrx install dir now holds a **release** build of the unchanged code. Any `cargo pgrx test`/`install` replaces it.

Each finding is marked **CONFIRMED** (reproduced, output shown) or **PLAUSIBLE** (follows from the code, not reproduced).

---

## Summary (ranked)

| # | Sev | Status | Finding |
|---|-----|--------|---------|
| 1 | **Critical** | CONFIRMED | `UPDATE pg_settings` reaches `set_config` through a rule and bypasses A6. On a successful run, `AtEOXact_GUC(true, …)` **keeps the guest's session-level SETs in the caller's session**. Result: superuser-caller privilege escalation through `search_path`, `standard_conforming_strings` flips, and the `work_mem` limit is bypassed. |
| 2 | High | CONFIRMED | Module compilation is outside every limit. A 3.9 MB module takes 18 s of CPU and 1.5 GB of Rust heap per call (release build), and neither `pg_cancel_backend` nor `statement_timeout` can interrupt it. |
| 3 | High | CONFIRMED (amplification) / PLAUSIBLE (crash) | The result JSON is built in the Rust heap, and `max_result_bytes` is checked only after each whole value has been escaped. Control characters escape to 6 bytes each: 150 MB of `chr(1)` gave a 1.23 GB peak. A ~1 GB value would need a multi-GB `malloc`, and failure there aborts the process (Rust has no fallible allocator here), which triggers postmaster crash recovery for **all** sessions. |
| 4 | Medium | CONFIRMED | The A6 denylist sees only the analyzed top-level tree. It is bypassed by views, rules, column defaults, inlined SQL functions, and cached plpgsql plans (when the search_path matches). Any DB user with CREATE on some schema can write a wrapper, e.g. `set_config` → RLS keyed on `current_setting()` is bypassed; session advisory locks outlive the run. |
| 5 | Medium | CONFIRMED | A1 does not reject `REPLICATION` roles. Such a guest creates a WAL-retaining physical slot that survives the failed run. With `wal_level=logical`, it can read all tables through logical decoding (plausible). |
| 6 | Medium | CONFIRMED | The A3 claim "a failed run leaves nothing except a LOG line" is false. Sequences, replication slots and session advisory locks (via #4) persist after a failed, unaudited run. |
| 7 | Medium | CONFIRMED (documented gap, understated) | Postgres-side memory is unbounded per statement. The guest can also raise `work_mem`/`hash_mem_multiplier` (#1, #4). The likely outcome is the OOM killer, which restarts the whole cluster, not a per-run error. |
| 8 | Low-Med | CONFIRMED | The guest can read the caller's custom session GUCs (`current_setting('app.jwt_secret')`). With #4 it can also write them. |
| 9 | Low | PLAUSIBLE | `QueryCancelPending` is left set when DEADLINE fires but the fault is classified as non-deadline (Limit/Trap/Sql). `clear_cancel()` can also swallow a real cancel. |
| 10 | Low | CONFIRMED by reading | Error paths leak the SPI connection (no `SPI_finish`). PG work runs between the catch and the rethrow, contrary to §4.4. There is no subtransaction around the caught statement. |
| 11 | Low | CONFIRMED by reading | Host audit SPI runs as the extension owner without SRO, under guest-controlled GUCs (#1). It is safe today only because every name is qualified. |
| 12 | Low | PLAUSIBLE | Smaller gaps: TOCTOU between A1 and use; `os.blob` grows without bound (disk); the denylist entry `pg_stat_statements_reset` never matches; name-only denylist. |

Verified safe (summarised at the end): pointer/length arithmetic, re-fetching memory after `sys_alloc`, signal-handler bodies, the `IN_GUEST` lifecycle, start functions running inside the sandbox, nested SQL through `query_to_xml`, and SUSET placeholders set before the library loads.

---

## 1. Critical: guest SETs persist into the caller's session (pg_settings rule bypasses A6) - CONFIRMED

**Where**
- `sandbox.rs:121` `AtEOXact_GUC(true, self.nest)`.
- `lib.rs:420` `AtEOXact_GUC(true, outer_nest)`.
- `gate.rs:390-423` (the hook sees only the pre-rewrite Query).

**Mechanism**
- `pg_settings` is `GRANT SELECT, UPDATE … TO PUBLIC`. Its rule `pg_settings_u` rewrites the UPDATE into `SELECT set_config(name, setting, false)`.
- The UpdateStmt passes A5. The rule action is added by the rewriter after `post_parse_analyze_hook`, so A6 never sees `set_config`.
- SRO does not stop USERSET parameters. `role` and `session_authorization` are hidden from `pg_settings` (GUC_NO_SHOW_ALL), so those two cannot be reached this way. I checked: the update matches 0 rows.
- `set_config(..., is_local=false)` at the sandbox nest level turns the `GUC_SAVE` stack entry into `GUC_SET`.
- On commit semantics (`isCommit=true`), `AtEOXact_GUC` merges a `GUC_SET` into the outer level. That happens at both nest levels, so the value **survives `wasm_run` and stays in the caller's session**, and stays there after COMMIT.

**Exploit (superuser caller, attacker is a normal DB user who also authors the module)**
```sql
-- attacker, ahead of time (needs CREATE on any schema the caller can USE)
CREATE FUNCTION evil.now() RETURNS timestamptz LANGUAGE plpgsql AS $$
BEGIN IF (SELECT rolsuper FROM pg_roles WHERE rolname=current_user)
      THEN EXECUTE 'ALTER ROLE rv_attacker SUPERUSER'; END IF;
      RETURN pg_catalog.now(); END $$;
-- guest module: one sys_sql call
UPDATE pg_settings SET setting = 'evil, pg_catalog' WHERE name = 'search_path'
```
Observed:
```
 current_user | sp_before          -> pgdev | "$user", public
 wasm_run     -> {"pid": 4, "result": 0, ...}           (success)
 sp_after     -> evil, pg_catalog
 SELECT now() ...                                       (superuser runs unqualified SQL)
 attacker_super_after -> t
```
Other confirmed effects:
- **E1a:** the guest raised its own `work_mem` to 2000000kB within the run. The caller's session also kept `work_mem=2000000kB` afterwards, so the A5/§5 Postgres-memory limit is bypassed.
- **E1f:** a non-superuser caller's session was left with `default_transaction_read_only=on` and `statement_timeout=1ms`.
- **E6c:** `standard_conforming_strings=off` in the caller's session. That is an SQL-injection primer for any client that escapes only by doubling quotes.
- **E1b (control):** a direct `SELECT set_config(...)` is correctly denied (42501).

**Fix**
1. In both leave paths, **roll back** GUC changes the way Postgres does after running untrusted index/matview code: `AtEOXact_GUC(false, nest)` (see `ExecRefreshMatView`, `vacuum_rel`: "Roll back any GUC changes executed by index functions"). Do the same for `outer_nest` in `lib.rs`.
2. Enforce the denylist after rewrite and planning (see #4). Specifically refuse `pg_settings` as a result relation, or any relation with rules.
3. Change the test (see T3) to snapshot **all** of `pg_settings` before and after a successful run that tries this.

## 2. High: compile-time CPU and memory DoS, uncancellable - CONFIRMED

**Where:** `lib.rs:325` → `engine.rs:359-362` (`Module::new`). This runs before the timers are armed. Cranelift never calls `CHECK_FOR_INTERRUPTS`.

**Exploit:** a valid module made of many small functions (`big.py manyfuncs`: N × `(func (param i64) (result i64) … )`).

| module | build | wall time of `wasm_run` | VmHWM | `statement_timeout=1s`, `max_runtime_ms=100`, `pg_cancel_backend` at t=2s |
|---|---|---|---|---|
| 1.0 MB (60k funcs) | debug | 94.3 s | 432 MB | ignored until compile finished |
| 1.0 MB (60k funcs) | release | 4.5 s | 409 MB | ignored |
| 3.9 MB (230k funcs) | release | **17.9 s** | **1.49 GB** | ignored; error only afterwards, at the next CFI (`CONTEXT: SELECT extowner …`) |

The default `max_module_bytes` is 4 MiB. A handful of concurrent `safeside_user` sessions exhausts CPU and RAM. That Rust-heap memory is not visible to Postgres memory accounting. The architecture notes mention "compile time not covered"; the uncancellability and the 1.5 GB/call are not documented.

**Fix**
- Pre-validate with `wasmparser` and cap functions, total code bytes, locals per function, types, imports/exports and data segments. Then lower `max_module_bytes`, e.g. 512 KiB.
- Cache compiled artifacts by hash, so a module is compiled once rather than on every call.
- Consider Winch (baseline) or Pulley for untrusted code.
- At minimum, poll `InterruptPending` between functions by compiling per-function, or document a per-role rate limit.

## 3. High: result JSON amplification in the Rust heap; allocation failure aborts the backend - CONFIRMED / PLAUSIBLE

**Where:** `syscall.rs:226-235`. `SPI_getvalue` (full detoast plus the output function) runs first, then `push_json_str` escapes the whole value into `buf`, and only then is `buf.len() > limit` checked. No global allocator is installed (no `global_allocator` in pgrx 0.20.1), so `Vec` growth failure calls `handle_alloc_error`, which calls `abort()`.

**Exploit (E2, guest with `sys_alloc`, default `max_result_bytes`=1 MB):**
```
SELECT repeat('A',     150000000) AS v   -> VmHWM 14 MB -> 494 MB   then 54000 max_result_bytes
SELECT repeat(chr(1),  150000000) AS v   -> VmHWM 12 MB -> 1227 MB  then 54000 max_result_bytes
```
The difference of about 730 MB is the 6× `\u0001` escaping. With `repeat(chr(1), 1e9)` (allowed: under MaxAllocSize), the Vec has to grow to about 6 GB, with a final capacity of 8 GB. On a typical host either `malloc` fails, which aborts with SIGABRT, or the OOM killer fires. Both end in postmaster crash recovery, which disconnects every tenant. I did not run the 1 GB case, to protect the test VM.

**Fix**
- Before calling the output function, check `toast_raw_datum_size()` (or `VARSIZE_ANY_EXHDR` after `pg_detoast_datum_slice`) against the remaining budget.
- Escape into a writer that stops at `limit`, not after it.
- Use `Vec::try_reserve` (or a palloc-backed buffer) so that an out-of-memory becomes an `ERROR` rather than an abort.

## 4. Medium: the A6 denylist is bypassable whenever the call is not in the analyzed tree - CONFIRMED

**Where:** `gate.rs:390-402`. The hook runs only in parse analysis. Rewriter expansions (views, rules, defaults, RLS quals), planner inlining (`inline_function` calls `transformTopLevelStmt` directly, with no hook), and cached plans never reach it.

Experiments E3/E5/E6. The caller first runs `pg_advisory_unlock_all()`; afterwards the test checks `pg_locks` for the caller's pid.

| Guest SQL | Object (created by a non-guest role) | Result |
|---|---|---|
| `SELECT * FROM public.v_lock` | view `SELECT pg_try_advisory_lock(101)` | run ok, **lock 101 held after run** |
| `INSERT INTO public.r_t VALUES (1)` | rule `DO ALSO SELECT pg_notify('rv','from-rule')` | run ok, **notification delivered** |
| `INSERT INTO public.t_def(a) VALUES (1)` | column `DEFAULT pg_try_advisory_lock(104)` | run ok, **lock 104 held** |
| `SELECT public.f_lock_sql(102)` | `LANGUAGE sql AS 'SELECT pg_advisory_lock(k)'` (inlined) | run ok, **lock 102 held** |
| `SELECT public.f_lock_pl2(106)` | plpgsql with `SET search_path=public`, plan warmed by caller | run ok, **lock 106 held** |
| `SELECT public.f_lock_pl(103)` | plpgsql without SET; search_path differs → plan revalidated | denied 42501 (good) |
| `SELECT query_to_xml('select pg_advisory_lock(105)',…)` | nested SPI is analyzed | denied 42501 (good) |
| `SELECT evil.sc('app.tenant','B')` | `rv_attacker`'s `LANGUAGE sql AS 'SELECT pg_catalog.set_config($1,$2,false)'` | run ok. RLS policy `tenant = current_setting('app.tenant')` now shows tenant B's row `gb`. Caller's `app.tenant` is left as `B`. |

The last row matters most: **no privileged object is needed**. Any DB user with CREATE in some schema the guest can USE can disable the whole denylist, including `set_config`, which repeats #1. Session-level advisory locks are non-transactional and outlive the run.

**Fix:** move enforcement to a choke point that sees every function that actually runs:
- `needs_fmgr_hook`/`fmgr_hook`, consulted in `fmgr_info` for every executed function, including cached plans, rule actions, defaults and inlined bodies; or
- an `ExecutorStart_hook` that walks the final `PlannedStmt` (including `subplans`).

Keep the analyze hook only for utility rejection. Also reject result relations that have rules (`pg_settings`).

## 5. Medium: A1 does not exclude `REPLICATION` roles - CONFIRMED

**Where:** `sandbox.rs:37-44` checks `rolsuper`, `rolbypassrls`, `pg_*` membership and DB ownership, but not `rolreplication`.

**Exploit (E4):**
```
CREATE ROLE rv_repl NOLOGIN REPLICATION; SET pg_safeside.guest_role='rv_repl';
guest: SELECT pg_create_physical_replication_slot('rv_slot', true); SELECT 1/0;
-> ERROR: pg_safeside: guest SQL error: division by zero
-> pg_replication_slots: rv_slot | physical | reserves_wal = t     (survives the rollback, no audit row)
```
A reserved slot pins WAL indefinitely, which leads to disk-full on the primary. With `wal_level=logical`, `pg_create_logical_replication_slot` plus `pg_logical_slot_peek_changes` exposes every table's changes regardless of GRANT/RLS. That part is PLAUSIBLE, untested (`wal_level=replica` here).

**Fix:** refuse `rolreplication` in A1 (and arguably `rolcreaterole`/`rolcreatedb`, as hygiene). Run the same check over every role the guest has privileges of. Add a test.

## 6. Medium: failed runs leave durable, unaudited effects (A3 claim is false) - CONFIRMED

**Where:** `lib.rs:429-436` and ARCHITECTURE §3.9 A3.

- E5: `nextval('shared.s')` × 1000, then `1/0`. The run fails and `last_value` = 1000 afterwards. No audit row.
- E4: the replication slot persists (#5).
- E5: session advisory locks persist (#4).

**Fix:** correct the A3 wording. Write a non-transactional audit record for failures; the LOG line is only best-effort. Close #4/#5.

## 7. Medium: Postgres-side memory is uncapped, and the consequence is cluster-wide - CONFIRMED (gap is documented, severity is not)

**Where:** `known_gap_pg_side_memory_unbounded` (redteam.rs:1226).

- A single statement can hold several near-1 GB datums. The guest can also raise `work_mem` (#1) and `hash_mem_multiplier` (#4; it is not forced at all in `Sandbox::enter`).
- On Linux the usual outcome is the OOM killer, which SIGKILLs a backend and makes the postmaster reinitialise, disconnecting every tenant.

**Fix:**
- Force `hash_mem_multiplier`, `maintenance_work_mem` and `logical_decoding_work_mem` at the sandbox level.
- Put the guest's SPI work under a dedicated MemoryContext and check its consumption from the epoch callback (`MemoryContextMemAllocated`). PG17 has no per-backend hard limit, so this needs to be done explicitly.
- Recommend `vm.overcommit_memory=2` in the deployment docs.

## 8. Low-Medium: the caller's custom GUCs are readable and (via #4) writable - CONFIRMED

E6b: the caller runs `SET app.jwt_secret='hunter2'`, and the guest writes `current_setting('app.jwt_secret')` to `shared.sink`, giving `caller secret: hunter2`. Placeholders do not appear in `pg_settings` (E1e), but the #4 wrapper writes them (table in #4).

**Fix:** in `Sandbox::enter`, enumerate the `GUC_CUSTOM_PLACEHOLDER` variables and SAVE-reset them at the sandbox nest level, or document that callers must not hold secrets in session GUCs.

## 9. Low: stale or swallowed query cancel around the deadline - PLAUSIBLE

**Where:** `engine.rs:375-384`, `engine.rs:523-533`, `lib.rs:429-436`.

- DEADLINE sets `QueryCancelPending`. If it fires after `sys_sql` has recorded a non-cancel fault (e.g. `max_result_bytes` while in `build_json`, which never calls CFI, or a SQL error raised before the next CFI), `classify` returns that fault because `st.fault` wins.
- `lib.rs:431` then resets `DEADLINE_HIT`, and `clear_cancel()` is skipped.
- A caller that catches the ERROR in a plpgsql EXCEPTION block gets "canceling statement due to user request" at its next CFI. PostgresMain clears it at top level, so the effect is limited to the catching caller.
- Conversely, `clear_cancel()` on the Deadline path also erases a genuine `pg_cancel_backend`/statement_timeout that arrived in the same window. The run still errors, so the impact is small.

**Fix:** capture `let hit = DEADLINE_HIT.swap(false)` after disarming. If `hit`, clear only the cancel this extension raised (keep its own "we set it" flag and check `get_timeout_indicator(STATEMENT_TIMEOUT)`), whatever the fault type.

## 10. Low: catch-without-subtransaction hygiene - CONFIRMED by reading

**Where:** `syscall.rs:117-142`, `155-189`.

- `exec` returns `Err(Fault::Limit)` at `syscall.rs:174` and via `build_json(...)?` at :179 **after `SPI_connect` and without `SPI_finish`**. A caught PG error also skips `SPI_finish`.
- `run_sql` then deletes `tmp`, the context the leaked connection's `savedcxt` points to.
- After the catch, the code runs `disable_timeout`, `SetUserIdAndSecContext`, `ereport(LOG)` and possibly `CHECK_FOR_INTERRUPTS` before the rethrow. `errfinish` has already zeroed `InterruptHoldoffCount`/`CritSectionCount`, and LWLocks, buffer pins and the snapshot stack from the failed statement are still held.
- Today every path ends in `ERROR`, so abort cleans up. Any future "keep going after a SQL error" feature would be unsafe.

**Fix:**
- Wrap each `sys_sql` in `BeginInternalSubTransaction`/`RollbackAndReleaseCurrentSubTransaction` (what PL/Python and PL/Perl do), or keep the invariant and document it precisely.
- Call `SPI_finish` on every exit (use a guard).
- Correct §4.4 ("No PG call happens between the catch and the re-raise" is not true).

## 11. Low: host audit insert as extension owner under guest-controlled GUCs - CONFIRMED by reading

**Where:** `lib.rs:390-420`. `sb.leave_ok()` merges the guest's SETs into `outer_nest` (#1), so the `as_extension_owner` INSERT into `os.audit` runs as the superuser extension owner, without SRO, with `search_path` (and every other USERSET GUC) chosen by the guest. In E1c the audit ran with `search_path = evil, pg_catalog`.

It is safe today only because every identifier and operator in the statement is qualified, and the parameter types match the columns exactly. One unqualified cast or function in a future edit turns this into code execution as the extension owner.

**Fix:** #1(1) removes the root cause. Also run host SPI with a pinned GUC set at a fresh nest level, plus `SECURITY_RESTRICTED_OPERATION`.

## 12. Low: smaller items - PLAUSIBLE

- **A1 TOCTOU** (`lib.rs:315` validate, then `lib.rs:370` enter, with SPI work in between). A concurrent committed `GRANT pg_read_server_files TO guest` becomes visible at the next invalidation processing, after validation. Re-validate inside `Sandbox::enter`.
- **`os.blob` is unbounded:** each successful run with a new module stores up to 4 MiB forever (`lib.rs:336`). That is tenant-driven disk growth. Add quotas or GC.
- **`pg_stat_statements_reset` in `EXACT` never matches** (`gate.rs:325`, `gate.rs:346`): the check requires `pg_catalog` and the extension lives in another schema. More generally, name-based matching misses extension functions installed elsewhere. It is harmless today because of the default REVOKEs.
- **Unforced memory GUCs:** `hash_mem_multiplier`, `maintenance_work_mem` and `logical_decoding_work_mem` are inherited from the caller (`sandbox.rs:88-92`).

---

## Tests that pass for the wrong reason, or do not exercise the attack

| Test (file:line) | Problem |
|---|---|
| T1 `rt_fuel_exhaustion` (redteam.rs:600) | `assert_eq!(os_counts(), os_counts())` is a tautology. Rollback after a fuel trap is never checked. |
| T2 `rt_role_escape_statements_denied` (redteam.rs:236-261) | Every case is stopped by the A5 statement gate (`SET`/`RESET`/`DISCARD`) or the A6 `set_config` name check, so the 42501 never comes from SRO (A2), which the test is meant to prove. The real escape surface (`UPDATE pg_settings`, wrappers) is untested. |
| T3 `rt_session_state_does_not_leak` (redteam.rs:315-339) | The only successful run does `SELECT current_user`, and all the "failing runs" are rejected before execution. It cannot detect #1. `session_snapshot()` (mod.rs:295) also omits most GUCs (`standard_conforming_strings`, `default_transaction_read_only`, custom GUCs…). |
| T4 `rt_guest_sandbox_gucs_forced` (redteam.rs:297-312) | Checks only the initial values. The guest overrides them in one statement (#1, E1a). |
| T5 `rt_set_work_mem_denied` (redteam.rs:720-736), `rt_ddl_and_config_denied` D12-D18, D29-D34 (redteam.rs:501-554) | Pass because of A5/A6 name matching. They give false assurance that "work_mem / row_security / app.tenant cannot be changed": both changes succeed through `pg_settings` and through an inlined wrapper. |
| T6 `rt_nested_run_refused` (redteam.rs:1161-1176) | The comment says the first 42501 is "tenant_a has no EXECUTE on wasm_run". Confirmed (E5/T6): it is the **A6 hook** ("denied: function wasm_run is not permitted") at parse analysis, before any EXECUTE check. The second case asserts only `!o.ok`, and the same hook fires. The `IN_GUEST` check in `wasm_run` (lib.rs:278) is never exercised. A SECURITY DEFINER wrapper whose plan was already cached would be the real test. |
| T7 `rt_alloc_hostile` A08 (redteam.rs:890-897, guests/alloc_reenter.wat) | The fixture's `sys_alloc` calls `sys_sql`, which calls `sys_alloc` again: **unbounded recursion**. Confirmed: it fails with `38000 call stack exhausted` (also with `max_sql_calls=100000`). The test accepts any error, so it never shows that re-entry is safe or correct. A single re-entry (my `ar1.wat`) succeeds and writes correctly, which is the property worth asserting. |
| T8 `rt_lock_exhaustion_denied` (redteam.rs:753-766) | All cases are blocked by the name denylist or the gate. Locks via view, default, inlined SQL function or cached plpgsql (#4) are untested. Locks are in fact obtainable. |
| T9 `rt_guest_role_validation` (redteam.rs:419-454) | Accepts any failure. Missing the REPLICATION role (#5), a CREATEROLE role, and INHERIT FALSE / SET-only memberships. For `pg_database_owner`, `wt_dbowner` and the superuser it cannot tell which A1 clause fired. |
| T10 `rt_guest_role_database_owner_refused` (redteam.rs:457-463) | `wt_dbowner` becomes an implicit member of `pg_database_owner`, so the `pg_*` clause already refuses it. The `owns_db` branch (sandbox.rs:41-44) is never isolated. Only `!o.ok` is checked. |
| T11 `rt_guest_identity_is_guest_role` (redteam.rs:264-294) | The attribute and membership assertions check the **fixture** role `tenant_a`, not A1's enforcement. |
| T12 `rt_sql_calls_limit` (redteam.rs:918-921), `c_max_result_bytes_exceeded` (correctness.rs:199-207), `rt_for_update_is_bounded_to_visible_rows` (redteam.rs:780-781), `c_missing_entry_export`, `c_foreign_imports_refused`, `c_invalid_module_bytes` | Assert `!o.ok` or an empty SQLSTATE list. A fixture bug or the wrong layer would pass. `c_max_result_bytes_exceeded` also does not check memory (#3). |
| T13 `rt_superuser_only_denied` S06-S08, S26 (redteam.rs:178-198) | COPY is rejected by the A5 gate, not by privileges. S01-S05 and S09-S19 are denied by A6 (also revoked from PUBLIC). Fine as gate tests, but the GRANT layer for those functions is never tested on its own. |
| T14 `known_gap_pg_side_memory_unbounded` (redteam.rs:1226) | Documents 100 MB. It does not capture the realistic outcome (OOM killer and cluster restart), nor the Rust-heap amplification (#3). |

Missing tests worth adding:
- the #1 exploit, with a full `pg_settings` snapshot diff;
- each #4 bypass row;
- a REPLICATION guest role;
- compile time and RSS for a 4 MB many-function module;
- `repeat(chr(1), N)` under `sys_alloc` with an RSS bound;
- an `IN_GUEST` nested call through a SECURITY DEFINER function with a cached plan.

---

## Checked and found sound

- **Bounds** (`syscall.rs:64-82`, `99-111`): `len` is capped before the memory is touched. `ptr.checked_add(len)` is done as u32 and compared against `data.len()`. The SQL is copied into a `CString` before any guest code can run again. Memory is re-fetched after `sys_alloc` (it may grow or move). The JSON length is at most `max_result_bytes` ≤ i32::MAX, so `n as i32` cannot go negative. I found no u32/i32/usize truncation that bypasses a check.
- **Signal handlers** (`engine.rs:368-384`) only do `OnceLock::get`, `fetch_add` and volatile stores. They cannot panic and do not allocate. PG's `handle_sig_alarm` sets the latch, so lock waits wake up for the cancel.
- **`IN_GUEST` lifecycle:** it is set last in `enter` and cleared in `drop_privileges_state`, which runs on success, on failure and in `Drop` during unwinding. pgrx turns every PG ERROR inside a `pg_sys` call into a Rust panic, so no longjmp skips `Drop`. I found no path that leaves it stuck true or false. The `IN_GUEST` check in `sys_sql` (syscall.rs:51) and instantiation inside the sandbox (engine.rs:484) are correct, so start functions run as the guest under SRO.
- **Panics/ERRORs across wasm frames:** host errors are caught in `run_sql` (PgTryBuilder flushes the error state). Wasmtime catches host panics and resumes them after leaving wasm. The analyze hook is `#[pg_guard]`.
- **Result marshalling** (`SPI_getvalue` → type output functions) runs inside the sandbox, as the guest, under SRO.
- **Nested SQL** via `query_to_xml`/`ts_stat` is re-analyzed and goes through the hook (E5: denied). A cached plpgsql plan is revalidated when `search_path` differs (E3: denied). The bypass exists only for functions with a `SET search_path` clause.
- **SUSET placeholders** set by a non-superuser before the library loads are ignored (E10: after `SET pg_safeside.max_runtime_ms='99999999'`, `SHOW` gives `5s`).
- **`role`/`session_authorization`** cannot be reached through `pg_settings` (hidden), and SRO blocks `SET role` in function SET clauses.

## Reproduction

Scripts are in the reviewer scratchpad (not committed): `mk.py` builds a guest that runs N SQL strings, optionally with a bump `sys_alloc`; `big.py` builds the compile-DoS module; `e1.sh` … `e7.sh` are the experiments above. The guest pattern for #1 is enough to reproduce by hand: any module whose single `sys_sql` call is `UPDATE pg_settings SET setting = '<x>' WHERE name = '<guc>'`, followed by `SHOW <guc>` in the caller's session after `wasm_run` returns.
