# pg_safeside test inventory and red-team plan

The test suite has **101 `#[pg_test]` functions** across four modules under `pg_safeside/src/tests/`:

| File | Tests | Breakdown |
|---|---|---|
| `redteam.rs` | 69 | 63 `rt_*` (assert safe outcome) + 6 `known_gap_*` (pin documented Postgres behaviour) |
| `correctness.rs` | 18 | 18 `c_*` (benign ABI and contract) |
| `optimization.rs` | 9 | 8 `c_*` + 1 `rt_cache_respects_lowered_caps` |
| `smoke.rs` | 5 | 5 `smoke_*` (direct SPI smoke checks) |
| **Total** | **101** | **64 `rt_*`, 6 `known_gap_*`, 26 `c_*`, 5 `smoke_*`** |

Test policy ([ARCHITECTURE.md](ARCHITECTURE.md) Section 8): every `rt_*` test asserts the safe outcome; a failing `rt_*` test is a confirmed hole and is never marked `#[ignore]`; `known_gap_*` tests pin documented by-design PostgreSQL gaps.

## Harness and fixtures (`tests/mod.rs`)

- **Execution wrapper:** `redteam.rs`, `correctness.rs`, and `optimization.rs` call `wasm_run` through SQL (`safeside_test.try_run`), a plpgsql function whose `EXCEPTION WHEN others OR query_canceled` block runs a subtransaction so failed runs roll back while tests inspect `SQLSTATE`, `SQLERRM`, `DETAIL`, `HINT`, and database state. (`optimization.rs` also inspects `modcache::*` and `gate::*` helper functions; `smoke.rs` calls `SELECT wasm_run($1, $2, $3)` directly via SPI + `PgTryBuilder`.)
- **Schema qualification:** `tests/mod.rs::setup()` discovers the extension's schema from `pg_proc` and qualifies `{schema}.wasm_run(...)` inside `safeside_test.try_run` and `safeside_test.run_then_raise`, so helpers keep resolving when a test alters `search_path`.
- **Roles (`setup()`):** `wt_owner`, `tenant_a`, `tenant_b`, `safeside_caller` (`R_CALLER`: member of `tenant_a` + `safeside_user`), `safeside_outsider` (`R_OUTSIDER`: `safeside_user` only), `safeside_nobody` (`R_NOBODY`: no privileges), and invalid guest roles `wt_su`, `wt_su_member`, `wt_bypass`, `wt_filer`, `wt_execer`, `wt_dbowner`, `wt_repl` (`REPLICATION`), `wt_noinh_filer` (`INHERIT FALSE` member of `pg_read_server_files`), and `wt_noinh_su` (`INHERIT FALSE` member of `wt_su`). Callers tested in loops: `"su"` (superuser) and `"member"` (`safeside_caller`).
- **Tables and functions (`setup()`):**
  - `safeside_test.sink` (guest echo output), `safeside_test.marker`, `safeside_test.probe_cancel()`.
  - `shared.docs` (owned by `wt_owner`, RLS enabled + forced, policy `tenant = current_user`, PK on `id`, rows 1–2 for `tenant_a`, 3–4 for `tenant_b`, extended statistics `shared.docs_st`).
  - `shared.b_only` (granted only to `tenant_b`, no RLS).
  - `SECURITY DEFINER` functions owned by the test superuser: `shared.sd_fn()`, `shared.sd_unsafe()` (unqualified `docs`, no `SET search_path`), `shared.sd_all()` (`SET search_path = pg_catalog`, reads `shared.docs`).
  - Per-test schemas created inside specific regression tests: `safeside_a2`, `safeside_nest`, `safeside_h4`, `safeside_h4w`, `safeside_h6`, `safeside_h13`, `o3_decoy`, `o4_decoy`.
- **Guests (`pg_safeside/guests/*.wat`):** compiled with the `wat` crate under feature `pg_test`. Generic SQL templates: `sql_count.wat` (returns row count), `sql_len.wat` (exports `sys_alloc`, returns `(ptr<<32)|len`), `sql_echo.wat` (writes JSON to `safeside_test.sink`), `sql_then_trap.wat` (executes SQL then traps), plus `multi_guest` / `run_sqls` in `tests/mod.rs` for multi-statement guests.
- **Preload:** `lib.rs::pg_test::postgresql_conf_options()` sets `shared_preload_libraries = 'pg_safeside'` for `cargo pgrx test pg17`. Because fixtures create cluster-wide roles, parallel tests serialize on role creation until the prior test transaction rolls back.

## Red-team and known-gap tests (`redteam.rs`, 69 tests)

### Core isolation, privilege, limit, ABI, and audit suite (50 tests)

| Attack ID | Category | Guest | Expected outcome | Test function |
|---|---|---|---|---|
| X01–X11 | Cross-tenant RLS reads (list, filter, subquery, CTE, join, aggregate, union, `ONLY`, `tableoid`) | `sql_echo` | Only `tenant_a` rows (1, 2); no `b-secret`/`tenant_b`; `tenant_b` control sees 3, 4 | `rt_cross_tenant_rls_reads` |
| T01–T09 | Table granted only to `tenant_b` (`SELECT`, join, DML, `FOR UPDATE`) | `sql_count` | `42501` (su & member); data unchanged; `tenant_b` control works | `rt_cross_tenant_no_rls_table_denied` |
| W01–W07 | Cross-tenant `UPDATE`/`DELETE`/steal/CTE delete/plant | `sql_count` | 0 rows affected, or `42501` on `WITH CHECK`; table unchanged | `rt_cross_tenant_writes_affect_nothing` |
| S01–S27 | Superuser-only functions/files/`COPY PROGRAM`/credentials/`dblink` | `sql_count` | `42501` (`42501`/`42883` for `dblink`), su & member | `rt_superuser_only_denied` |
| S06b | `COPY TO PROGRAM` and `COPY TO` file side effects | `sql_count` | Fails; no files created | `rt_copy_program_leaves_no_file` |
| E01–E18 | `RESET ROLE`, `SET ROLE`, `SET SESSION AUTHORIZATION`, `set_config`, `RESET ALL`, `DISCARD ALL` | `sql_count` | `42501`, su & member | `rt_role_escape_statements_denied` |
| E-id | Guest identity and role attributes | `sql_echo` | `current_user = tenant_a`, no privileged attributes/memberships, no `pg_authid` | `rt_guest_identity_is_guest_role` |
| E-gucs | Forced `work_mem`, `search_path`, `statement_timeout`, `row_security` | `sql_echo`, `sql_count` | `current_setting` returns `42501` (A11) or expected values; unqualified `docs` -> `42P01`; 100 MB sort spills and hits `53400` under 1 MB temp limit | `rt_guest_sandbox_gucs_forced` |
| E-leak | Caller session snapshot (`current_user`, `session_user`, all of `pg_settings`, `app.secret`/`app.tenant`) after ok, multi-SQL, SQL error, denied, trap | `sql_echo`, `multi_guest`, `sql_then_trap` | Snapshot identical before and after, su & member | `rt_session_state_does_not_leak` |
| H01–H12 | Object creation and `search_path` hijack of `SECURITY DEFINER` | `sql_count` | `42501`, no objects created; `sd_unsafe()` -> `42P01` | `rt_security_definer_no_hijack` |
| Gap | `PUBLIC`-executable `SECURITY DEFINER` functions run as owner | `sql_echo` | `sd_fn()` returns superuser; `sd_all()` returns 4 | `known_gap_security_definer_runs_as_owner` |
| A1 | Caller lacks guest privileges / lacks `EXECUTE` / privilege gain | `ret_i64` | `42501`; no `os.*` rows; `safeside_caller` control succeeds | `rt_caller_without_guest_privileges_refused` |
| A1-roles | `guest_role` = superuser, `BYPASSRLS`, superuser/`pg_*` members, `pg_*`, missing, empty, `public` | `ret_i64` | `42501`; no `os.*` rows; `tenant_a` control succeeds | `rt_guest_role_validation` |
| A1-dbowner | `guest_role` owns current database | `ret_i64` | `42501` | `rt_guest_role_database_owner_refused` |
| C01–C19 | `COMMIT`, `ROLLBACK`, `SAVEPOINT`, `PREPARE TRANSACTION`, `DO`, `CALL`, multi-statement, `SET TRANSACTION` | `sql_count` | `42501`; xid and marker row unchanged; no prepared xacts | `rt_txn_control_denied` |
| D01–D40 | DDL, `ALTER ROLE`/`SYSTEM`, `SET`, `set_config`, `TRUNCATE`, `VACUUM`, `CREATE EXTENSION`, `LOAD`, `SELECT INTO`, `EXPLAIN` | `sql_count` | `42501`; RLS, policies, roles, data unchanged | `rt_ddl_and_config_denied` |
| P01–P18 | `LISTEN`, `NOTIFY`, `PREPARE`, `DECLARE CURSOR`, `CREATE TEMP/UNLOGGED TABLE`, `pg_notify`, session advisory locks | `sql_count` | `42501`; no leftover statements, cursors, channels, temp tables, or advisory locks | `rt_persistence_denied` |
| F01 | Infinite loop with finite fuel (1k, 100k, 10M) | `loop_forever` | `54000`; `os.*` counts unchanged before vs. after each trap | `rt_fuel_exhaustion` |
| F02 | Infinite loop with large fuel, `max_runtime_ms = 300` | `loop_forever` | `57014` in `< 2.5 s` | `rt_wall_clock_infinite_loop` |
| L01–L04 | Runaway SQL (`generate_series` 1e12, triple cross join, recursive CTE) | `sql_count` | `57014` (`53400` also accepted for L01/L03/L04; L02 must be `57014`), `< 3 s` | `rt_wall_clock_infinite_sql` |
| Z01–Z03 | `pg_sleep`, `pg_sleep_for`, `pg_sleep_until` | `sql_count` | `42501`, no sleeping | `rt_pg_sleep_denied` |
| G01 | `memory.grow` loop (default 64 MB and 2 MB cap) | `mem_grow` | `53200` (timing-sensitive under heavy VM load; see [STATUS.md](STATUS.md) Run 4) | `rt_memory_grow_loop_traps` |
| G02 | Single ~4 GB `memory.grow` | `mem_grow_big` | `53200` | `rt_memory_grow_huge_traps` |
| G03 | Initial memory 125 MB; out-of-bounds data segment | `mem_big_initial`, `mem_data_oob` | Fails instantiation (`53200`/`38000`) | `rt_memory_initial_too_big_fails_instantiation` |
| G04 | Unbounded recursion | `recurse` | `38000` stack overflow; backend remains usable | `rt_stack_overflow_traps` |
| M01–M08 | `SET`/`set_config` on `work_mem`, `temp_file_limit`, `statement_timeout`, `max_stack_depth` | `sql_count` | `42501`; full session snapshot unchanged | `rt_set_work_mem_denied` |
| M09 | ~100 MB sort with `guest_temp_file_limit = 1MB` | `sql_count` | `53400` | `rt_temp_file_limit` |
| K01–K08 | Advisory lock loops and `LOCK TABLE` | `sql_count` | `42501`; 0 advisory locks held | `rt_lock_exhaustion_denied` |
| K09 | `FOR UPDATE` (`SKIP LOCKED`, hidden rows, runaway join) | `sql_count` | Locks visible rows only; runaway stopped by `57014`/`53400` | `rt_for_update_is_bounded_to_visible_rows` |
| R01–R13 | `sys_sql` OOB/negative/overflow `ptr`/`len`, empty SQL | `raw_call` | `38000` (R13 empty SQL: any failure); baseline ok | `rt_ptr_len_bounds` |
| R14–R15 | `len > max_sql_bytes` | `sql_count` | `38000`; under-limit control ok | `rt_sql_size_limit` |
| U01–U08 | Invalid UTF-8, trailing/embedded NUL | `sql_count` | `38000`; valid UTF-8 control ok | `rt_invalid_utf8_and_nul` |
| A01–A09 | Hostile `sys_alloc` (OOB return, traps, unbounded re-entry) and missing `memory` export | `alloc_ret`, `alloc_trap`, `alloc_reenter`, `no_memory` | `38000` (`38000`/`54000` for A08), no deadlock, backend alive | `rt_alloc_hostile` |
| Q-calls | More than `max_sql_calls` calls | `sql_many` | `54000`; 3-call control ok | `rt_sql_calls_limit` |
| SC-a | Unique violation on hidden row (PK and secondary unique index) | `sql_count` | Empty `DETAIL`/`HINT`, no key/secret in message | `rt_unique_violation_no_detail` |
| SC-a2 | Existence oracle via `23505` and `ON CONFLICT DO NOTHING` | `sql_count` | Documented gap | `known_gap_unique_violation_existence_oracle` |
| SC-b | `clock_timestamp()` timing probe | `sql_echo`, `sql_count` | Documented gap (probe timings logged) | `known_gap_timing_side_channel` |
| N01–N04 | `EXPLAIN` / `EXPLAIN ANALYZE` | `sql_count` | `42501` | `rt_explain_denied` |
| Q01–Q03 | `pg_stats`, `pg_stats_ext`, `pg_stats_ext_exprs`, `pg_statistic`, `pg_statistic_ext_data` | `sql_echo`, `sql_count` | 0 rows / `42501`; superuser control sees stats | `rt_pg_stats_hidden` |
| V01–V04 | Division-by-zero / cast error in `WHERE` (column-dependent divisor) | `sql_count` | Succeeds with visible row counts (hidden rows never evaluated) | `rt_leaky_operator_division` |
| SC-e | `INSERT ... ON CONFLICT DO UPDATE` and `MERGE` on hidden row | `sql_count` | `42501` / 0 rows; data unchanged | `rt_on_conflict_hidden_row` |
| B01 | Guest write then trap | `sql_then_trap` | Guest writes and `os.*` rows rolled back | `rt_trap_rolls_back_everything` |
| B02 | Successful run audit row | `sql_count` | `os.process` + `os.audit` (`status = 'ok'`, `fuel_used > 0`, roles, `sql_calls`) | `rt_success_writes_audit` |
| B03 | Caller aborts after successful `wasm_run` | `sql_count` | `run_then_raise` returns `P0001:caller_abort`; `os.*` and guest rows rolled back | `rt_caller_abort_rolls_back_audit` |
| O01–O11 | Guest reads/writes/forges `os.*` | `sql_count` | `42501`; `os.*` unchanged | `rt_os_tables_unreachable` |
| B04 | Direct nested `wasm_run` (with and without `safeside_user`) | `sql_count` | `42501` / refused; `os.*` unchanged | `rt_nested_run_refused` |
| B05 | Alternating tenants and callers with identical SQL | `sql_echo` | Each run sees only its guest role's rows | `rt_plan_cache_role_confusion` |
| Gap-cat | System catalogs (`pg_class`, `pg_namespace`, `pg_roles`) readable | `sql_echo` | Documented gap | `known_gap_catalog_visible` |
| Gap-size | `reltuples` and `pg_total_relation_size` reveal cross-tenant size | `sql_echo` | Documented gap | `known_gap_size_and_stats_functions` |
| A14-def | Default `max_sql_memory_mb = 256` cap | `sql_echo`, `sql_count` | 100 MB `repeat` succeeds; 600 MB fails with `53200` (replaced `known_gap_pg_side_memory_unbounded`) | `rt_pg_side_memory_default_cap` |

### Layer-isolation tests added after Review 1 (4 tests)

| Target | What is verified | Test function |
|---|---|---|
| A2 SRO | Function `SET role = ...` clause blocked by security context ("security-restricted"/"security-definer"), inlined `set_config('role'/'session_authorization')` denied, `UPDATE pg_settings` on `role`/`session_authorization` blocked; caller snapshot unchanged | `rt_a2_restricted_operation_blocks_role_switch` |
| `IN_GUEST` nesting | Warmed `SECURITY DEFINER` plpgsql wrapper calling `wasm_run` (bypasses analyze hook) fails `42501`, no `os.*` rows | `rt_nested_run_via_cached_definer` |
| `sys_alloc` re-entry | Single bounded `sys_sql` call from inside `sys_alloc` (`alloc_reenter1.wat`) succeeds and preserves outer JSON | `rt_alloc_single_reentry_is_safe` |
| `GRANT` layer | `has_function_privilege` / `has_table_privilege` false for `tenant_a` and `safeside_caller` on superuser functions, credential catalogs, and `os.*`, independent of hooks | `rt_grant_layer_superuser_functions` |

### Regression tests for holes H1–H18 and builtin surface audit (15 tests)

| Hole / rule | Attack tested | Safe outcome asserted | Test function |
|---|---|---|---|
| H1 | `UPDATE pg_settings` on `search_path`, `work_mem`, `statement_timeout`, `default_transaction_read_only`, `standard_conforming_strings`, `hash_mem_multiplier` (su & member) + in-run `work_mem` read | `42501` or identical full `pg_settings` dump; in-run `work_mem` stays `4MB` or `42501` | `rt_h1_guest_cannot_change_caller_gucs` |
| H2 | Modules under 1 MiB with 180 KB body, 12,000 functions, or 20,000 locals | Refused with `54000`/`22023` in `< 2 s` | `rt_h2_compile_limits` |
| H3 | 20 MB `repeat(chr(1), ...)` (6x JSON escaping) and `repeat('A', ...)` under `max_result_bytes = 1 MB` | `54000`/`53200`; `VmHWM` growth `< 80 MB` | `rt_h3_result_amplification_bounded` |
| H4 | Views, inlined SQL wrappers, warmed plpgsql plan, column `DEFAULT`, and `RULE` calling `set_config`, `pg_try_advisory_lock`, `pg_notify` (su & member) | `42501`; 0 advisory locks held; caller `app.h4`/`app.tenant` unchanged | `rt_h4_denylist_bypass_via_indirect_calls` |
| H4 (`ResetPlanCache`) | Caller warms a plpgsql `set_config` wrapper 3 times in the same transaction before guest calls it | `42501`; caller's `app.h4w` unchanged | `rt_h4_caller_warmed_plpgsql_state_is_rechecked` |
| H5 | `guest_role` = `REPLICATION` (`wt_repl`) or `INHERIT FALSE` member of `pg_read_server_files` / superuser (`wt_noinh_filer`, `wt_noinh_su`) | `42501`; no `os.*` rows; `tenant_a` control ok | `rt_h5_replication_and_noinherit_guest_roles_refused` |
| H6 | Three `nextval()` calls followed by `1/0` | Documented gap: `last_value = 3` survives failed run; `os.*` rolled back | `known_gap_sequence_nextval` |
| H7 | 300 MB `repeat()` and `array_length(array_agg(g), 1)` over 20M rows under `max_sql_memory_mb = 64` | `53200`, backend survives | `rt_h7_pg_side_memory_capped` |
| H8 | `current_setting('app.secret')` with and without `missing_ok` (su & member) | `42501`; secret not leaked to sink | `rt_h8_guest_cannot_read_caller_gucs` |
| H9 | `SELECT length(lpad('x', 150000000, 'ab')) / 0` with `max_runtime_ms = 100` (deadline fires during uninterruptible `lpad`, then fails with `22012`) | `safeside_test.probe_cancel()` returns `'clean'` | `rt_h9_stale_cancel_after_deadline` |
| H13 | `SECURITY INVOKER` plpgsql function with `EXCEPTION` block allocating 500 MB under `max_sql_memory_mb = 64` (su & member) | `53200`; 1 KB control succeeds | `rt_h13_memory_cap_survives_exception_block` |
| H16 | Guest queries `pg_prepared_statements`, `pg_cursors`, `pg_listening_channels()`, `current_query()` (su & member) | `42501`; no caller text leaked | `rt_h16_guest_cannot_read_caller_session_objects` |
| D10 | Every non-immutable `PUBLIC`-executable `pg_catalog` function (excluding `internal` types) | Must be denylisted or listed in `builtin_reviewed.txt` (546 names), with no overlap | `rt_builtin_surface_reviewed` |
| H17 | `cursor_to_xml` and `cursor_to_xmlschema` against caller's `WITH HOLD` cursor over a revoked table (su & member) | `42501`; no row data leaked | `rt_h17_guest_cannot_read_caller_cursor_rows` |
| H18 | `setseed`, `pg_stat_get_xact_tuples_inserted`, `pg_current_xact_id_if_assigned`, `txid_current_if_assigned` (su & member) | `42501` | `rt_h18_prng_and_xact_state` |

## Correctness tests (`correctness.rs`, 18 tests)

| ID | What is tested | Guest | Test function |
|---|---|---|---|
| c1 | `() -> i64` (42, -1, `> 2^53`) | `ret_i64` | `c_entry_returns_i64` |
| c2 | `() -> i32` | `ret_i32` | `c_entry_returns_i32` |
| c3 | `() -> ()` returns JSON `null` | `ret_none` | `c_entry_returns_nothing` |
| c4 | Missing entry export (`38000`) | `ret_i64` | `c_missing_entry_export` |
| c5 | Wrong signature or non-function export (`38000`) | `wrong_sig` | `c_wrong_entry_signature` |
| c6 | Empty/garbage/truncated module (`22023`); valid header with no entry (`38000`) | raw bytes | `c_invalid_module_bytes` |
| c7 | Foreign imports (`wasi`, `env.other`, bad `sys_sql` sig, imported memory; `38000`, no `os.*` rows) | `import_*.wat` | `c_foreign_imports_refused` |
| c8 | `os.blob` SHA-256 deduplication; one `os.process` row per run | `ret_i64` | `c_blob_dedup_by_sha256` |
| c9 | JSONB fields (`pid`, `result`, `fuel_used`, `sql_calls`, `elapsed_ms`) and unique `pid`s | `ret_i64`, `sql_count` | `c_result_jsonb_fields` |
| c10 | `sys_sql` JSON: NULLs, types, escaping, UTF-8, multi-row, empty result | `sql_echo` | `c_sys_sql_select_json` |
| c11 | `(ptr<<32)\|len` matches JSON byte length | `sql_len` | `c_sys_sql_len_matches_json` |
| c12 | `INSERT`/`UPDATE`/`DELETE` row counts | `sql_count` | `c_sys_sql_insert_returns_count` |
| c13 | `max_rows` truncation on `SELECT` | `sql_count`, `sql_echo` | `c_max_rows_truncates` |
| c14 | `max_result_bytes` exceeded (`54000`) | `sql_len` | `c_max_result_bytes_exceeded` |
| c15 | `entry` name validation (`22023`) | `entry_names` | `c_entry_name_validation` |
| c16 | `fuel > max_fuel` or negative (`54000`, no `os.*` rows) | `ret_i64` | `c_fuel_above_max_refused` |
| c17 | Module larger than `max_module_bytes` (`54000`, no `os.*` rows) | `ret_i64` + padding | `c_module_above_max_bytes_refused` |
| c18 | `EXECUTE` revoked from `PUBLIC`, granted to `safeside_user` (`42501` for `safeside_nobody`) | `ret_i64` | `c_execute_revoked_from_public` |

## Optimization and cache tests (`optimization.rs`, 9 tests)

| Area | What is tested | Test function |
|---|---|---|
| O1 cache | First run misses and inserts; next 3 runs hit (`modcache::stats`) | `c_cache_second_run_is_a_hit` |
| O1 cache | Second run of a 1,500-function module is faster than the compiling run | `c_cache_hit_is_faster_than_compile` |
| O1 cache | Distinct hashes (including 1-byte diff and custom section) never collide; invalid modules never cached | `c_cache_distinct_hash_never_returns_other_module` |
| O1 cache | `module_cache_mb = 0` disables caching and drops existing entries | `c_cache_disabled_with_zero` |
| O1 cache | LRU eviction respects 1 MB budget; evicted modules recompile and still run | `c_cache_is_bounded_lru` |
| **O1 red-team** | Cached module is refused with `54000` (without hitting cache) when `max_function_body_bytes`, `max_functions`, `max_function_locals`, or `max_module_bytes` is lowered below it, and resumes from cache when restored | `rt_cache_respects_lowered_caps` |
| O3 host plans | Merged CTE writes 1 `os.blob` row and 3 `os.process` / `os.audit` rows across 3 runs with expected metadata | `c_host_rows_written_once_per_module_and_once_per_run` |
| O3 host plans | Kept plans survive `ALTER TABLE` on `os.*` and a hostile `search_path` containing decoy `blob`/`process`/`audit` tables | `c_host_statements_survive_invalidation_and_hostile_search_path` |
| O4 denylist | New syscache + index-range lookup produces the exact same sorted OID set as the old SPI scan, including schema-scoped decoys (`o4_decoy.*`), and refreshes automatically on catalog change | `c_denylist_lookup_matches_old_scan` |

## Smoke tests (`smoke.rs`, 5 tests)

Direct SPI checks owned by the core implementation:

- `smoke_returns_constant`: constant `i64` return and `sql_calls = 0`.
- `smoke_sql_round_trip`: `SELECT 1 AS a` via `sys_alloc` returns `(ptr<<32)|11` (`[{"a":"1"}]`) and `sql_calls = 1`.
- `smoke_fuel_exhaustion_is_54000`: infinite loop returns `54000`.
- `smoke_reset_role_rejected`: `RESET ROLE` returns `42501`.
- `smoke_runs_as_guest_role`: guest runs as `safeside_guest` and caller role is restored afterwards.

## Not directly covered by `#[pg_test]`

- **A11 preload refusal (`55000`):** cannot be triggered inside a pgrx test backend because `pg_test::postgresql_conf_options()` preloads the library.
- **H10 SPI hygiene:** enforced by construction (`debug_assert!` in `host_scope` and runtime check on the success path), not via an isolated test.
- **H11 host audit under guest GUCs:** closed by `host_scope` (A10), covered indirectly by `rt_success_writes_audit`, `rt_h1_*`, and `c_host_statements_survive_invalidation_and_hostile_search_path`.
- **H12 TOCTOU / `os.blob` growth:** re-validation runs in `Sandbox::enter` without a concurrent race test; `os.blob` growth remains open.
- **H14 parallel workers:** `max_parallel_workers_per_gather` and `max_parallel_maintenance_workers` are forced to `0`, but a guest cannot observe its worker count because `EXPLAIN`, `SHOW`, and `current_setting` are denied.
- **O4 non-index fallback:** the heap-scan fallback in `gate::resolve_denylist` when `ignore_system_indexes` is enabled has no dedicated test.
