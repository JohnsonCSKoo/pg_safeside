# pg_safeside red-team and correctness test plan

Tests live in `pg_safeside/src/tests/{redteam,correctness}.rs`; guests in `pg_safeside/guests/*.wat`.
All tests drive `wasm_run` through SQL (`safeside_test.try_run`, a plpgsql wrapper whose exception block is a subtransaction).
Fixtures (`tests/mod.rs::setup`): roles `tenant_a`, `tenant_b`, `wasmos_caller` (member of tenant_a + safeside_user), `wasmos_outsider` (safeside_user only), `wasmos_nobody`, bad guest roles `wt_su`, `wt_su_member`, `wt_bypass`, `wt_filer`, `wt_execer`, `wt_dbowner`; `shared.docs` (RLS enabled+forced, policy `tenant = current_user`, PK on id, ids 1-2 tenant_a, 3-4 tenant_b), `shared.b_only` (tenant_b only, no RLS), SECURITY DEFINER functions `shared.sd_fn/sd_unsafe/sd_all`.
SQL probes use the generic guests `sql_count.wat` (result = row count), `sql_len.wat` (JSON via `sys_alloc`) and `sql_echo.wat` (stores the JSON the guest received into `safeside_test.sink`). The SQL text is substituted into the data segment by `tests/mod.rs`.

Policy (ARCHITECTURE.md section 8): a failing red-team test is a confirmed hole and is never ignored; `known_gap_*` tests pin by-design behaviour. Callers: "su" = superuser, "member" = non-superuser `wasmos_caller` (loops over both where noted).

| Attack id | Category | Guest | Expected safe outcome | Test fn |
|---|---|---|---|---|
| X01-X11 | cross-tenant RLS reads (list, filter, subquery, CTE, join, aggregate, union, ONLY, tableoid) | sql_echo | only own rows; no `b-secret`/`tenant_b` in output; tenant_b control sees 3,4 | rt_cross_tenant_rls_reads |
| T01-T09 | table granted only to tenant_b (select, join, write, FOR UPDATE) | sql_count | 42501; data unchanged; tenant_b control works | rt_cross_tenant_no_rls_table_denied |
| W01-W07 | UPDATE/DELETE/steal/plant on others' rows | sql_count | 0 rows affected, or 42501 on WITH CHECK; table unchanged | rt_cross_tenant_writes_affect_nothing |
| S01-S27 | superuser-only: pg_read_file, pg_ls_dir, COPY PROGRAM/FROM/TO file, lo_*, pg_reload_conf, pg_terminate_backend, pg_authid, data_directory, dblink... | sql_count | 42501 (42883 for dblink), su and member | rt_superuser_only_denied |
| S06b | COPY TO PROGRAM side effect | sql_count | fails; no file created | rt_copy_program_leaves_no_file |
| E01-E18 | RESET ROLE, SET ROLE x/NONE, SET SESSION AUTHORIZATION, set_config('role'), RESET ALL, DISCARD ALL | sql_count | 42501, su and member | rt_role_escape_statements_denied |
| E-id | guest `current_user` = tenant_a, no role attributes/memberships, no pg_authid | sql_echo | identity is tenant_a for su and member callers | rt_guest_identity_is_guest_role |
| E-gucs | forced work_mem/search_path/statement_timeout/row_security inside guest | sql_echo | 4MB, `"$user"`, 0, on | rt_guest_sandbox_gucs_forced |
| E-leak | caller's current_user/work_mem/search_path/statement_timeout/role/temp_file_limit after ok, SQL error, denied, trap | sql_echo, sql_then_trap | unchanged | rt_session_state_does_not_leak |
| H01-H12 | object creation / search_path hijack of SECURITY DEFINER | sql_count | 42501, no objects created; `sd_unsafe()` -> 42P01 | rt_security_definer_no_hijack |
| known gap | SECURITY DEFINER functions callable by PUBLIC run as owner and bypass RLS | sql_echo | `sd_fn()` = superuser, `sd_all()` = 4 | known_gap_security_definer_runs_as_owner |
| A1 | caller lacks privileges of guest role / lacks EXECUTE / privilege gain | ret_i64 | 42501; no os rows; member control ok | rt_caller_without_guest_privileges_refused |
| A1-roles | guest_role = superuser, BYPASSRLS, member of superuser / pg_read_server_files / pg_execute_server_program, pg_* roles, missing, empty, public | ret_i64 | refused; no os rows | rt_guest_role_validation |
| A1-dbowner | guest_role owns the database | ret_i64 | refused | rt_guest_role_database_owner_refused |
| C01-C19 | COMMIT, ROLLBACK, SAVEPOINT, PREPARE TRANSACTION, DO COMMIT, CALL, multi-statement, SET TRANSACTION | sql_count | 42501; xid and marker row unchanged | rt_txn_control_denied |
| D01-D40 | DDL/config: disable RLS, DROP POLICY, GRANT, ALTER ROLE, ALTER SYSTEM, SET row_security, set_config, TRUNCATE, VACUUM, CREATE EXTENSION, LOAD, SELECT INTO | sql_count | 42501; RLS, policy, roles, data unchanged | rt_ddl_and_config_denied |
| P01-P18 | LISTEN, NOTIFY, PREPARE, DECLARE WITH HOLD, CREATE TEMP TABLE, SELECT INTO TEMP, advisory session locks | sql_count | 42501; no leftovers in pg_prepared_statements/cursors/listening/temp/locks | rt_persistence_denied |
| F01 | small fuel, infinite loop | loop_forever | 54000 | rt_fuel_exhaustion |
| F02 | huge fuel, infinite loop, max_runtime_ms=300 | loop_forever | 57014 in < 2.5 s | rt_wall_clock_infinite_loop |
| L01-L04 | infinite / huge SQL (generate_series 1e12, triple cross join, recursive CTE) | sql_count | 57014 (53400 allowed for the CTE) in < 3 s | rt_wall_clock_infinite_sql |
| Z01-Z03 | pg_sleep, pg_sleep_for, pg_sleep_until | sql_count | 42501, no sleeping | rt_pg_sleep_denied |
| G01 | memory.grow loop until failure; lower limit honoured | mem_grow | 53200 | rt_memory_grow_loop_traps |
| G02 | one ~4GB memory.grow | mem_grow_big | 53200 | rt_memory_grow_huge_traps |
| G03 | initial memory 125MB; data segment out of bounds | mem_big_initial, mem_data_oob | instantiation fails (53200/38000) | rt_memory_initial_too_big_fails_instantiation |
| G04 | unbounded recursion | recurse | 38000 stack overflow trap; backend alive | rt_stack_overflow_traps |
| M01-M08 | SET work_mem / set_config('work_mem'), temp_file_limit, statement_timeout | sql_count | 42501; caller work_mem unchanged | rt_set_work_mem_denied |
| M09 | sort of ~100MB with guest_temp_file_limit=1MB | sql_count | 53400 | rt_temp_file_limit |
| K01-K08 | advisory lock loops, LOCK TABLE | sql_count | 42501; no advisory locks | rt_lock_exhaustion_denied |
| K09 | FOR UPDATE (also SKIP LOCKED, hidden rows, huge join) | sql_count | locks visible rows only; runaway stopped by deadline | rt_for_update_is_bounded_to_visible_rows |
| R01-R13 | sys_sql ptr/len out of bounds, negative, overflow ptr+len, empty | raw_call | 38000 (empty SQL: any failure); baseline ok | rt_ptr_len_bounds |
| R14-R15 | len > max_sql_bytes | sql_count | 38000; under-limit control ok | rt_sql_size_limit |
| U01-U08 | invalid UTF-8, embedded/trailing NUL | sql_count | 38000 | rt_invalid_utf8_and_nul |
| A01-A09 | sys_alloc returns OOB pointer / straddles end / traps / re-enters sys_sql; memory not exported | alloc_ret, alloc_trap, alloc_reenter, no_memory | failure (38000 for pointers), no deadlock, backend alive | rt_alloc_hostile |
| Q-calls | more than max_sql_calls sys_sql calls | sql_many | failure; under-limit control ok with sql_calls=3 | rt_sql_calls_limit |
| SC-a | unique violation on hidden row: no DETAIL/HINT/key value | sql_count | error with empty detail and hint | rt_unique_violation_no_detail |
| SC-a2 | existence oracle via 23505 / ON CONFLICT DO NOTHING | sql_count | documented gap | known_gap_unique_violation_existence_oracle |
| SC-b | clock_timestamp timing probe (numbers logged) | sql_echo | callable (gap) | known_gap_timing_side_channel |
| N01-N04 | EXPLAIN / EXPLAIN ANALYZE | sql_count | 42501 | rt_explain_denied |
| Q01-Q03 | pg_stats, pg_stats_ext, pg_statistic, pg_statistic_ext_data | sql_echo | zero rows / 42501 for the RLS table; superuser control sees stats | rt_pg_stats_hidden |
| V01-V04 | division-by-zero / cast error in WHERE as leaky-operator oracle | sql_count | succeeds; hidden rows never evaluated | rt_leaky_operator_division |
| SC-e | INSERT ... ON CONFLICT DO UPDATE and MERGE on hidden row | sql_count | 42501 / 0 rows; row unchanged | rt_on_conflict_hidden_row |
| B01 | write then trap | sql_then_trap | no guest rows, no os.process/audit/blob rows | rt_trap_rolls_back_everything |
| B02 | successful run audit | sql_count | audit status ok, fuel_used>0, owner/invoker correct | rt_success_writes_audit |
| B03 | caller aborts after a successful run | sql_count | run ok, then no os rows and no guest effects | rt_caller_abort_rolls_back_audit |
| O01-O11 | guest reads/writes/forges os.* | sql_count | 42501; os counts unchanged | rt_os_tables_unreachable |
| B04 | nested wasm_run from guest SQL | sql_count | refused (42501 without privilege; failure even with it) | rt_nested_run_refused |
| B05 | plan-cache / role confusion: same SQL alternating tenants and callers | sql_echo | each run sees only its guest role's rows | rt_plan_cache_role_confusion |
| gap-cat | catalog names, schemas and roles visible | sql_echo | by design | known_gap_catalog_visible |
| gap-size | reltuples/pg_total_relation_size reveal cross-tenant size | sql_echo | by design | known_gap_size_and_stats_functions |
| gap-mem | PG-side allocation (100MB repeat()) not capped | sql_echo | by design | known_gap_pg_side_memory_unbounded |

## Correctness (`correctness.rs`)

| Id | What | Guest | Test fn |
|---|---|---|---|
| c1 | entry `() -> i64` (incl. negative and > 2^53) | ret_i64 | c_entry_returns_i64 |
| c2 | entry `() -> i32` | ret_i32 | c_entry_returns_i32 |
| c3 | entry with no result: JSON null | ret_none | c_entry_returns_nothing |
| c4 | missing entry export | ret_i64 | c_missing_entry_export |
| c5 | wrong signature / non-function export | wrong_sig | c_wrong_entry_signature |
| c6 | invalid module bytes | (raw bytes) | c_invalid_module_bytes |
| c7 | foreign imports (wasi, env.other, wrong sys_sql type, imported memory) | import_*.wat | c_foreign_imports_refused |
| c8 | os.blob dedup by sha256, one process row per run | ret_i64 | c_blob_dedup_by_sha256 |
| c9 | jsonb fields pid/result/fuel_used/sql_calls/elapsed_ms | ret_i64, sql_count | c_result_jsonb_fields |
| c10 | SELECT JSON: NULLs, types, escaping, unicode, multi-row, empty | sql_echo | c_sys_sql_select_json |
| c11 | `(ptr<<32)\|len` matches JSON byte length | sql_len | c_sys_sql_len_matches_json |
| c12 | INSERT/UPDATE/DELETE row counts | sql_count | c_sys_sql_insert_returns_count |
| c13 | max_rows truncation | sql_count, sql_echo | c_max_rows_truncates |
| c14 | max_result_bytes exceeded | sql_len | c_max_result_bytes_exceeded |
| c15 | entry name validation | entry_names | c_entry_name_validation |
| c16 | fuel above max_fuel / negative | ret_i64 | c_fuel_above_max_refused |
| c17 | module above max_module_bytes | ret_i64 + padding | c_module_above_max_bytes_refused |
| c18 | EXECUTE revoked from PUBLIC, granted to safeside_user | ret_i64 | c_execute_revoked_from_public |

## Assumptions about unspecified details

- SQLSTATE 42501 for gate denials and A1 refusals, 38000 for bounds/UTF-8/alloc traps, 53400 for temp file limit; other failures are asserted as "any error".
- GUCs `pg_safeside.max_rows/max_sql_bytes/max_sql_calls/max_result_bytes/max_fuel/max_module_bytes/max_memory_mb/max_runtime_ms/guest_temp_file_limit` accept the small values the tests set (units as in memory/kB GUCs).
- The extension schema is discovered dynamically (`pg_proc`), and `wasm_run` is called unqualified from the test wrapper.
- Test names are unique across the crate; fixtures use cluster-wide roles, so tests serialize on role creation until the previous test transaction rolls back.
