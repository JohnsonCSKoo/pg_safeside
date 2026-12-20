-- Demo of the MicroPython guest on pg_safeside. Run through test.sh (psql -v dir=<dir with the .wasm files>).
\set VERBOSITY verbose
\set ON_ERROR_STOP off
\pset pager off
\set QUIET on

DROP SCHEMA IF EXISTS x CASCADE;
CREATE SCHEMA x;
CREATE TABLE x.t (i int);
CREATE TABLE x.secret (s text);
INSERT INTO x.secret VALUES ('top secret');
GRANT USAGE ON SCHEMA x TO safeside_guest;
GRANT INSERT, SELECT ON x.t TO safeside_guest;   -- NOT granted: x.secret
TRUNCATE os.audit;

\warn '=== 1. sql() INSERT + SELECT, commit, audit row'
SELECT wasm_run(pg_read_binary_file(:'dir' || '/d1_ok.wasm'), 'run', 1000000000);
SELECT count(*) AS rows_in_t, array_agg(i ORDER BY i) FROM x.t;
SELECT id, owner_role, invoker, entry, fuel_used, sql_calls, status FROM os.audit ORDER BY id;

\warn '=== 1b. 100 inserts + multi-row json result'
SELECT wasm_run(pg_read_binary_file(:'dir' || '/d5_rows.wasm'), 'run', 1000000000);
SELECT count(*) FROM x.t;
TRUNCATE x.t;

\warn '=== 2. Python exception / failing sql: whole run rolls back'
SELECT wasm_run(pg_read_binary_file(:'dir' || '/d2a_zero.wasm'), 'run', 1000000000);
SELECT count(*) AS rows_after_zero_div FROM x.t;
SELECT wasm_run(pg_read_binary_file(:'dir' || '/d2b_badsql.wasm'), 'run', 1000000000);
SELECT count(*) AS rows_after_bad_sql FROM x.t;
SELECT wasm_run(pg_read_binary_file(:'dir' || '/d2c_try.wasm'), 'run', 1000000000);
SELECT count(*) AS rows_after_caught_exc FROM x.t;

\warn '=== 3. escape attempts'
SELECT wasm_run(pg_read_binary_file(:'dir' || '/d3a_open.wasm'), 'run', 1000000000);
SELECT wasm_run(pg_read_binary_file(:'dir' || '/d3b_os.wasm'), 'run', 1000000000);
SELECT wasm_run(pg_read_binary_file(:'dir' || '/d3c_sys.wasm'), 'run', 1000000000);
\warn '--- infinite loop, fuel 300M'
SELECT wasm_run(pg_read_binary_file(:'dir' || '/d3d_loop.wasm'), 'run', 300000000);
\warn '--- infinite loop, fuel 1e10 (the maximum; does the wall clock fire first?)'
SELECT wasm_run(pg_read_binary_file(:'dir' || '/d3d_loop.wasm'), 'run', 10000000000);
\warn '--- wall clock: fuel at the maximum but max_runtime_ms lowered to 500'
SET pg_safeside.max_runtime_ms = 500;
SELECT wasm_run(pg_read_binary_file(:'dir' || '/d3d_loop.wasm'), 'run', 10000000000);
RESET pg_safeside.max_runtime_ms;
\warn '--- 200 MB bytearray'
SELECT wasm_run(pg_read_binary_file(:'dir' || '/d3e_alloc.wasm'), 'run', 1000000000);
\warn '--- same script, module built with an 80 MB static heap (initial memory above max_memory_mb = 64)'
SELECT wasm_run(pg_read_binary_file(:'dir' || '/big_heap.wasm'), 'run', 1000000000);
\warn '--- allocate in a loop until the heap is full'
SELECT wasm_run(pg_read_binary_file(:'dir' || '/d3f_alloc_loop.wasm'), 'run', 10000000000);
\warn '--- unbounded recursion'
SELECT wasm_run(pg_read_binary_file(:'dir' || '/d3g_recurse.wasm'), 'run', 1000000000);
SELECT count(*) AS rows_left_after_escapes FROM x.t;

\warn '=== 4. permission: x.secret not granted to safeside_guest'
SELECT wasm_run(pg_read_binary_file(:'dir' || '/d4_perm.wasm'), 'run', 1000000000);
SELECT count(*) AS rows_after_perm FROM x.t;

\warn '=== audit'
SELECT id, owner_role, entry, fuel_used, sql_calls, status FROM os.audit ORDER BY id;

