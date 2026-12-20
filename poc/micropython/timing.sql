-- Run in a fresh session: the first call is the cold one (compile + instantiate), the rest are warm.
\set QUIET on
\pset pager off
CREATE TEMP TABLE m AS SELECT pg_read_binary_file(:'dir' || '/d1_ok.wasm') AS b;
DELETE FROM x.t;
\timing on
SELECT wasm_run(b, 'run', 1000000000) ->> 'result' AS r FROM m;
SELECT wasm_run(b, 'run', 1000000000) ->> 'result' AS r FROM m;
SELECT wasm_run(b, 'run', 1000000000) ->> 'result' AS r FROM m;
SELECT wasm_run(b, 'run', 1000000000) ->> 'result' AS r FROM m;
SELECT wasm_run(b, 'run', 1000000000) ->> 'result' AS r FROM m;
\timing off
