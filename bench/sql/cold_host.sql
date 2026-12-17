-- fresh session: warm the catalogs/caches the host bookkeeping needs with plain SQL first,
-- then time the first wasm_run. Isolates "first wasm_run" cost from "first touch of os.* tables".
\timing on
SELECT length(bytes) FROM bench.mods WHERE name = :'mod' \g /dev/null
INSERT INTO os.blob (hash, bytes, size) SELECT sha256(bytes), bytes, length(bytes) FROM bench.mods WHERE name = :'mod' ON CONFLICT DO NOTHING;
INSERT INTO os.process (owner_role, module_hash, fuel_budget, entry, invoker) SELECT 'safeside_guest', sha256(bytes), 1000, 'run', current_user FROM bench.mods WHERE name = :'mod';
INSERT INTO os.audit (pid, owner_role, invoker, module_hash, entry, fuel_budget, fuel_used, sql_calls, status, detail, started_at, finished_at) SELECT currval('os.process_pid_seq'), 'safeside_guest', current_user, sha256(bytes), 'run', 1000, 10, 0, 'ok', NULL, clock_timestamp(), clock_timestamp() FROM bench.mods WHERE name = :'mod';
SELECT count(*) FROM pg_catalog.pg_roles r WHERE r.rolsuper \g /dev/null
SELECT extowner FROM pg_catalog.pg_extension WHERE extname = 'pg_safeside' \g /dev/null
SELECT wasm_run((SELECT bytes FROM bench.mods WHERE name = :'mod'), 'run', 10000000000) \g /dev/null
SELECT wasm_run((SELECT bytes FROM bench.mods WHERE name = :'mod'), 'run', 10000000000) \g /dev/null
