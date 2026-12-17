-- Plain-SQL stand-in for the blob/process/audit bookkeeping of one wasm_run (superuser, no wasm).
BEGIN;
INSERT INTO os.blob (hash, bytes, size) SELECT sha256(bytes), bytes, length(bytes) FROM bench.mods WHERE name = :mod ON CONFLICT DO NOTHING;
INSERT INTO os.process (owner_role, module_hash, fuel_budget, entry, invoker) SELECT 'safeside_guest', sha256(bytes), 1000, 'run', current_user FROM bench.mods WHERE name = :mod;
INSERT INTO os.audit (pid, owner_role, invoker, module_hash, entry, fuel_budget, fuel_used, sql_calls, status, detail, started_at, finished_at) SELECT currval('os.process_pid_seq'), 'safeside_guest', current_user, sha256(bytes), 'run', 1000, 10, 0, 'ok', NULL, clock_timestamp(), clock_timestamp() FROM bench.mods WHERE name = :mod;
COMMIT;
