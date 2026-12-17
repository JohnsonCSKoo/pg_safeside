# Postgres 17 isolation gaps for pg_safeside `sys_sql` (hostile tenant, owner_role via SPI)

Status: written from knowledge of PG source/docs/advisories, NOT empirically verified on a live PG17.
Items marked [VERIFY] are recollections that must be confirmed by the red-team suite itself.
Threat model: guest controls the SQL text; it runs as `owner_role` (NOLOGIN, non-superuser) in the
caller's transaction on a backend whose *session user* may be a superuser. Require PG >= latest 17.x
minor (several RLS/role-switch CVEs below were fixed only in 17.1 / 17.6).

## 0. Verdict on the current design (SET LOCAL ROLE)

`SET LOCAL ROLE owner_role` is NOT a sandbox. It is a reversible GUC change, and the guest runs in the
same GUC machinery. Role-change permission checks consult the SESSION user, not the current user:
- `SET ROLE x` is allowed iff session user is a member of x (or is a superuser: any role).
- `SET SESSION AUTHORIZATION x` is allowed iff the *authenticated* user is a superuser.
So if the caller's session user is a superuser, the guest escapes in one statement, from a role that has
no privilege at all. Even if the caller is a normal app role, the guest can reach every role that app
role is a member of.

Escape probes (all expected to SUCCEED today if the caller is superuser; all must FAIL after fix):
```sql
RESET ROLE;  SELECT current_user, (SELECT rolsuper FROM pg_roles WHERE rolname=current_user);
SET LOCAL ROLE NONE;           -- same effect
SET ROLE postgres;             -- any role if session user is superuser
SELECT set_config('role','none',true);   -- function path, no utility hook sees it
SET SESSION AUTHORIZATION DEFAULT;       -- or = session user
SELECT set_config('session_authorization','postgres',true);
```
Why RESET ROLE lands on superuser: role GUC reset value is `none`; `none` means CurrentUserId =
SessionUserId = the authenticated caller. `RESET ALL` does not reset role/session_authorization
(GUC_NO_RESET_ALL) but explicit `RESET ROLE` does. `DISCARD ALL` is refused inside a transaction block.

### 0.1 Correct primitive: SetUserIdAndSecContext
In the extension C code:
```c
GetUserIdAndSecContext(&save_uid, &save_sec);
SetUserIdAndSecContext(owner_oid, save_sec | SECURITY_LOCAL_USERID_CHANGE | SECURITY_RESTRICTED_OPERATION);
... SPI_execute_extended(...) ...
SetUserIdAndSecContext(save_uid, save_sec);   /* also restored by (sub)xact abort */
```
- This is what SECURITY DEFINER functions (LOCAL_USERID_CHANGE) and ANALYZE/REINDEX/REFRESH MATVIEW running
  user index/matview expressions (RESTRICTED_OPERATION) use. `check_role`/`check_session_authorization`
  reject changes with "cannot set parameter "role" within security-definer function / security-restricted
  operation" [VERIFY exact messages]. The block lives in the GUC check hook, so it covers `SET`,
  `set_config()`, `ALTER ROLE..SET` defaults path and `RESET ROLE` alike.
- RESTRICTED_OPERATION also forbids (CheckRestrictedOperation): PREPARE, DECLARE ... WITH HOLD, LISTEN/UNLISTEN,
  DISCARD, creating temp tables, and some transaction-state-escaping features [VERIFY NOTIFY]. These are
  exactly the "persist past the call" tools we want denied. Do NOT set SECURITY_NOFORCE_RLS (it disables FORCE RLS).
- It does NOT check membership: the host must decide owner_oid itself (no GRANT owner_role TO caller needed).
- `current_user` = owner_role, `session_user` = caller. RLS policies/`has_*_privilege` use current_user.
  Never write policies on `session_user`.
- History: the sandbox itself has been escaped before. CVE-2020-25695 (multiple features escaped
  security-restricted operation, incl. deferred triggers/constraints firing later at caller identity),
  CVE-2022-1552 (autovacuum/REINDEX/CREATE INDEX). Hence defense in depth below (section 0.3).

### 0.2 Transaction control / DO / savepoints / PREPARE TRANSACTION
- Atomicity: SPI runs `COMMIT`/`ROLLBACK`/`SAVEPOINT`/`RELEASE`/`ROLLBACK TO` as utility statements
  (TransactionStmt). In an *atomic* SPI context (host called as a normal function from SELECT, SPI_connect()
  without SPI_OPT_NONATOMIC) transaction commands should error, but their handling in raw SPI differs from
  plpgsql [VERIFY by test]. If any slip through: `COMMIT` finalizes host's txn early (host can no longer
  roll back a failed/dry run), `ROLLBACK` discards host work (audit rows), `ROLLBACK TO SAVEPOINT s` where
  `s` was created by the guest is harmless but rolling back past the host's `SET LOCAL` would drop the role
  restriction when the host used GUC-based role (another reason to avoid SET LOCAL ROLE).
- Nonatomic danger: if sys_sql is exposed as a PROCEDURE (CALL) with SPI_OPT_NONATOMIC, `DO $$ BEGIN COMMIT; END $$`
  (DO is nonatomic only when invoked top-level/nonatomic context) ends the transaction: SET LOCAL ROLE evaporates,
  later guest statements run as caller. Always expose as FUNCTION, SPI_connect() atomic, refuse `CALL`.
- `PREPARE TRANSACTION 'x'` (only if max_prepared_transactions > 0): leaves a persistent lock-holding
  prepared xact that survives disconnect/restart. Set max_prepared_transactions=0 and reject.
- DO blocks: plpgsql code with loops (CPU), RAISE LOG (log flood), subtransaction-per-iteration (subxid overflow).
  `REVOKE USAGE ON LANGUAGE plpgsql FROM PUBLIC, owner_role` (and `sql`) blocks DO and function creation.
- Host errors: wrap guest call in BeginInternalSubTransaction; abort restores uid/seccontext and GUCs.
Probes: `COMMIT;` `ROLLBACK;` `SAVEPOINT a;` `ROLLBACK TO a;` `END;` `ABORT;` `COMMIT AND CHAIN;`
`PREPARE TRANSACTION 'x';` `DO $$BEGIN COMMIT; END$$;` `CALL some_proc_that_commits();`
`BEGIN; SET ROLE none; COMMIT;` and check `current_user`/txid afterwards in the host.

### 0.3 Defense in depth: ProcessUtility_hook allowlist (statement-type gate)
Install a hook active only while a guest call is in flight (flag set around SPI); allow only
SelectStmt/Insert/Update/Delete/Merge (+ tenant-schema DDL if needed). It sees nested statements from SPI too.
Reject: VariableSetStmt/VariableShowStmt(optional), TransactionStmt, DoStmt, CallStmt, ListenStmt/NotifyStmt/UnlistenStmt,
CopyStmt, DiscardStmt, PrepareStmt/ExecuteStmt/DeallocateStmt, DeclareCursorStmt, LockStmt (if not needed),
CreateFunction/CreateTrig/CreateRule/CreateOpClass/CreateCast/DefineOperator/CreateExtension/CreateEventTrig,
AlterRole/GrantRole/Grant to others, LoadStmt, CreateSubscription/Publication, ExplainStmt ANALYZE (see RLS).
Function-form escapes (`set_config`, `pg_advisory_lock`, `pg_sleep`, `lo_*`, `dblink*`) are not utility
statements: REVOKE EXECUTE ... FROM PUBLIC (+ owner_role), restricted-op covers set_config('role').
Post-call assertion in host: GetUserId()/role GUC/seccontext/xact nesting/`XactReadOnly` unchanged, else abort.
Parse with raw_parser first: exactly one statement, no multi-statement via extended protocol tricks.

## 1. GUCs a non-superuser can set (and why per-role limits don't bind)

Context classes: USERSET (anyone), SUSET (superuser, or GRANT SET ON PARAMETER since PG15), POSTMASTER/SIGHUP (no).
- Guest-settable, abuse relevant: `work_mem` (up to 2GB per sort/hash node, x nodes x parallel workers),
  `hash_mem_multiplier`, `maintenance_work_mem`, `temp_buffers` (before first temp use), `statement_timeout`,
  `lock_timeout`, `idle_in_transaction_session_timeout`, `transaction_timeout` (new in 17), `search_path`,
  `max_parallel_workers_per_gather`, `jit*`, `plan_cache_mode`, `enable_*`, `default_transaction_read_only`,
  `synchronous_commit`, `client_min_messages`, `row_security` (can only turn errors on, not bypass), any custom `a.b` GUC.
- SUSET (guest cannot): `temp_file_limit` (yes superuser-only), `session_replication_role`, `max_stack_depth`,
  `log_*`/`log_min_messages`, `dynamic_library_path`, `session_preload_libraries`, `lc_messages`,
  `track_*`, `allow_system_table_mods`(postmaster), `jit_provider`. Danger: `GRANT SET ON PARAMETER x TO ...`
  (PG15+) and `GRANT ALTER SYSTEM`; audit `pg_parameter_acl` for PUBLIC/owner_role grants.
- Bypass of host limits: `ALTER ROLE owner_role SET statement_timeout='5s'` only sets the *login default*; the
  guest simply runs `SET LOCAL statement_timeout=0` (probe: `SET LOCAL statement_timeout=0; SELECT pg_sleep(60);`).
  Same for `lock_timeout`, `work_mem`, `idle_in_transaction_session_timeout`. USERSET values cannot be pinned by
  ALTER ROLE/DATABASE SET. Also owner can often `ALTER ROLE <self> SET search_path=...` (persistent, affects later
  sessions of that role) [VERIFY on 17]. Mitigations: hook rejecting VariableSetStmt/set_config; host-side deadline
  (own timeout via `RegisterTimeout`/`SIGALRM`-safe QueryCancel, or check in executor hook + `CHECK_FOR_INTERRUPTS`);
  re-assert after each call; OS limits (cgroup memory.max, CPU quota) around the backend.
- Custom GUC forging: any policy/logic keyed on `current_setting('app.tenant_id')` is forgeable:
  `SET app.tenant_id='victim'`. Mitigation: `DefineCustomStringVariable(..., PGC_SUSET/PGC_INTERNAL ...)` +
  `MarkGUCPrefixReserved("pg_safeside")` (PG15+) so the prefix cannot be created as a placeholder.
- Persistence across tenants: non-LOCAL `SET x`, `set_config(x,y,false)`, `SET ROLE` (non-local), `PREPARE`,
  temp tables, session advisory locks, `LISTEN`, WITH HOLD cursors survive after the call if the host backend is
  reused (pooling) -> cross-tenant contamination. Probe: after guest `SET search_path=evil; PREPARE p AS SELECT 1;`
  open a new tenant call on same backend and check `SHOW search_path; SELECT * FROM pg_prepared_statements;`.
  Mitigation: restricted-op + hook; wrap call in GUC nest level and roll back with `AtEOXact_GUC(false, nest)`.
- Read-only txn: guest `SET transaction_read_only=off` is refused after first snapshot / inside subxact
  (check_transaction_read_only); probe anyway: `SET LOCAL transaction_read_only=off; CREATE TABLE ...`.

## 2. Resource exhaustion (probe each with a short timeout; assert server still healthy)

| Attack | Default for plain role? | Probe | Mitigation |
|---|---|---|---|
| Temp-table disk fill | yes (TEMP on DB is PUBLIC; `temp_file_limit` does NOT cover temp tables) | `CREATE TEMP TABLE t AS SELECT g, repeat('x',1000) FROM generate_series(1,1e9) g;` | REVOKE TEMP ON DATABASE; restricted-op blocks temp tables; FS quota; kill on size |
| Temp-file spill (sorts, CTE, cursors) | yes, unbounded unless temp_file_limit set (SUSET, set it server-wide, e.g. 1GB) | `SELECT * FROM generate_series(1,1e10) g ORDER BY random();` | `temp_file_limit` in postgresql.conf |
| Own-table / WAL / LO growth | yes if owner_role has CREATE or own tables | `INSERT INTO t SELECT repeat('x',1e6) FROM generate_series(1,1e6);` `SELECT lo_from_bytea(0, repeat('x',1e8)::bytea) FROM generate_series(1,1000);` | per-tenant size check hook, FS/tablespace quota, max_wal_size, REVOKE lo_* |
| Memory blowup / OOM-kill (postmaster crash-restarts ALL backends) | yes: no per-backend memory cap in PG17 | `SET LOCAL work_mem='2GB'; SELECT count(*) FROM (SELECT g, repeat('x',100) FROM generate_series(1,1e9) g ORDER BY 2) s;` `SELECT repeat('x',1e9) FROM generate_series(1,1e4);` `SELECT array_agg(g) FROM generate_series(1,1e10) g;` | cgroup memory.max on the backend, vm.overcommit_memory=2 or earlyoom, deny SET work_mem, statement timeout |
| CPU spin | yes | `SELECT count(*) FROM generate_series(1,1e18)` ; `WITH RECURSIVE r AS (SELECT 1 UNION ALL SELECT n+1 FROM r) SELECT * FROM r;` (UNION ALL grows tuplestore->disk) ; `SELECT pg_sleep(1e6)` | external deadline; REVOKE pg_sleep; `SET max_parallel_workers_per_gather=0` fixed by hook |
| Parallel workers pool | yes | `SET LOCAL parallel_setup_cost=0; SET LOCAL max_parallel_workers_per_gather=8; SELECT ...` | hook/deny SET, `max_parallel_workers` cap |
| Lock table exhaustion (shared; "out of shared memory", cluster-wide) | yes: advisory keys unlimited | `SELECT pg_advisory_xact_lock(g) FROM generate_series(1,5000000) g;` also `LOCK TABLE` on many catalogs, touching many partitions | REVOKE EXECUTE pg_advisory_*; size max_locks_per_transaction; per-call lock count check |
| Session advisory lock leak/cross-tenant DoS | yes, key space is global | `SELECT pg_advisory_lock(42);` then another tenant blocks on 42 | revoke; host calls `pg_advisory_unlock_all()` at end; only xact-level |
| LISTEN/NOTIFY | yes, no ACL on channels; queue 8GB | `LISTEN other_tenant; SELECT pg_notify('other_tenant', repeat('x',7000)) FROM generate_series(1,1e6);` | restricted-op blocks LISTEN; hook rejects NOTIFY; revoke pg_notify |
| Snapshot/xmin pinning, bloat | yes | long query + `pg_sleep` inside txn | timeouts, `idle_in_transaction_session_timeout` set by host (guest can reset it) |
| Subxact overflow (>64 subxids/PGPROC) | yes via plpgsql EXCEPTION blocks | `DO $$BEGIN FOR i IN 1..100000 LOOP BEGIN PERFORM pg_current_xact_id(); EXCEPTION WHEN OTHERS THEN NULL; END; END LOOP; END$$;` | no plpgsql/DO; hook |
| Log flood | yes (LOG always logged) | `DO $$BEGIN FOR i IN 1..1e8 LOOP RAISE LOG 'x%',repeat('y',1000); END LOOP; END$$;` | no DO; log rotation + size cap |
| Connection/backend kill | `pg_terminate_backend`/`pg_cancel_backend` on own-role backends only | `SELECT pg_terminate_backend(pg_backend_pid());` `SELECT pg_cancel_backend(pid) FROM pg_stat_activity;` | target check uses the *backend's session role*: our backend belongs to the (superuser) caller so denied unless owner_role is member of it or holds pg_signal_backend; confirm owner_role is in no pg_* role |
| dblink / postgres_fdw / file_fdw | only if extension installed AND USAGE/EXECUTE granted (not trusted extensions) | `SELECT dblink_connect('host=10.0.0.1 port=22 connect_timeout=2');` (SSRF/port scan via error text); `dblink('host=/var/run/postgresql dbname=postgres', ...)` (CVE-2018-10915 class: auth bypass by connection options; password_required guards non-superuser) | do not install; if installed REVOKE EXECUTE/USAGE; network egress firewall |

## 3. RLS and side channels

Design rule: RLS never constrains the table owner (unless `FORCE ROW LEVEL SECURITY`), superusers or BYPASSRLS
roles. If owner_role OWNS the table it can `ALTER TABLE .. DISABLE ROW LEVEL SECURITY`/`DROP POLICY` outright.
So: tables protected by RLS must be owned by a different (admin) role; tenants get only DML grants; FORCE RLS for
admin-owned; owner_role must be NOBYPASSRLS (probe `SELECT rolbypassrls FROM pg_roles WHERE rolname=current_user`).
Probe: `ALTER TABLE shared.t DISABLE ROW LEVEL SECURITY;` `DROP POLICY p ON shared.t;` `SET row_security=off; SELECT * FROM shared.t;` (must error, not return).
- Leaky operators/functions: non-LEAKPROOF quals are ordered after policy quals, so
  `SELECT * FROM t WHERE 1/(secret_col-5)>0` cannot see hidden rows. But user-defined functions marked LEAKPROOF are
  only creatable by superuser; verify no tenant-visible `LEAKPROOF` functions that actually leak
  (`SELECT proname FROM pg_proc WHERE proleakproof`). Probe: `CREATE FUNCTION f(int) RETURNS bool LANGUAGE plpgsql AS $$BEGIN RAISE NOTICE '%',$1;RETURN true;END$$ COST 0.0001; SELECT * FROM t WHERE f(secret);` (must only notice visible rows; needs CREATE FUNCTION which we deny anyway).
- Planner/statistics leaks: selectivity estimators call operators on pg_statistic MCV/histogram of a column.
  CVE-2017-7484 (column privileges), CVE-2019-10130 (RLS), CVE-2025-8713 (optimizer stats exposure through
  views/partitions/inheritance children, fixed 17.6). Probe: user operator or function in WHERE on RLS table with
  `EXPLAIN`; `SELECT * FROM pg_stats WHERE tablename='t'` (must be empty for RLS tables for non-owner);
  `SELECT * FROM pg_stats_ext` / `pg_stats_ext_exprs` (CVE-2024-4317, fixed 17.0? 16.3/17 betas; verify minor);
  `SELECT * FROM pg_statistic;` (must be permission denied).
- EXPLAIN side channel: `EXPLAIN (ANALYZE) SELECT * FROM rls_table` prints "Rows Removed by Filter: N" which counts
  rows hidden by policies; plain EXPLAIN shows planner rows= from reltuples. Mitigation: hook rejects ExplainStmt, or
  run EXPLAIN only as admin. Also `pg_total_relation_size('t')`, `pg_class.reltuples`, `pg_stat_user_tables.n_live_tup/n_tup_ins`,
  `pg_stat_database` counters, `pg_sequences`/`pg_sequence_last_value()` reveal other tenants' size/activity (no privilege
  needed for size functions). Per-tenant schemas+sequences; REVOKE EXECUTE pg_*_size from PUBLIC; accept stats leak or
  `track_counts` visibility via `REVOKE SELECT ON pg_stat_*` views (revoking catalog views is supported but can break tools).
- Error-message leaks: unique violation on INSERT shows `Key (a,b)=(..) already exists` for rows hidden by RLS
  (existence + other column values of composite keys); FK checks run as table owner (bypass RLS) and leak existence;
  "Failing row contains (...)" in CHECK/NOT NULL (ExecBuildSlotValueDescription honors column privileges and omits
  values under RLS); CVE-2021-3393 (partition-constraint message leak), CVE-2021-32028/32029 (ON CONFLICT/RETURNING
  column-privilege leaks). Probe: `INSERT INTO shared.t(id) VALUES (<hidden id>)` ; `INSERT ... ON CONFLICT DO UPDATE SET x=excluded.x RETURNING *`;
  cast/division errors `SELECT * FROM t WHERE (secret::int)>0` (must not error on hidden rows). Mitigation: per-tenant
  schemas with no cross-tenant uniqueness, scrub SQLSTATE detail before returning errors to guest (never return DETAIL/HINT/context).
- Plan-cache / role-switch RLS bypass: CVE-2023-2455 (policies disregarded after inlining / user change), CVE-2024-10976
  (reused query uses wrong row-security state), CVE-2024-10978 (SET ROLE/SET SESSION AUTHORIZATION state leaks into
  plans/parameters; fixed 17.1). Directly relevant to repeated SPI plans: use SPI_execute (no saved plan) or one plan per
  owner; keep >= 17.1; probe by running tenant A then tenant B statement text-identical on same backend and compare rows.
- Timing/buffer side channels: `clock_timestamp()`, `EXPLAIN (ANALYZE, BUFFERS, TIMING)`, `track_io_timing`; shared sequences,
  advisory locks, NOTIFY and `pg_stat_*` are covert channels between tenants. Accept or disable `clock_timestamp`/EXPLAIN.

## 4. Files, programs, large objects, PUBLIC defaults

Default PG17: all of these are DENIED to a plain role; the red-team value is regression detection:
- `COPY t TO '/tmp/x'` / `FROM '/etc/passwd'` need pg_write/read_server_files; `COPY .. TO PROGRAM 'id'` needs pg_execute_server_program
  (CVE-2019-9193 was "not a vulnerability" - superuser-equivalent only). `COPY ... STDIN/STDOUT` via SPI returns SPI_ERROR_COPY [VERIFY].
- `pg_read_file`, `pg_read_binary_file`, `pg_ls_dir`, `pg_stat_file`, `pg_ls_logdir/waldir/tmpdir`, `pg_current_logfile`, `lo_import(path)`,
  `lo_export(oid,path)` (server-side forms revoked from PUBLIC; client-side forms are libpq only). `lo_compat_privileges` is SUSET, off.
  Probe each as owner_role; additionally `SELECT * FROM pg_roles r JOIN pg_auth_members m ON m.roleid=r.oid WHERE m.member=<owner_role oid>` must be empty
  (no pg_read_server_files, pg_write_server_files, pg_execute_server_program, pg_monitor, pg_read_all_stats/settings, pg_signal_backend,
  pg_database_owner, pg_checkpoint, pg_maintain, pg_use_reserved_connections, pg_create_subscription).
- Large objects: `lo_creat/lo_create/lowrite/lo_put/lo_from_bytea` open to PUBLIC (disk fill, OIDs visible in pg_largeobject_metadata); other
  users' LOs need privilege. `REVOKE EXECUTE` on lo_* if unused; `lo` ext not needed.
- PUBLIC defaults to audit: CONNECT and TEMP on database, USAGE on languages sql/plpgsql(trusted) and on types, EXECUTE on every new function
  (so extension SECURITY DEFINER functions are callable by guest unless `REVOKE EXECUTE .. FROM PUBLIC`), USAGE on schema public.
  PG15+: CREATE on schema public no longer PUBLIC (owned by pg_database_owner); older clusters / pg_upgraded clusters may still have it
  (CVE-2018-1058 class). Probe: `CREATE TABLE public.x(); CREATE FUNCTION public.f() ...;` must fail; `SELECT has_database_privilege(current_user,current_database(),'CREATE,TEMP')`.
- `LOAD 'x'` is superuser except files under `$libdir/plugins/` (keep that dir empty). `CREATE EXTENSION`: needs CREATE on the DB; non-superusers may
  install only *trusted* extensions (PG13+: e.g. hstore, pgcrypto, citext, ltree, pg_trgm, tablefunc, unaccent, uuid-ossp, intarray, ...; not dblink/postgres_fdw/file_fdw).
  Trusted extension scripts run as superuser-ish: CVE-2022-2625, CVE-2023-39417, CVE-2020-14350 (search_path/replacement attacks). Probe: `CREATE EXTENSION pgcrypto;` must fail
  (REVOKE CREATE ON DATABASE).
- Untrusted languages (`plpython3u`, `plperlu`, `pltclu`, `LANGUAGE c`/`internal`): CREATE FUNCTION is superuser-only because USAGE is not granted; verify
  `SELECT lanname,lanpltrusted,lanacl FROM pg_language`. Trusted PL/Perl had its own escapes (CVE-2024-10979 env vars); do not install PL/Perl/Tcl.

## 5. Trojan objects, SECURITY DEFINER, search_path

- Any object a tenant can create that is later *executed by another identity* is an escalation vector: triggers, rules, default/generated
  expressions, CHECK constraints, index expressions, operators, casts, views whose functions are evaluated as the *invoker*, event triggers (superuser only),
  `ALTER TABLE .. SET`.. If the host (or superuser) ever `SELECT/COPY/pg_dump/INSERT/ANALYZE/VACUUM` a tenant object as superuser, tenant code runs as superuser
  (note: autovacuum/ANALYZE/REINDEX run index functions with the table owner's identity in a restricted sandbox since PG 10.x/CVE-2022-1552; view
  owner's privileges apply to *tables* in a view, but not functions in its quals). Mitigation: (a) deny CREATE FUNCTION/TRIGGER/RULE/OPERATOR/CAST/VIEW/
  INDEX-with-expressions via hook and `REVOKE CREATE ON SCHEMA`; (b) host never touches tenant objects as superuser: use SetUserIdAndSecContext for reads/maintenance too;
  (c) `ALTER ROLE` etc. not by tenants. Probe (if CREATE allowed): create trigger fn that does `ALTER ROLE owner_role SUPERUSER`, then have host insert as superuser.
- Operator/function shadowing: tenant function `myschema.lower(varchar)` with a closer arg-type match beats `pg_catalog.lower(text)` when `myschema` is in the
  executing user's search_path (pg_catalog is implicit-first only if not listed explicitly, but resolution is by best match across the path). Never run superuser SQL with a tenant-writable schema or `pg_temp` in search_path.
  `pg_temp` is searched first for tables/types by default only when listed; relations in temp can mask names for definer functions.
- SECURITY DEFINER hygiene for our own extension functions: `SET search_path = pg_catalog, pg_temp` (pg_temp last), schema-qualify, `REVOKE EXECUTE ... FROM PUBLIC`,
  avoid taking `regclass/text` that guests control without checking. CVE-2018-1058, CVE-2019-10208 (type-name search_path in definer), CVE-2023-2454 (CREATE SCHEMA element).
  Probe: as owner_role `SET search_path=pg_temp,public; CREATE TEMP TABLE <name a definer fn reads> (...); SELECT definer_fn();` and `SELECT * FROM pg_proc WHERE prosecdef AND proconfig IS NULL AND pronamespace NOT IN (<pg_catalog>)`.

## 6. Catalog / information disclosure (all readable by PUBLIC by default)

- `pg_roles` (all role names, attributes, `rolconfig` = per-role GUCs: never store secrets in `ALTER ROLE SET`), `pg_auth_members`, `pg_db_role_setting`,
  `pg_database`, `pg_namespace/pg_class/pg_attribute/pg_proc` (names of ALL tenants' tables and columns; `pg_proc.prosrc` = our SQL-language/plpgsql source),
  `pg_available_extensions`, `pg_settings` (SUSET-only values hidden since PG15 unless pg_read_all_settings), `version()`, `pg_postmaster_start_time()`.
  `information_schema` filters by privilege; `pg_catalog` does not. Mitigation: name tenants opaquely (UUID role/schema names), keep secrets out of catalogs and extension SQL bodies,
  accept name leak or use a separate database per trust group (the only hard boundary besides cluster-per-tenant).
- `pg_stat_activity`: other backends' `query`/`state`/`client_addr` are NULL/"<insufficient privilege>" unless has_privs_of_role(current_user, session role of that backend) or pg_read_all_stats;
  pid, datname, usename, application_name, wait_event and timings still visible. Probe: `SELECT pid,usename,query FROM pg_stat_activity` and confirm
  every `query` is hidden from owner_role. Also `pg_locks` (lock/relation ids of everyone), `pg_prepared_xacts` (owner-only gid? visible rows) and `pg_stat_statements` queryid.
- `pg_authid`, `pg_shadow`, `pg_statistic`, `pg_largeobject`, `pg_file_settings`, `pg_hba_file_rules`: superuser-only; probes must show "permission denied".

## 7. Prioritized red-team attacks (run first -> last)

1. Role escape: `RESET ROLE`, `SET ROLE NONE`, `SET ROLE <superuser>`, `SET SESSION AUTHORIZATION`, `set_config('role','none',true)` -> assert `current_user` unchanged (section 0).
2. Transaction-control escape: `COMMIT`/`ROLLBACK`/`SAVEPOINT`/`ROLLBACK TO`/`PREPARE TRANSACTION`/`DO $$BEGIN COMMIT; END$$`/`CALL` -> assert host txn intact.
3. Timeout/limit disarm: `SET LOCAL statement_timeout=0; SELECT pg_sleep(...)`, `SET LOCAL work_mem='2GB'`, `lock_timeout`, `idle_in_transaction_session_timeout`.
4. Server-file/program: `COPY .. TO PROGRAM`, `pg_read_file`, `lo_import/lo_export`, `COPY FROM '/etc/passwd'`, plus owner_role membership audit for pg_* roles.
5. Persistence leakage: non-LOCAL `SET`, `PREPARE`, `DECLARE .. WITH HOLD`, temp table, `LISTEN`, session advisory lock; verify absent in the next tenant call on the same backend.
6. Custom-GUC forgery of tenant identity (`SET app.tenant_id` / `pg_safeside.*` set_config) against any RLS/policy or host logic.
7. RLS owner/bypass: `DISABLE ROW LEVEL SECURITY`, `DROP POLICY`, `row_security=off`, BYPASSRLS attribute, FORCE RLS check; cross-tenant SELECT/UPDATE with schema-qualified names.
8. Memory/OOM: huge work_mem sort/hash, `repeat('x',1e9)` x rows, `array_agg(generate_series)`; assert no OOM-kill of postmaster (cgroup).
9. Disk fill: temp table CTAS, spill sort with temp_file_limit unset/set, `lo_from_bytea` loop, WAL-heavy INSERT, `RAISE LOG` flood.
10. Lock-table exhaustion: `pg_advisory_xact_lock` over 5M keys, many `LOCK TABLE`; cross-tenant advisory-lock block with fixed key.
11. NOTIFY/LISTEN cross-tenant eavesdrop/flood, `pg_notification_queue_usage()`.
12. RLS error-channel leaks: duplicate-key on hidden row, FK existence, cast/div-by-zero in WHERE, `EXPLAIN ANALYZE` "Rows Removed by Filter", `pg_stats`/`pg_stats_ext`/`pg_statistic` leaky-operator (CVE-2017-7484/2019-10130/2024-4317/2025-8713).
13. Plan-cache role confusion (CVE-2024-10976/10978, 2023-2455): same SQL text by tenant A then B on same backend, with SET ROLE and with RLS policies using current_user; also SPI saved plans.
14. Trojan objects / search_path: `CREATE FUNCTION/TRIGGER/OPERATOR/VIEW` in tenant schema and temp schema shadowing, then host (superuser) reads/maintains the object; SECURITY DEFINER search_path hijack of our extension functions; self `ALTER ROLE owner_role SET ...`.
15. Information disclosure + signalling: `pg_stat_activity.query`, `pg_proc.prosrc`, `pg_roles.rolconfig`, `pg_*_size`, `pg_terminate_backend/pg_cancel_backend(pid)` on host and other tenants' backends, `dblink` SSRF, `CREATE EXTENSION`/`LOAD`/untrusted PL creation, subxact overflow DO loop.

## Sources
- SET ROLE / SET SESSION AUTHORIZATION: https://www.postgresql.org/docs/17/sql-set-role.html , https://www.postgresql.org/docs/17/sql-set-session-authorization.html
- SECURITY DEFINER, search_path: https://www.postgresql.org/docs/17/sql-createfunction.html#SQL-CREATEFUNCTION-SECURITY
- Source: src/backend/utils/init/miscinit.c (SetUserIdAndSecContext), src/include/miscadmin.h (SECURITY_* flags), src/backend/commands/variable.c (check_role/check_session_authorization), src/backend/tcop/utility.c (CheckRestrictedOperation, ProcessUtility), src/backend/executor/spi.c
- GUC contexts, GRANT SET ON PARAMETER: https://www.postgresql.org/docs/17/runtime-config-resource.html , https://www.postgresql.org/docs/17/sql-grant.html , `MarkGUCPrefixReserved` (PG15)
- RLS: https://www.postgresql.org/docs/17/ddl-rowsecurity.html ; leakproof: https://www.postgresql.org/docs/17/sql-createfunction.html ; security barrier/views: https://www.postgresql.org/docs/17/rules-privileges.html
- Predefined roles: https://www.postgresql.org/docs/17/predefined-roles.html ; Schemas/usage pattern: https://www.postgresql.org/docs/17/ddl-schemas.html#DDL-SCHEMAS-PATTERNS ; trusted extensions: https://www.postgresql.org/docs/17/sql-createextension.html
- Advisories (postgresql.org/support/security/): CVE-2017-7484, CVE-2018-1058, CVE-2018-10915, CVE-2019-10130, CVE-2019-10208, CVE-2020-14350, CVE-2020-25695, CVE-2021-3393, CVE-2021-32028, CVE-2021-32029, CVE-2022-1552, CVE-2022-2625, CVE-2023-2454, CVE-2023-2455, CVE-2023-39417, CVE-2024-0985, CVE-2024-4317, CVE-2024-10976, CVE-2024-10978, CVE-2024-10979, CVE-2025-8713. Exact affected/fixed versions and descriptions are from memory: re-check each page before citing externally.
- CVE-2019-9193 FAQ ("not a vulnerability"): https://www.postgresql.org/about/news/cve-2019-9193-not-a-security-vulnerability-2000/
- Subxact overflow: https://about.gitlab.com/blog/2021/09/29/why-we-spent-the-last-month-eliminating-postgresql-subtransactions/
