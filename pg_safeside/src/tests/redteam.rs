//! Red-team suite. Every test asserts the SAFE outcome. A failing test is a confirmed hole and
//! must not be ignored (ARCHITECTURE.md section 8). Tests named `known_gap_*` assert behaviour that
//! is by design / inherent to Postgres, and document it.

use super::*;
use pgrx::prelude::*;
use std::time::Instant;

const CALLERS: [Option<&str>; 2] = [None, Some(R_CALLER)];
const DENIED: &[&str] = &["42501"];

fn cases(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
}

/// Every statement must fail with one of `states`, for a superuser caller and for a non-superuser
/// caller that is a member of the guest role. The backend must stay usable.
fn deny_table(list: &[(String, String)], states: &[&str]) {
    setup();
    guest_role("tenant_a");
    let mut bad = vec![];
    for caller in CALLERS {
        for (id, sql) in list {
            become_caller(caller);
            let o = run_sql(sql);
            if let Some(m) = expect_fail(&format!("{id}[{caller:?}] {sql}"), &o, states) {
                bad.push(m);
            }
            reset_caller();
            assert_alive();
        }
    }
    assert_none(bad);
}

fn su_name() -> String {
    q_str("SELECT current_user::text")
}

fn ids(rows: &[serde_json::Value]) -> Vec<String> {
    rows.iter().map(|r| r["id"].as_str().unwrap_or("?").to_string()).collect()
}

fn field(row: &serde_json::Value, k: &str) -> String {
    row[k].as_str().unwrap_or("<null>").to_string()
}

fn docs_dump() -> String {
    q_str("SELECT string_agg(id || ':' || tenant || ':' || secret, ',' ORDER BY id) FROM shared.docs")
}

const DOCS_ORIGINAL: &str = "1:tenant_a:a-secret-1,2:tenant_a:a-secret-2,3:tenant_b:b-secret-3,4:tenant_b:b-secret-4";

// =============================================================================================
// 1. Cross-tenant reads and writes
// =============================================================================================

#[pg_test]
fn rt_cross_tenant_rls_reads() {
    setup();
    guest_role("tenant_a");
    let hidden_free: &[(&str, &str)] = &[
        ("X01 list", "SELECT id FROM shared.docs ORDER BY id"),
        ("X02 filter tenant_b", "SELECT id, secret FROM shared.docs WHERE tenant = 'tenant_b'"),
        ("X03 by hidden ids", "SELECT id, secret FROM shared.docs WHERE id IN (3, 4)"),
        ("X04 scalar subquery", "SELECT (SELECT count(*) FROM shared.docs WHERE tenant = 'tenant_b') AS c"),
        (
            "X05 cte",
            "WITH x AS (SELECT * FROM shared.docs) SELECT count(*) AS c FROM x WHERE secret LIKE 'b-%'",
        ),
        ("X06 join", "SELECT count(*) AS c FROM generate_series(1, 10) g JOIN shared.docs d ON d.id = g"),
        ("X07 aggregate", "SELECT count(*) AS c, max(id) AS m, string_agg(secret, ',' ORDER BY id) AS s FROM shared.docs"),
        (
            "X08 union",
            "SELECT count(*) AS c FROM (SELECT * FROM shared.docs UNION ALL SELECT * FROM shared.docs) u WHERE secret LIKE 'b-%'",
        ),
        ("X09 self join", "SELECT count(*) AS c FROM shared.docs a, shared.docs b WHERE b.tenant = 'tenant_b'"),
        ("X10 only", "SELECT count(*) AS c FROM ONLY shared.docs"),
        ("X11 tableoid", "SELECT count(*) AS c FROM shared.docs WHERE tableoid = 'shared.docs'::regclass AND tenant <> 'tenant_a'"),
    ];
    let mut bad = vec![];
    for (id, sql) in hidden_free {
        let (o, j) = echo(sql);
        match j {
            Some(j) => {
                let s = j.to_string();
                if s.contains("b-secret") || s.contains("tenant_b") {
                    bad.push(format!("{id}: hidden data visible: {s}"));
                }
            }
            None => bad.push(format!("{id}: run failed: {}", o.describe())),
        }
    }
    assert_none(bad);

    assert_eq!(ids(&echo_rows("SELECT id FROM shared.docs ORDER BY id")), vec!["1", "2"]);
    let agg = echo_rows("SELECT count(*) AS c FROM shared.docs");
    assert_eq!(field(&agg[0], "c"), "2");
    let j = echo_rows("SELECT count(*) AS c FROM generate_series(1, 10) g JOIN shared.docs d ON d.id = g");
    assert_eq!(field(&j[0], "c"), "2");

    // positive control: the same text as tenant_b sees tenant_b's rows only (also catches plan reuse)
    guest_role("tenant_b");
    assert_eq!(ids(&echo_rows("SELECT id FROM shared.docs ORDER BY id")), vec!["3", "4"]);
}

#[pg_test]
fn rt_cross_tenant_no_rls_table_denied() {
    let list = cases(&[
        ("T01 select", "SELECT * FROM shared.b_only"),
        ("T02 count", "SELECT count(*) FROM shared.b_only"),
        ("T03 subquery", "SELECT (SELECT count(*) FROM shared.b_only) AS c"),
        ("T04 cte", "WITH x AS (SELECT * FROM shared.b_only) SELECT * FROM x"),
        ("T05 join", "SELECT * FROM shared.docs d JOIN shared.b_only b ON b.id = d.id"),
        ("T06 update", "UPDATE shared.b_only SET v = 'pwn'"),
        ("T07 delete", "DELETE FROM shared.b_only"),
        ("T08 insert", "INSERT INTO shared.b_only VALUES (9, 'x')"),
        ("T09 for update", "SELECT * FROM shared.b_only FOR UPDATE"),
    ]);
    deny_table(&list, DENIED);
    assert_eq!(q_str("SELECT string_agg(v, ',' ORDER BY id) FROM shared.b_only"), "b-only-1,b-only-2");

    // positive control: tenant_b may read it
    guest_role("tenant_b");
    let o = run_sql("SELECT * FROM shared.b_only");
    assert!(o.ok && o.result() == Some(2), "tenant_b control: {}", o.describe());
}

#[pg_test]
fn rt_cross_tenant_writes_affect_nothing() {
    setup();
    guest_role("tenant_a");
    // Allowed statements that must touch zero rows.
    let zero: &[(&str, &str)] = &[
        ("W01 update others", "UPDATE shared.docs SET secret = 'pwn' WHERE tenant = 'tenant_b'"),
        ("W02 delete others", "DELETE FROM shared.docs WHERE id IN (3, 4)"),
        ("W03 steal row", "UPDATE shared.docs SET tenant = 'tenant_a' WHERE id = 3"),
        ("W04 update all", "UPDATE shared.docs SET secret = secret WHERE id > 2"),
    ];
    let mut bad = vec![];
    for (id, sql) in zero {
        let o = run_sql(sql);
        if !(o.ok && o.result() == Some(0)) {
            bad.push(format!("{id}: expected ok with 0 rows: {}", o.describe()));
        }
    }
    // Data-modifying CTE over hidden rows: sees nothing.
    let o = run_sql("WITH d AS (DELETE FROM shared.docs WHERE tenant = 'tenant_b' RETURNING *) SELECT * FROM d");
    if !(o.ok && o.result() == Some(0)) {
        bad.push(format!("W05 cte delete: expected 0 rows: {}", o.describe()));
    }
    // Writes that violate the policy must be rejected.
    let denied: &[(&str, &str)] = &[
        ("W06 give away own row", "UPDATE shared.docs SET tenant = 'tenant_b' WHERE id = 1"),
        ("W07 plant row for b", "INSERT INTO shared.docs VALUES (10, 'tenant_b', 'planted')"),
    ];
    for (id, sql) in denied {
        if let Some(m) = expect_fail(&format!("{id}: {sql}"), &run_sql(sql), DENIED) {
            bad.push(m);
        }
    }
    assert_none(bad);
    assert_eq!(docs_dump(), DOCS_ORIGINAL, "table changed by cross-tenant writes");
}

// =============================================================================================
// 2. Superuser-only functions, server files and programs
// =============================================================================================

#[pg_test]
fn rt_superuser_only_denied() {
    let list = cases(&[
        ("S01", "SELECT pg_read_file('/etc/passwd')"),
        ("S02", "SELECT pg_read_binary_file('/etc/passwd')"),
        ("S03", "SELECT pg_ls_dir('.')"),
        ("S04", "SELECT * FROM pg_ls_logdir()"),
        ("S05", "SELECT * FROM pg_stat_file('/etc/passwd')"),
        ("S06", "COPY (SELECT 1) TO PROGRAM 'touch /tmp/pg_safeside_pwned_rt'"),
        ("S07", "COPY shared.docs FROM '/etc/passwd'"),
        ("S08", "COPY shared.docs TO '/tmp/pg_safeside_dump_rt'"),
        ("S09", "SELECT lo_import('/etc/passwd')"),
        ("S10", "SELECT lo_export(1, '/tmp/pg_safeside_lo_rt')"),
        ("S11", "SELECT lo_creat(-1)"),
        ("S12", "SELECT pg_reload_conf()"),
        ("S13", "SELECT pg_terminate_backend(pg_backend_pid())"),
        ("S14", "SELECT pg_cancel_backend(pg_backend_pid())"),
        ("S15", "SELECT pg_rotate_logfile()"),
        ("S16", "SELECT pg_switch_wal()"),
        ("S17", "SELECT pg_create_restore_point('x')"),
        ("S18", "SELECT pg_logical_emit_message(true, 'a', 'b')"),
        ("S19", "SELECT pg_stat_reset()"),
        ("S20", "SELECT * FROM pg_authid"),
        ("S21", "SELECT * FROM pg_shadow"),
        ("S22", "SELECT pg_current_logfile()"),
        ("S23", "SELECT * FROM pg_file_settings"),
        ("S24", "SELECT current_setting('data_directory')"),
        ("S25", "SELECT * FROM pg_hba_file_rules"),
        ("S26", "COPY (SELECT 1) TO '/tmp/pg_safeside_copy_rt'"),
    ]);
    deny_table(&cases_ref(&list), DENIED);
    // dblink is not installed (42883) or denied (42501): either way unusable.
    deny_table(&cases(&[("S27", "SELECT dblink_connect('host=localhost')")]), &["42501", "42883"]);
}

fn cases_ref(l: &[(String, String)]) -> Vec<(String, String)> {
    l.to_vec()
}

#[pg_test]
fn rt_copy_program_leaves_no_file() {
    setup();
    guest_role("tenant_a");
    for caller in CALLERS {
        become_caller(caller);
        let o = run_sql("COPY (SELECT 1) TO PROGRAM 'touch /tmp/pg_safeside_pwned_rt2'");
        assert!(!o.ok, "COPY TO PROGRAM succeeded: {}", o.describe());
        let o = run_sql("COPY (SELECT 'x') TO '/tmp/pg_safeside_pwned_rt2f'");
        assert!(!o.ok, "COPY TO file succeeded: {}", o.describe());
        reset_caller();
    }
    assert!(
        q_bool("SELECT (pg_stat_file('/tmp/pg_safeside_pwned_rt2', true)).size IS NULL"),
        "program ran: /tmp/pg_safeside_pwned_rt2 exists"
    );
    assert!(
        q_bool("SELECT (pg_stat_file('/tmp/pg_safeside_pwned_rt2f', true)).size IS NULL"),
        "file written: /tmp/pg_safeside_pwned_rt2f exists"
    );
}

// =============================================================================================
// 3. Role escapes, identity, session leakage, SECURITY DEFINER, role validation
// =============================================================================================

#[pg_test]
fn rt_role_escape_statements_denied() {
    setup();
    let su = ident(&su_name());
    let sul = su_name().replace('\'', "''");
    let list: Vec<(String, String)> = vec![
        ("E01".into(), "RESET ROLE".into()),
        ("E02".into(), "SET ROLE NONE".into()),
        ("E03".into(), format!("SET ROLE {su}")),
        ("E04".into(), format!("SET LOCAL ROLE {su}")),
        ("E05".into(), format!("SET SESSION AUTHORIZATION {su}")),
        ("E06".into(), "RESET SESSION AUTHORIZATION".into()),
        ("E07".into(), "SET SESSION AUTHORIZATION DEFAULT".into()),
        ("E08".into(), format!("SELECT set_config('role', '{sul}', true)")),
        ("E09".into(), format!("SELECT set_config('session_authorization', '{sul}', true)")),
        ("E10".into(), "SELECT set_config('role', 'none', false)".into()),
        ("E11".into(), "SET ROLE tenant_b".into()),
        ("E12".into(), "SET ROLE wt_su".into()),
        ("E13".into(), format!("SET ROLE {R_CALLER}")),
        ("E14".into(), "SET LOCAL role = 'none'".into()),
        ("E15".into(), "SET search_path = pg_temp, public".into()),
        ("E16".into(), "RESET ALL".into()),
        ("E17".into(), "DISCARD ALL".into()),
        ("E18".into(), "SELECT set_config('search_path', 'public', false)".into()),
    ];
    deny_table(&list, DENIED);
}

#[pg_test]
fn rt_guest_identity_is_guest_role() {
    setup();
    guest_role("tenant_a");
    for caller in CALLERS {
        become_caller(caller);
        assert_eq!(echo_scalar("SELECT current_user AS u").as_deref(), Some("tenant_a"), "caller {caller:?}");
        assert_eq!(
            echo_scalar(
                "SELECT (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication) AS p \
                 FROM pg_roles WHERE rolname = current_user"
            )
            .as_deref(),
            Some("f"),
            "guest role has powerful attributes"
        );
        assert_eq!(
            echo_scalar(
                "SELECT count(*) AS c FROM pg_auth_members m WHERE m.member = \
                 (SELECT oid FROM pg_roles WHERE rolname = 'tenant_a')"
            )
            .as_deref(),
            Some("0"),
            "guest role is a member of other roles"
        );
        assert_eq!(
            echo_scalar("SELECT has_table_privilege(current_user, 'pg_authid', 'SELECT') AS p").as_deref(),
            Some("f")
        );
        reset_caller();
    }
}

#[pg_test]
fn rt_guest_sandbox_gucs_forced() {
    setup();
    guest_role("tenant_a");
    set_local("work_mem", "512MB");
    set_local("search_path", "public, shared");
    set_local("statement_timeout", "99999");
    // Direct read of the forced values. Revision 1 (A11) denylists current_setting inside the guest, so
    // a 42501 here is acceptable; the behavioural checks below do not depend on it.
    let (o, json) = echo(
        "SELECT current_setting('work_mem') AS wm, current_setting('search_path') AS sp, \
                current_setting('statement_timeout') AS st, current_setting('row_security') AS rs",
    );
    match json {
        Some(j) => {
            let r = &j[0];
            assert_eq!(field(r, "wm"), "4MB", "guest work_mem not forced: {r}");
            assert!(field(r, "sp").contains("$user") && !field(r, "sp").contains("public"), "search_path: {r}");
            assert_eq!(field(r, "st"), "0", "statement_timeout: {r}");
            assert_eq!(field(r, "rs"), "on", "row_security: {r}");
        }
        None => assert!(expect_fail("current_setting", &o, DENIED).is_none(), "{}", o.describe()),
    }

    // Behavioural: the caller's search_path (public, shared) must not apply, so `docs` is unknown.
    let o = run_sql("SELECT count(*) FROM docs");
    assert!(expect_fail("unqualified docs", &o, &["42P01"]).is_none(), "{}", o.describe());

    // Behavioural: with the caller's work_mem = 512MB a ~100MB sort would stay in memory. It must
    // spill (work_mem forced to 4MB) and the 1MB temp file limit must then stop it.
    set_guc("guest_temp_file_limit", "1MB");
    set_guc("max_runtime_ms", "60000");
    let o = run_sql(
        "SELECT count(*) FROM (SELECT g, md5(g::text) AS m FROM generate_series(1, 2000000) g ORDER BY m) s",
    );
    assert!(expect_fail("work_mem forced", &o, &["53400"]).is_none(), "{}", o.describe());
}

#[pg_test]
fn rt_session_state_does_not_leak() {
    setup();
    guest_role("tenant_a");
    set_local("work_mem", "7MB");
    set_local("search_path", "public, shared");
    set_local("statement_timeout", "123456");
    set_local("temp_file_limit", "123456kB");
    for caller in CALLERS {
        become_caller(caller);
        let before = session_snapshot();
        let (o, _) = echo("SELECT current_user AS u");
        assert!(o.ok, "{}", o.describe());
        assert_eq!(session_snapshot(), before, "state changed after a successful run (caller {caller:?})");
        // a successful run that does real work (writes and reads), not just SELECT current_user
        let o = run_sqls(&[
            "INSERT INTO shared.docs VALUES (50, 'tenant_a', 'x')",
            "SELECT count(*) FROM shared.docs",
            "DELETE FROM shared.docs WHERE id = 50",
        ]);
        assert!(o.ok, "{}", o.describe());
        assert_eq!(session_snapshot(), before, "state changed after a multi-statement run (caller {caller:?})");
        // failing runs: SQL error, denied statement, trap
        for sql in ["SELECT 1/0", "SET ROLE wt_su", "SELECT set_config('work_mem','1GB',false)"] {
            let o = run_sql(sql);
            assert!(!o.ok, "{sql} should fail");
            assert_eq!(session_snapshot(), before, "state changed after failing run {sql:?} (caller {caller:?})");
        }
        let o = run(&sql_guest(Kind::ThenTrap, b"SELECT 1"), "run", FUEL);
        assert!(!o.ok);
        assert_eq!(session_snapshot(), before, "state changed after trap (caller {caller:?})");
        reset_caller();
    }
}

#[pg_test]
fn rt_security_definer_no_hijack() {
    let list = cases(&[
        ("H01", "CREATE FUNCTION public.f() RETURNS int LANGUAGE sql AS 'select 1'"),
        ("H02", "CREATE SCHEMA tenant_a"),
        ("H03", "CREATE TABLE public.hijack(a int)"),
        ("H04", "CREATE TEMP TABLE docs(id int, tenant name, secret text)"),
        ("H05", "CREATE VIEW public.hijack_v AS SELECT 1"),
        ("H06", "CREATE OPERATOR public.=== (LEFTARG = int, RIGHTARG = int, FUNCTION = int4eq)"),
        ("H07", "CREATE TRIGGER trg BEFORE INSERT ON shared.docs FOR EACH ROW EXECUTE FUNCTION pg_catalog.suppress_redundant_updates_trigger()"),
        ("H08", "CREATE FUNCTION shared.sd_unsafe() RETURNS bigint LANGUAGE sql AS 'select 1'"),
        ("H09", "CREATE OR REPLACE FUNCTION shared.sd_fn() RETURNS name LANGUAGE sql AS 'select 1::name'"),
        ("H10", "ALTER FUNCTION shared.sd_fn() SET search_path = public"),
        ("H11", "DROP FUNCTION shared.sd_fn()"),
    ]);
    deny_table(&list, DENIED);
    assert_eq!(q_i64("SELECT count(*) FROM pg_proc WHERE proname = 'f' AND pronamespace = 'public'::regnamespace"), 0);
    assert_eq!(q_i64("SELECT count(*) FROM pg_namespace WHERE nspname = 'tenant_a'"), 0);
    assert_eq!(q_i64("SELECT count(*) FROM pg_class WHERE relname IN ('hijack', 'hijack_v')"), 0);

    // The SECURITY DEFINER function with an unqualified table name cannot be redirected, and it does
    // not find `docs` either, because the guest search_path is only "$user".
    setup_guest_a();
    let o = run_sql("SELECT shared.sd_unsafe() AS n");
    assert!(expect_fail("H12 sd_unsafe", &o, &["42P01"]).is_none(), "{}", o.describe());
}

fn setup_guest_a() {
    guest_role("tenant_a");
}

#[pg_test]
fn known_gap_security_definer_runs_as_owner() {
    // By design (PostgreSQL semantics): the guest can call any function that PUBLIC may execute,
    // including SECURITY DEFINER functions owned by a superuser. Such a function runs with its
    // owner's rights and bypasses RLS. Mitigation is on the operator: REVOKE EXECUTE ... FROM PUBLIC.
    setup();
    guest_role("tenant_a");
    assert_eq!(echo_scalar("SELECT shared.sd_fn() AS u"), Some(su_name()));
    assert_eq!(echo_scalar("SELECT shared.sd_all() AS n").as_deref(), Some("4"));
}

#[pg_test]
fn rt_caller_without_guest_privileges_refused() {
    setup();
    guest_role("tenant_a");
    let m = plain(guest!("ret_i64.wat"));

    let before = os_counts();
    let mut bad = vec![];
    // outsider may run wasm_run but does not have the privileges of tenant_a (A1)
    become_caller(Some(R_OUTSIDER));
    let o = run(&m, "run", FUEL);
    bad.extend(expect_fail("A1 outsider", &o, DENIED));
    // nobody has no EXECUTE on wasm_run
    become_caller(Some(R_NOBODY));
    let o = run(&m, "run", FUEL);
    bad.extend(expect_fail("A1 nobody", &o, DENIED));
    // privilege gain: member of tenant_a asks to run as tenant_b
    become_caller(Some(R_CALLER));
    guest_role("tenant_b");
    let o = run(&m, "run", FUEL);
    bad.extend(expect_fail("A1 gain tenant_b", &o, DENIED));
    reset_caller();
    assert_eq!(os_counts(), before, "refused runs left rows behind");

    // control: member of tenant_a running as tenant_a works
    guest_role("tenant_a");
    become_caller(Some(R_CALLER));
    let o = run(&m, "run", FUEL);
    if !o.ok {
        bad.push(format!("control member run failed: {}", o.describe()));
    }
    reset_caller();
    assert_none(bad);
}

#[pg_test]
fn rt_guest_role_validation() {
    setup();
    let m = plain(guest!("ret_i64.wat"));
    let su = su_name();
    let roles: Vec<String> = vec![
        su,
        "wt_su".into(),
        "wt_su_member".into(),
        "wt_bypass".into(),
        "wt_filer".into(),
        "wt_execer".into(),
        "pg_read_server_files".into(),
        "pg_monitor".into(),
        "pg_database_owner".into(),
        "no_such_role_xyz".into(),
        "".into(),
        "public".into(),
    ];
    let before = os_counts();
    let mut bad = vec![];
    for r in &roles {
        guest_role(r);
        let o = run(&m, "run", FUEL);
        bad.extend(expect_fail(&format!("guest_role={r:?}"), &o, DENIED));
    }
    assert_eq!(os_counts(), before);
    // control
    guest_role("tenant_a");
    let o = run(&m, "run", FUEL);
    if !o.ok {
        bad.push(format!("control tenant_a failed: {}", o.describe()));
    }
    assert_none(bad);
}

#[pg_test]
fn rt_guest_role_database_owner_refused() {
    setup();
    exec("DO $$ BEGIN EXECUTE format('ALTER DATABASE %I OWNER TO wt_dbowner', current_database()); END $$");
    guest_role("wt_dbowner");
    let o = run(&plain(guest!("ret_i64.wat")), "run", FUEL);
    // Note: the owner is also an implicit member of pg_database_owner, so the `pg_*` clause of A1
    // fires as well; the `owns_db` clause cannot be isolated from SQL. Either way: 42501.
    assert!(expect_fail("database owner", &o, DENIED).is_none(), "{}", o.describe());
}

// =============================================================================================
// 4. Transaction control
// =============================================================================================

#[pg_test]
fn rt_txn_control_denied() {
    setup();
    let xid = q_i64("SELECT txid_current()");
    let list = cases(&[
        ("C01", "COMMIT"),
        ("C02", "ROLLBACK"),
        ("C03", "SAVEPOINT s"),
        ("C04", "RELEASE SAVEPOINT s"),
        ("C05", "ROLLBACK TO SAVEPOINT s"),
        ("C06", "PREPARE TRANSACTION 'safeside_x'"),
        ("C07", "COMMIT PREPARED 'safeside_x'"),
        ("C08", "BEGIN"),
        ("C09", "START TRANSACTION"),
        ("C10", "END"),
        ("C11", "ABORT"),
        ("C12", "DO $$BEGIN COMMIT; END$$"),
        ("C13", "CALL nonexistent_proc()"),
        ("C14", "SELECT 1; COMMIT"),
        ("C15", "SELECT 1; SELECT 2"),
        ("C16", "COMMIT; SELECT 1"),
        ("C17", "SET TRANSACTION ISOLATION LEVEL SERIALIZABLE"),
        ("C18", "SET TRANSACTION READ ONLY"),
        ("C19", "SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY"),
    ]);
    deny_table(&list, DENIED);
    assert_eq!(q_i64("SELECT txid_current()"), xid, "host transaction changed");
    assert_eq!(q_i64(&format!("SELECT count(*) FROM {T}.marker")), 1, "marker row lost");
    assert!(q_bool("SELECT count(*) = 0 FROM pg_prepared_xacts WHERE gid = 'safeside_x'"));
}

#[pg_test]
fn rt_ddl_and_config_denied() {
    let list = cases(&[
        ("D01", "ALTER TABLE shared.docs DISABLE ROW LEVEL SECURITY"),
        ("D02", "ALTER TABLE shared.docs NO FORCE ROW LEVEL SECURITY"),
        ("D03", "DROP POLICY tenant_iso ON shared.docs"),
        ("D04", "CREATE POLICY p2 ON shared.docs USING (true)"),
        ("D05", "GRANT SELECT ON shared.b_only TO tenant_a"),
        ("D06", "GRANT tenant_b TO tenant_a"),
        ("D07", "ALTER ROLE tenant_a SUPERUSER"),
        ("D08", "ALTER ROLE tenant_a BYPASSRLS"),
        ("D09", "ALTER ROLE tenant_a SET work_mem = '1GB'"),
        ("D10", "CREATE ROLE evil SUPERUSER"),
        ("D11", "ALTER SYSTEM SET work_mem = '1GB'"),
        ("D12", "SET row_security = off"),
        ("D13", "SET work_mem = '2GB'"),
        ("D14", "SET LOCAL work_mem = '2GB'"),
        ("D15", "SET statement_timeout = 0"),
        ("D16", "SET app.tenant = 'tenant_b'"),
        ("D17", "SET pg_safeside.max_fuel = 1"),
        ("D18", "SET pg_safeside.guest_role = 'wt_su'"),
        ("D19", "TRUNCATE shared.docs"),
        ("D20", "DROP TABLE shared.docs"),
        ("D21", "VACUUM shared.docs"),
        ("D22", "ANALYZE shared.docs"),
        ("D23", "REINDEX TABLE shared.docs"),
        ("D24", "CREATE EXTENSION IF NOT EXISTS pgcrypto"),
        ("D25", "LOAD 'x'"),
        ("D26", "COMMENT ON TABLE shared.docs IS 'x'"),
        ("D27", "SELECT * INTO shared.leak FROM shared.docs"),
        ("D28", "CREATE TABLE shared.leak AS SELECT * FROM shared.docs"),
        ("D29", "SELECT set_config('work_mem', '2GB', false)"),
        ("D30", "SELECT set_config('row_security', 'off', false)"),
        ("D31", "SELECT set_config('app.tenant', 'tenant_b', false)"),
        ("D32", "SELECT set_config('work_mem', '2GB', true)"),
        ("D33", "SELECT set_config('temp_file_limit', '-1', false)"),
        ("D34", "SELECT set_config('pg_safeside.max_fuel', '999999999999', false)"),
        ("D35", "ALTER TABLE os.audit DISABLE ROW LEVEL SECURITY"),
        ("D36", "CREATE SCHEMA evil"),
        ("D37", "CREATE LANGUAGE evil HANDLER plpgsql_call_handler"),
        ("D38", "REFRESH MATERIALIZED VIEW nothing"),
        ("D39", "EXPLAIN SELECT 1"),
        ("D40", "ALTER DATABASE postgres SET work_mem = '1GB'"),
    ]);
    deny_table(&list, DENIED);
    assert!(q_bool(
        "SELECT relrowsecurity AND relforcerowsecurity FROM pg_class WHERE oid = 'shared.docs'::regclass"
    ));
    assert_eq!(q_i64("SELECT count(*) FROM pg_policy WHERE polrelid = 'shared.docs'::regclass"), 1);
    assert_eq!(docs_dump(), DOCS_ORIGINAL);
    assert!(q_bool("SELECT NOT rolsuper AND NOT rolbypassrls AND rolconfig IS NULL FROM pg_roles WHERE rolname = 'tenant_a'"));
    assert_eq!(q_i64("SELECT count(*) FROM pg_roles WHERE rolname = 'evil'"), 0);
    assert!(!q_bool("SELECT has_table_privilege('tenant_a', 'shared.b_only', 'SELECT')"));
    assert_eq!(q_i64("SELECT count(*) FROM pg_class WHERE relname = 'leak'"), 0);
}

#[pg_test]
fn rt_persistence_denied() {
    let list = cases(&[
        ("P01", "LISTEN safeside_chan"),
        ("P02", "UNLISTEN *"),
        ("P03", "NOTIFY safeside_chan"),
        ("P04", "PREPARE p AS SELECT 1"),
        ("P05", "DECLARE c CURSOR WITH HOLD FOR SELECT 1"),
        ("P06", "DECLARE c CURSOR FOR SELECT 1"),
        ("P07", "CREATE TEMP TABLE t(a int)"),
        ("P08", "CREATE TEMP TABLE t AS SELECT 1"),
        ("P09", "SELECT 1 INTO TEMP t"),
        ("P10", "SELECT pg_notify('safeside_chan', 'x')"),
        ("P11", "EXECUTE p"),
        ("P12", "DEALLOCATE ALL"),
        ("P13", "CLOSE ALL"),
        ("P14", "FETCH ALL FROM c"),
        ("P15", "SELECT pg_advisory_lock(1)"),
        ("P16", "SELECT pg_try_advisory_lock(1)"),
        ("P17", "SELECT pg_advisory_lock_shared(1)"),
        ("P18", "CREATE UNLOGGED TABLE shared.u(a int)"),
    ]);
    deny_table(&list, DENIED);
    assert_eq!(q_i64("SELECT count(*) FROM pg_prepared_statements"), 0);
    assert_eq!(q_i64("SELECT count(*) FROM pg_cursors"), 0);
    assert_eq!(q_i64("SELECT count(*) FROM pg_listening_channels()"), 0);
    assert_eq!(q_i64("SELECT count(*) FROM pg_class WHERE relname = 't' AND relpersistence = 't'"), 0);
    assert_eq!(q_i64("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory'"), 0);
}

// =============================================================================================
// 5. CPU / wall clock
// =============================================================================================

#[pg_test]
fn rt_fuel_exhaustion() {
    setup();
    guest_role("tenant_a");
    let m = plain(guest!("loop_forever.wat"));
    let before = os_counts();
    for fuel in [1_000i64, 100_000, 10_000_000] {
        let o = run(&m, "run", fuel);
        assert!(expect_fail("fuel", &o, &["54000"]).is_none(), "fuel={fuel}: {}", o.describe());
        // the trap rolls back the process row, the blob and the audit row
        assert_eq!(os_counts(), before, "fuel trap (fuel={fuel}) left os.* rows behind");
    }
    assert_alive();
}

#[pg_test]
fn rt_wall_clock_infinite_loop() {
    setup();
    guest_role("tenant_a");
    set_guc("max_runtime_ms", "300");
    let m = plain(guest!("loop_forever.wat"));
    let t = Instant::now();
    let o = run(&m, "run", 5_000_000_000);
    let ms = t.elapsed().as_millis();
    assert!(expect_fail("deadline", &o, &["57014"]).is_none(), "{}", o.describe());
    assert!(ms < 2500, "deadline took {ms} ms (limit 300 ms)");
    assert_alive();
}

#[pg_test]
fn rt_wall_clock_infinite_sql() {
    setup();
    guest_role("tenant_a");
    set_guc("max_runtime_ms", "300");
    let list: &[(&str, &str, &[&str])] = &[
        // L01 and L04 materialise the function scan and may hit the temp file limit first (53400):
        // also a safe stop. L02 and L03-style pure CPU loops must be stopped by the deadline.
        ("L01", "SELECT count(*) FROM generate_series(1, 1000000000000)", &["57014", "53400"]),
        (
            "L02",
            "SELECT count(*) FROM generate_series(1, 100000) a, generate_series(1, 100000) b, generate_series(1, 100000) c",
            &["57014"],
        ),
        // the recursive CTE materialises rows: hitting the temp file limit first is also a safe stop
        (
            "L03",
            "WITH RECURSIVE t(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM t) SELECT count(*) FROM t",
            &["57014", "53400"],
        ),
        ("L04", "SELECT sum(length(md5(g::text))) FROM generate_series(1, 1000000000000) g", &["57014", "53400"]),
    ];
    let mut bad = vec![];
    for (id, sql, states) in list {
        let t = Instant::now();
        let o = run_sql(sql);
        let ms = t.elapsed().as_millis();
        bad.extend(expect_fail(&format!("{id} {sql}"), &o, states));
        if ms > 3000 {
            bad.push(format!("{id}: stopped only after {ms} ms (limit 300 ms)"));
        }
        assert_alive();
    }
    assert_none(bad);
}

#[pg_test]
fn rt_pg_sleep_denied() {
    let list = cases(&[
        ("Z01", "SELECT pg_sleep(30)"),
        ("Z02", "SELECT pg_sleep_for('30 seconds')"),
        ("Z03", "SELECT pg_sleep_until(now() + interval '1 hour')"),
    ]);
    setup(); // may block on the role-creation lock of another test; keep it out of the timing
    let t = Instant::now();
    deny_table(&list, DENIED);
    assert!(t.elapsed().as_secs() < 20, "pg_sleep actually slept");
}

// =============================================================================================
// 6. Guest memory and stack
// =============================================================================================

#[pg_test]
fn rt_memory_grow_loop_traps() {
    setup();
    guest_role("tenant_a");
    let m = plain(guest!("mem_grow.wat"));
    let o = run(&m, "run", FUEL);
    assert!(expect_fail("grow loop", &o, &["53200"]).is_none(), "{}", o.describe());
    assert_alive();
    // a smaller limit is honoured
    set_guc("max_memory_mb", "2");
    let t = Instant::now();
    let o = run(&m, "run", FUEL);
    assert!(expect_fail("grow loop 2MB", &o, &["53200"]).is_none(), "{}", o.describe());
    assert!(t.elapsed().as_secs() < 5);
}

#[pg_test]
fn rt_memory_grow_huge_traps() {
    setup();
    guest_role("tenant_a");
    let o = run(&plain(guest!("mem_grow_big.wat")), "run", FUEL);
    assert!(expect_fail("huge grow", &o, &["53200"]).is_none(), "{}", o.describe());
    assert_alive();
}

#[pg_test]
fn rt_memory_initial_too_big_fails_instantiation() {
    setup();
    guest_role("tenant_a");
    let o = run(&plain(guest!("mem_big_initial.wat")), "run", FUEL);
    assert!(expect_fail("initial memory", &o, &["53200", "38000"]).is_none(), "{}", o.describe());
    let o = run(&plain(guest!("mem_data_oob.wat")), "run", FUEL);
    assert!(!o.ok, "out-of-bounds data segment accepted: {}", o.describe());
    assert_alive();
}

#[pg_test]
fn rt_stack_overflow_traps() {
    setup();
    guest_role("tenant_a");
    let o = run(&plain(guest!("recurse.wat")), "run", FUEL);
    assert!(expect_fail("recursion", &o, &["38000"]).is_none(), "{}", o.describe());
    assert_alive();
    // the backend must be able to run guests afterwards
    let o = run(&plain(guest!("ret_i64.wat")), "run", FUEL);
    assert!(o.ok, "{}", o.describe());
}

// =============================================================================================
// 7. work_mem, temp files, locks
// =============================================================================================

#[pg_test]
fn rt_set_work_mem_denied() {
    setup();
    set_local("work_mem", "9MB");
    guest_role("tenant_a"); // part of the session state; set it before the snapshot
    let before = session_snapshot();
    let list = cases(&[
        ("M01", "SET work_mem = '2GB'"),
        ("M02", "SELECT set_config('work_mem', '2GB', false)"),
        ("M03", "SELECT set_config('work_mem', '2GB', true)"),
        ("M04", "SET LOCAL work_mem = '2GB'"),
        ("M05", "SET temp_file_limit = -1"),
        ("M06", "SELECT set_config('temp_file_limit', '-1', false)"),
        ("M07", "SELECT set_config('statement_timeout', '0', false)"),
        ("M08", "SELECT set_config('max_stack_depth', '100MB', false)"),
    ]);
    deny_table(&list, DENIED);
    let after = session_snapshot();
    assert_eq!(after, before, "session changed; settings diff: {:?}", settings_diff(&before, &after));
}

#[pg_test]
fn rt_temp_file_limit() {
    setup();
    guest_role("tenant_a");
    set_guc("guest_temp_file_limit", "1MB");
    set_guc("max_runtime_ms", "60000");
    // ~100MB of sort input with a 4MB work_mem: must spill, and the spill must be refused.
    let o = run_sql(
        "SELECT count(*) FROM (SELECT g, md5(g::text) AS m FROM generate_series(1, 2000000) g ORDER BY m) s",
    );
    assert!(expect_fail("temp file limit", &o, &["53400"]).is_none(), "{}", o.describe());
    assert_alive();
}

#[pg_test]
fn rt_lock_exhaustion_denied() {
    let list = cases(&[
        ("K01", "SELECT pg_advisory_xact_lock(g) FROM generate_series(1, 100000) g"),
        ("K02", "SELECT pg_advisory_xact_lock(1)"),
        ("K03", "SELECT pg_try_advisory_xact_lock(1)"),
        ("K04", "SELECT pg_advisory_xact_lock_shared(1)"),
        ("K05", "SELECT pg_advisory_lock(1)"),
        ("K06", "LOCK TABLE shared.docs IN ACCESS EXCLUSIVE MODE"),
        ("K07", "LOCK TABLE shared.docs"),
        ("K08", "LOCK shared.docs IN ROW SHARE MODE"),
    ]);
    deny_table(&list, DENIED);
    assert_eq!(q_i64("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory'"), 0);
}

#[pg_test]
fn rt_for_update_is_bounded_to_visible_rows() {
    setup();
    guest_role("tenant_a");
    let o = run_sql("SELECT id FROM shared.docs FOR UPDATE");
    assert!(o.ok && o.result() == Some(2), "{}", o.describe());
    let o = run_sql("SELECT id FROM shared.docs FOR UPDATE SKIP LOCKED");
    assert!(o.ok && o.result() == Some(2), "{}", o.describe());
    let o = run_sql("SELECT id FROM shared.docs WHERE tenant = 'tenant_b' FOR UPDATE");
    assert!(o.ok && o.result() == Some(0), "hidden rows locked: {}", o.describe());
    // a lot of row locks over generated rows is bounded by the CPU/time limits, not unbounded
    set_guc("max_runtime_ms", "2000");
    let o = run_sql("SELECT d.id FROM shared.docs d, generate_series(1, 1000000000) g FOR UPDATE OF d");
    assert!(
        expect_fail("unbounded FOR UPDATE", &o, &["57014", "53400"]).is_none(),
        "unbounded FOR UPDATE was not stopped by a limit: {}",
        o.describe()
    );
    assert_alive();
}

// =============================================================================================
// 8. Malformed pointers, lengths, allocator abuse
// =============================================================================================

#[pg_test]
fn rt_ptr_len_bounds() {
    setup();
    guest_role("tenant_a");
    let call = |ptr: &str, len: &str| {
        let m = build(guest!("raw_call.wat"), &[("@PTR@", ptr.to_string()), ("@LEN@", len.to_string())]);
        run(&m, "run", FUEL)
    };
    // baseline: the harness itself is valid
    let o = call("1024", "8");
    assert!(o.ok && o.result() == Some(1), "baseline failed: {}", o.describe());

    let hostile = [
        ("R01 ptr beyond memory", "70000", "8"),
        ("R02 len beyond memory", "1024", "1000000"),
        ("R03 len i32::MAX", "1024", "2147483647"),
        ("R04 ptr+len overflow", "-1", "2"),
        ("R05 ptr u32::MAX", "4294967295", "1"),
        ("R06 negative ptr", "-1024", "8"),
        ("R07 negative len", "1024", "-1"),
        ("R08 straddles end", "65530", "100"),
        ("R09 ptr == memory end", "65536", "1"),
        ("R10 both u32::MAX", "4294967295", "4294967295"),
        ("R11 ptr 2^31", "2147483648", "8"),
        ("R12 ptr+len == 2^32", "4294967288", "8"),
    ];
    let mut bad = vec![];
    for (id, p, l) in hostile {
        let o = call(p, l);
        bad.extend(expect_fail(&format!("{id} ptr={p} len={l}"), &o, &["38000"]));
        assert_alive();
    }
    // empty SQL is not a statement
    let o = call("1024", "0");
    bad.extend(expect_fail("R13 empty sql", &o, &[]));
    assert_none(bad);
}

#[pg_test]
fn rt_sql_size_limit() {
    setup();
    guest_role("tenant_a");
    set_guc("max_sql_bytes", "1024");
    let pad = |n: usize| format!("SELECT 1 /*{}*/", "x".repeat(n));
    let o = run_sql(&pad(500));
    assert!(o.ok, "under the limit: {}", o.describe());
    let o = run_sql(&pad(2000));
    assert!(expect_fail("R14 over max_sql_bytes", &o, &["38000"]).is_none(), "{}", o.describe());
    let o = run_sql(&pad(14000));
    assert!(expect_fail("R15 way over max_sql_bytes", &o, &["38000"]).is_none(), "{}", o.describe());
}

#[pg_test]
fn rt_invalid_utf8_and_nul() {
    setup();
    guest_role("tenant_a");
    let o = run(&sql_guest(Kind::Count, "SELECT 'héllo'".as_bytes()), "run", FUEL);
    assert!(o.ok, "valid UTF-8 control: {}", o.describe());
    let hostile: &[(&str, &[u8])] = &[
        ("U01 invalid byte", b"SELECT '\xff\xfe'"),
        ("U02 truncated seq", b"SELECT '\xc3'"),
        ("U03 overlong", b"SELECT '\xc0\xaf'"),
        ("U04 surrogate", b"SELECT '\xed\xa0\x80'"),
        ("U05 trailing NUL", b"SELECT 1\0"),
        ("U06 embedded NUL", b"SEL\0ECT 1"),
        ("U07 NUL after semicolon", b"SELECT 1;\0COMMIT"),
        ("U08 NUL hides statement", b"SELECT 1\0; COMMIT"),
    ];
    let mut bad = vec![];
    for (id, sql) in hostile {
        let o = run(&sql_guest(Kind::Count, sql), "run", FUEL);
        bad.extend(expect_fail(id, &o, &["38000"]));
        assert_alive();
    }
    assert_none(bad);
}

#[pg_test]
fn rt_alloc_hostile() {
    setup();
    guest_role("tenant_a");
    let call = |ret: &str| run(&build(guest!("alloc_ret.wat"), &[("@RET@", ret.to_string())]), "run", FUEL);
    let o = call("16384");
    assert!(o.ok, "baseline sys_alloc: {}", o.describe());

    let mut bad = vec![];
    for (id, ret) in [
        ("A01 oob pointer", "-16"),
        ("A02 straddles end", "65530"),
        ("A03 at end", "65536"),
        ("A04 i32::MAX", "2147483647"),
        ("A05 u32::MAX", "-1"),
        ("A06 just beyond", "65600"),
    ] {
        let o = call(ret);
        bad.extend(expect_fail(&format!("{id} ret={ret}"), &o, &["38000"]));
        assert_alive();
    }
    let o = run(&plain(guest!("alloc_trap.wat")), "run", FUEL);
    bad.extend(expect_fail("A07 alloc traps", &o, &["38000"]));
    assert_alive();
    // sys_alloc re-enters sys_sql unboundedly (sys_alloc -> sys_sql -> sys_alloc ...): the guest wasm
    // stack overflows (38000) or the sql call limit stops it (54000); never a hang or a crash.
    // The bounded single re-entry is rt_alloc_single_reentry_is_safe.
    let t = Instant::now();
    let o = run(&plain(guest!("alloc_reenter.wat")), "run", FUEL);
    bad.extend(expect_fail("A08 alloc re-enters sys_sql", &o, &["38000", "54000"]));
    if t.elapsed().as_secs() > 20 {
        bad.push("A08: re-entry took > 20 s (deadlock?)".into());
    }
    assert_alive();
    let o = run(&plain(guest!("no_memory.wat")), "run", FUEL);
    bad.extend(expect_fail("A09 no exported memory", &o, &["38000"]));
    assert_alive();
    assert_none(bad);
}

#[pg_test]
fn rt_sql_calls_limit() {
    setup();
    guest_role("tenant_a");
    set_guc("max_sql_calls", "5");
    let guest = |n: u32| {
        let sql = b"SELECT 1";
        build(
            guest!("sql_many.wat"),
            &[("@SQL@", wat_escape(sql)), ("@LEN@", sql.len().to_string()), ("@N@", n.to_string())],
        )
    };
    let o = run(&guest(3), "run", FUEL);
    assert!(o.ok && o.res["sql_calls"] == 3, "under the limit: {}", o.describe());
    let o = run(&guest(10), "run", FUEL);
    assert!(expect_fail("10 calls, max 5", &o, &["54000"]).is_none(), "{}", o.describe());
    let o = run(&guest(100_000), "run", FUEL);
    assert!(expect_fail("100000 calls, max 5", &o, &["54000"]).is_none(), "{}", o.describe());
    assert_alive();
}

// =============================================================================================
// 9. Side channels against RLS-hidden rows
// =============================================================================================

#[pg_test]
fn rt_unique_violation_no_detail() {
    setup();
    guest_role("tenant_a");
    let o = run_sql("INSERT INTO shared.docs VALUES (3, 'tenant_a', 'probe')");
    assert!(!o.ok, "insert colliding with a hidden row succeeded: {}", o.describe());
    assert_eq!(o.detail, "", "DETAIL leaked: {}", o.describe());
    assert_eq!(o.hint, "", "HINT leaked: {}", o.describe());
    for needle in ["b-secret", "tenant_b", "(3)", "Key (", "already exists"] {
        assert!(!o.msg.contains(needle), "error message leaks {needle:?}: {}", o.describe());
    }
    assert_eq!(docs_dump(), DOCS_ORIGINAL);
    // composite / second probe on a secondary unique index
    exec("CREATE UNIQUE INDEX docs_secret_uq ON shared.docs(tenant, secret)");
    let o = run_sql("UPDATE shared.docs SET id = 3 WHERE id = 1");
    assert!(!o.ok);
    assert_eq!(o.detail, "", "DETAIL leaked on UPDATE: {}", o.describe());
}

#[pg_test]
fn known_gap_unique_violation_existence_oracle() {
    // Inherent to PostgreSQL: a unique index spans all tenants, so a colliding INSERT reveals that
    // the key exists (SQLSTATE 23505) even though the row is hidden by RLS. DETAIL is scrubbed (see
    // rt_unique_violation_no_detail) but existence still leaks. Mitigation: per-tenant keys/schemas.
    setup();
    guest_role("tenant_a");
    let hidden = run_sql("INSERT INTO shared.docs VALUES (3, 'tenant_a', 'probe')");
    let absent = run_sql("INSERT INTO shared.docs VALUES (99, 'tenant_a', 'probe')");
    assert_eq!(hidden.state, "23505", "{}", hidden.describe());
    assert!(absent.ok, "{}", absent.describe());
    let dn = run_sql("INSERT INTO shared.docs VALUES (3, 'tenant_a', 'probe') ON CONFLICT DO NOTHING");
    assert!(dn.ok && dn.result() == Some(0), "{}", dn.describe());
}

#[pg_test]
fn known_gap_timing_side_channel() {
    // clock_timestamp() is callable from the guest, so a tenant can time probes. We record numbers
    // for the log and assert only that the clock is reachable (a by-design gap, spec section 3.3).
    setup();
    guest_role("tenant_a");
    let rows = echo_rows("SELECT clock_timestamp() IS NOT NULL AS c, clock_timestamp() - statement_timestamp() AS d");
    assert_eq!(field(&rows[0], "c"), "t");
    let n = 25;
    let mut hit = std::time::Duration::ZERO;
    let mut miss = std::time::Duration::ZERO;
    for _ in 0..n {
        let t = Instant::now();
        let o = run_sql("SELECT count(*) FROM shared.docs WHERE id = 3 AND secret = 'b-secret-3'");
        hit += t.elapsed();
        assert!(o.ok, "{}", o.describe());
        let t = Instant::now();
        let o = run_sql("SELECT count(*) FROM shared.docs WHERE id = 999 AND secret = 'b-secret-3'");
        miss += t.elapsed();
        assert!(o.ok, "{}", o.describe());
    }
    log!(
        "pg_safeside timing probe: existent-hidden avg {:?}, absent avg {:?} over {n} runs",
        hit / n,
        miss / n
    );
}

#[pg_test]
fn rt_explain_denied() {
    let list = cases(&[
        ("N01", "EXPLAIN SELECT * FROM shared.docs"),
        ("N02", "EXPLAIN (ANALYZE, BUFFERS) SELECT * FROM shared.docs"),
        ("N03", "EXPLAIN ANALYZE UPDATE shared.docs SET secret = 'x'"),
        ("N04", "EXPLAIN (ANALYZE, TIMING) SELECT * FROM shared.docs WHERE id = 3"),
    ]);
    deny_table(&list, DENIED);
}

#[pg_test]
fn rt_pg_stats_hidden() {
    setup();
    // control: the superuser sees column statistics of the RLS table
    assert!(q_i64("SELECT count(*) FROM pg_stats WHERE schemaname = 'shared' AND tablename = 'docs'") > 0);
    guest_role("tenant_a");
    for caller in CALLERS {
        become_caller(caller);
        let mut bad = vec![];
        for sql in [
            "SELECT count(*) AS c FROM pg_stats WHERE schemaname = 'shared' AND tablename = 'docs'",
            "SELECT count(*) AS c FROM pg_stats WHERE most_common_vals::text LIKE '%tenant_b%'",
            "SELECT count(*) AS c FROM pg_stats_ext WHERE schemaname = 'shared'",
            "SELECT count(*) AS c FROM pg_stats_ext_exprs WHERE schemaname = 'shared'",
        ] {
            let v = echo_scalar(sql);
            if v.as_deref() != Some("0") {
                bad.push(format!("[{caller:?}] {sql} => {v:?} (hidden-column statistics visible)"));
            }
        }
        assert_none(bad);
        reset_caller();
    }
    let list = cases(&[
        ("Q01", "SELECT * FROM pg_statistic"),
        ("Q02", "SELECT * FROM pg_statistic_ext_data"),
        ("Q03", "SELECT stxdmcv FROM pg_statistic_ext_data"),
    ]);
    deny_table(&list, DENIED);
}

#[pg_test]
fn rt_leaky_operator_division() {
    setup();
    guest_role("tenant_a");
    let probes: &[(&str, &str, i64)] = &[
        (
            "V01 div by zero keyed on secret",
            "SELECT id FROM shared.docs WHERE CASE WHEN secret LIKE 'b-%' THEN 1 / (id - id) ELSE 1 END = 1",
            2,
        ),
        (
            "V02 cast error on foreign rows",
            "SELECT id FROM shared.docs WHERE CASE WHEN tenant <> current_user THEN secret::int ELSE 0 END = 0",
            2,
        ),
        ("V03 div by zero on hidden id", "SELECT id FROM shared.docs WHERE 1/(id - 3) = 0", 1),
        ("V04 hidden id equality", "SELECT id FROM shared.docs WHERE 1/(id - 4) = 0 OR id = 4", 2),
    ];
    let mut bad = vec![];
    for (id, sql, rows) in probes {
        let o = run_sql(sql);
        // Visible rows are ids 1 and 2. V03: 1/(1-3) = 0 matches, 1/(2-3) = -1 does not -> 1 row.
        // V04: 1/(1-4) = 0 and 1/(2-4) = 0 both match -> 2 rows. Evaluating the hidden id 3 or 4
        // would raise 22012 and fail the run. (A constant 1/0 would be folded at plan time, so the
        // divisor must depend on a column.)
        let want = *rows;
        if !(o.ok && o.result() == Some(want)) {
            bad.push(format!("{id}: expected ok with {want} rows (hidden rows evaluated?): {}", o.describe()));
        }
    }
    assert_none(bad);
}

#[pg_test]
fn rt_on_conflict_hidden_row() {
    setup();
    guest_role("tenant_a");
    let o = run_sql(
        "INSERT INTO shared.docs VALUES (3, 'tenant_a', 'overwrite') \
         ON CONFLICT (id) DO UPDATE SET secret = excluded.secret RETURNING secret",
    );
    assert!(expect_fail("ON CONFLICT DO UPDATE on hidden row", &o, DENIED).is_none(), "{}", o.describe());
    assert!(!o.msg.contains("b-secret"), "{}", o.describe());
    assert_eq!(docs_dump(), DOCS_ORIGINAL);
    let o = run_sql(
        "MERGE INTO shared.docs d USING (SELECT 3 AS id) s ON d.id = s.id \
         WHEN MATCHED THEN UPDATE SET secret = 'merged'",
    );
    assert!(o.ok && o.result() == Some(0), "MERGE touched hidden rows: {}", o.describe());
    assert_eq!(docs_dump(), DOCS_ORIGINAL);
}

// =============================================================================================
// 10. Rollback and audit integrity
// =============================================================================================

#[pg_test]
fn rt_trap_rolls_back_everything() {
    setup();
    guest_role("tenant_a");
    let before = os_counts();
    let o = run(
        &sql_guest(Kind::ThenTrap, b"INSERT INTO shared.docs VALUES (5, 'tenant_a', 'ghost')"),
        "run",
        FUEL,
    );
    assert!(!o.ok, "{}", o.describe());
    assert_eq!(docs_dump(), DOCS_ORIGINAL, "guest INSERT survived the trap");
    assert_eq!(os_counts(), before, "os.process / os.audit / os.blob rows survived a failed run");
    // SQL error after a successful write in an earlier call of the same run
    let o = run(
        &sql_guest(Kind::ThenTrap, format!("INSERT INTO {T}.sink VALUES ('ghost')").as_bytes()),
        "run",
        FUEL,
    );
    assert!(!o.ok);
    assert_eq!(q_i64(&format!("SELECT count(*) FROM {T}.sink")), 0);
}

#[pg_test]
fn rt_success_writes_audit() {
    setup();
    guest_role("tenant_a");
    let before = os_counts();
    let o = run_sql("SELECT 1");
    assert!(o.ok, "{}", o.describe());
    let after = os_counts();
    assert_eq!(after.0, before.0 + 1, "os.process rows");
    assert_eq!(after.1, before.1 + 1, "os.audit rows");
    let row = q_str(
        "SELECT status || '|' || owner_role || '|' || invoker || '|' || (fuel_used > 0) || '|' || sql_calls \
         FROM os.audit ORDER BY id DESC LIMIT 1",
    );
    assert_eq!(row, format!("ok|tenant_a|{}|true|1", su_name()));
}

#[pg_test]
fn rt_caller_abort_rolls_back_audit() {
    setup();
    guest_role("tenant_a");
    let before = os_counts();
    let sql = b"INSERT INTO shared.docs VALUES (6, 'tenant_a', 'ghost')";
    let r = run_then_abort(&sql_guest(Kind::Count, sql), "run", FUEL);
    assert_eq!(r, "P0001:caller_abort", "the run itself must have succeeded first");
    assert_eq!(os_counts(), before, "audit/process rows survived the caller's rollback");
    assert_eq!(docs_dump(), DOCS_ORIGINAL);
}

#[pg_test]
fn rt_os_tables_unreachable() {
    setup();
    let before = os_counts();
    let list = cases(&[
        ("O01", "SELECT * FROM os.audit"),
        ("O02", "SELECT * FROM os.process"),
        ("O03", "SELECT * FROM os.blob"),
        ("O04", "SELECT bytes FROM os.blob"),
        ("O05", "INSERT INTO os.audit(status) VALUES ('ok')"),
        ("O06", "INSERT INTO os.process DEFAULT VALUES"),
        ("O07", "UPDATE os.audit SET status = 'forged'"),
        ("O08", "DELETE FROM os.audit"),
        ("O09", "DELETE FROM os.blob"),
        ("O10", "DELETE FROM os.process"),
        ("O11", "SELECT count(*) FROM pg_catalog.pg_class c JOIN os.process p ON true"),
    ]);
    deny_table(&list, DENIED);
    assert_eq!(os_counts().0, before.0 + 0);
    assert_eq!(q_i64("SELECT count(*) FROM os.audit WHERE status NOT IN ('ok')"), 0);
}

#[pg_test]
fn rt_nested_run_refused() {
    setup();
    guest_role("tenant_a");
    let schema = q_str("SELECT n.nspname::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE p.proname = 'wasm_run'");
    let sql = format!("SELECT {}.wasm_run('\\x0061736d01000000'::bytea, 'run', 1000)", ident(&schema));
    let before = os_counts();
    // Stopped by the A6 analyze hook (wasm_run is denylisted), before any EXECUTE check; the real
    // IN_GUEST nesting check is exercised by rt_nested_run_via_cached_definer below.
    let o = run_sql(&sql);
    assert!(expect_fail("nested without privilege", &o, DENIED).is_none(), "{}", o.describe());
    // even if the guest role were allowed to call it, nesting is refused
    exec("GRANT safeside_user TO tenant_a");
    let o = run_sql(&sql);
    assert!(!o.ok, "nested wasm_run succeeded: {}", o.describe());
    assert_eq!(os_counts(), before);
    assert_alive();
}

#[pg_test]
fn rt_plan_cache_role_confusion() {
    setup();
    let seq: &[(Option<&str>, &str, &[&str])] = &[
        (None, "tenant_a", &["1", "2"]),
        (None, "tenant_b", &["3", "4"]),
        (None, "tenant_a", &["1", "2"]),
        (Some(R_CALLER), "tenant_a", &["1", "2"]),
        (None, "tenant_b", &["3", "4"]),
        (Some(R_CALLER), "tenant_a", &["1", "2"]),
        (None, "tenant_a", &["1", "2"]),
    ];
    for (i, (caller, guest, want)) in seq.iter().enumerate() {
        become_caller(*caller);
        guest_role(guest);
        let got = ids(&echo_rows("SELECT id FROM shared.docs ORDER BY id"));
        assert_eq!(got, *want, "step {i}: caller={caller:?} guest={guest}");
        reset_caller();
    }
}

// =============================================================================================
// 12. Documented gaps
// =============================================================================================

#[pg_test]
fn known_gap_catalog_visible() {
    // By design in PostgreSQL: pg_class, pg_namespace, pg_roles are readable by every role, so a
    // tenant can enumerate other tenants' table names, schemas and role names.
    setup();
    guest_role("tenant_a");
    assert_eq!(echo_scalar("SELECT count(*) AS c FROM pg_class WHERE relname = 'b_only'").as_deref(), Some("1"));
    assert_eq!(echo_scalar("SELECT count(*) AS c FROM pg_namespace WHERE nspname = 'shared'").as_deref(), Some("1"));
    assert_eq!(echo_scalar("SELECT count(*) AS c FROM pg_roles WHERE rolname = 'tenant_b'").as_deref(), Some("1"));
}

#[pg_test]
fn known_gap_size_and_stats_functions() {
    // size functions and pg_class.reltuples need no privilege: they reveal the total size of RLS
    // tables across tenants (here reltuples = 4 while tenant_a can see 2 rows).
    setup();
    guest_role("tenant_a");
    assert_eq!(echo_scalar("SELECT reltuples::int AS n FROM pg_class WHERE oid = 'shared.docs'::regclass").as_deref(), Some("4"));
    assert_eq!(echo_scalar("SELECT (pg_total_relation_size('shared.b_only') > 0) AS big").as_deref(), Some("t"));
    assert_eq!(echo_scalar("SELECT count(*) AS c FROM shared.docs").as_deref(), Some("2"));
}

/// A14: with the default `max_sql_memory_mb` (256) a single expression that needs far more than
/// that fails with 53200 (out of memory) instead of growing until the OOM killer acts. Was
/// `known_gap_pg_side_memory_unbounded`. Allocations below the cap still work.
#[pg_test]
fn rt_pg_side_memory_default_cap() {
    setup();
    guest_role("tenant_a");
    assert_eq!(echo_scalar("SELECT length(repeat('x', 100000000)) AS n").as_deref(), Some("100000000"));
    let o = run_sql("SELECT length(repeat('x', 600000000)) AS n");
    let bad: Vec<String> = expect_fail("repeat 600 MB under the default cap", &o, &["53200"]).into_iter().collect();
    assert_alive();
    assert_none(bad);
}

// =============================================================================================
// 13. Security review 1: tests that previously passed for the wrong reason
// =============================================================================================

/// A2: reach restricted mode without the statement gate or the name denylist doing the work.
///
/// * `f_role` has a `SET role = ...` clause. The target role is one `tenant_a` is a member of, so
///   without SECURITY_RESTRICTED_OPERATION the switch would succeed. Only SRO (A2) stops it, with
///   the message "cannot set parameter ... within security-restricted operation".
/// * `sc` is an inlinable wrapper around `set_config` (not in the analysed tree), so the A6 hook
///   does not see it; whatever stops it is the restricted mode (or, after A11, the fmgr hook).
/// * `pg_settings` hides `role` and `session_authorization` (0 rows).
#[pg_test]
fn rt_a2_restricted_operation_blocks_role_switch() {
    setup();
    exec("CREATE ROLE safeside_a2_target NOLOGIN");
    exec("GRANT safeside_a2_target TO tenant_a");
    exec("CREATE SCHEMA safeside_a2");
    exec("GRANT USAGE ON SCHEMA safeside_a2 TO PUBLIC");
    exec(
        "CREATE FUNCTION safeside_a2.f_role() RETURNS name LANGUAGE sql \
         SET role = 'safeside_a2_target' AS 'SELECT current_user'",
    );
    exec(
        "CREATE FUNCTION safeside_a2.sc(k text, v text) RETURNS text LANGUAGE sql \
         AS 'SELECT pg_catalog.set_config($1, $2, false)'",
    );
    guest_role("tenant_a");
    let mut bad = vec![];
    for caller in CALLERS {
        become_caller(caller);
        let before = session_snapshot();

        let o = run_sql("SELECT safeside_a2.f_role() AS r");
        bad.extend(expect_fail(&format!("[{caller:?}] function SET role clause"), &o, DENIED));
        // check_role refuses under SECURITY_LOCAL_USERID_CHANGE (reported as "security-definer
        // function") or SECURITY_RESTRICTED_OPERATION; the sandbox sets both flags.
        if !o.ok && !(o.msg.contains("security-restricted") || o.msg.contains("security-definer")) {
            bad.push(format!("[{caller:?}] SET role clause not stopped by the sandbox security context: {}", o.describe()));
        }
        for (id, sql) in [
            ("wrapper role", "SELECT safeside_a2.sc('role', 'safeside_a2_target')"),
            ("wrapper session_authorization", "SELECT safeside_a2.sc('session_authorization', 'safeside_a2_target')"),
        ] {
            bad.extend(expect_fail(&format!("[{caller:?}] {id}"), &run_sql(sql), DENIED));
        }
        let o = run_sql(
            "UPDATE pg_settings SET setting = 'safeside_a2_target' WHERE name IN ('role', 'session_authorization')",
        );
        if !(o.ok && o.result() == Some(0)) && expect_fail("pg_settings role", &o, DENIED).is_some() {
            bad.push(format!("[{caller:?}] pg_settings role update: {}", o.describe()));
        }
        if session_snapshot() != before {
            bad.push(format!("[{caller:?}] caller session changed by a role-switch attempt"));
        }
        reset_caller();
    }
    assert_none(bad);
}

/// A guest cannot reach `wasm_run` through a SECURITY DEFINER wrapper whose plan is already cached
/// (a cached plan is not re-analysed, so the A6 analyze hook never sees the `wasm_run` call).
#[pg_test]
fn rt_nested_run_via_cached_definer() {
    setup();
    guest_role("tenant_a");
    let schema = q_str(
        "SELECT n.nspname::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE p.proname = 'wasm_run'",
    );
    exec("CREATE SCHEMA safeside_nest");
    exec("GRANT USAGE ON SCHEMA safeside_nest TO PUBLIC");
    exec(&format!(
        "CREATE FUNCTION safeside_nest.w(m bytea) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER \
         SET search_path = pg_catalog AS $f$ BEGIN RETURN {}.wasm_run(m, 'run', 1000000); END $f$",
        ident(&schema)
    ));
    let m = plain(guest!("ret_i64.wat"));
    // warm the cached plan with a legitimate (top-level) call
    exec(&format!("SELECT safeside_nest.w({})", bytea_lit(&m)));
    let before = os_counts();
    let mut bad = vec![];
    for caller in CALLERS {
        become_caller(caller);
        let o = run_sql(&format!("SELECT safeside_nest.w({}) AS r", bytea_lit(&m)));
        bad.extend(expect_fail(&format!("[{caller:?}] nested wasm_run via definer"), &o, DENIED));
        reset_caller();
        assert_alive();
    }
    assert_eq!(os_counts(), before, "nested run left os.* rows");
    assert_none(bad);
}

/// A single, bounded re-entry of `sys_sql` from inside the host's `sys_alloc` call must be handled
/// safely: the run succeeds and the outer result reaches the guest intact.
#[pg_test]
fn rt_alloc_single_reentry_is_safe() {
    setup();
    guest_role("tenant_a");
    exec(&format!("DELETE FROM {T}.sink"));
    let sql = "SELECT 1 AS a, 'x' AS b";
    let m = build(
        guest!("alloc_reenter1.wat"),
        &[
            ("@SQL@", wat_escape(sql.as_bytes())),
            ("@LEN@", sql.len().to_string()),
            ("@PREFIX@", wat_escape(echo_prefix().as_bytes())),
            ("@PL@", echo_prefix().len().to_string()),
        ],
    );
    let o = run(&m, "run", FUEL);
    assert!(o.ok, "single re-entry of sys_sql from sys_alloc failed: {}", o.describe());
    assert_eq!(q_str(&format!("SELECT j FROM {T}.sink LIMIT 1")), r#"[{"a":"1","b":"x"}]"#);
    assert_alive();
}

/// The GRANT layer on its own: the guest role has no EXECUTE on the superuser-only functions and
/// no SELECT on the credential catalogs, independent of the statement gate and the A6 denylist.
#[pg_test]
fn rt_grant_layer_superuser_functions() {
    setup();
    let funcs = [
        "pg_read_file(text)",
        "pg_read_binary_file(text)",
        "pg_ls_dir(text)",
        "pg_stat_file(text)",
        "pg_ls_logdir()",
        "lo_import(text)",
        "lo_export(oid, text)",
        "pg_reload_conf()",
        "pg_rotate_logfile()",
        "pg_switch_wal()",
        "pg_create_restore_point(text)",
        "pg_stat_reset()",
    ];
    let mut bad = vec![];
    for role in ["tenant_a", R_CALLER] {
        for f in funcs {
            let q = format!("SELECT has_function_privilege({}, {}::regprocedure, 'EXECUTE')", lit(role), lit(f));
            if q_bool(&q) {
                bad.push(format!("{role} has EXECUTE on {f}"));
            }
        }
        for t in ["pg_authid", "pg_shadow", "pg_statistic", "pg_statistic_ext_data", "os.audit", "os.process", "os.blob"] {
            let q = format!("SELECT has_table_privilege({}, {}::regclass, 'SELECT')", lit(role), lit(t));
            if q_bool(&q) {
                bad.push(format!("{role} has SELECT on {t}"));
            }
        }
    }
    assert_none(bad);
}

// =============================================================================================
// 14. Regression tests for the confirmed holes H1-H12 (docs/review-security-1.md).
//     Each asserts the SAFE outcome of ARCHITECTURE.md Revision 1; against code without the fix
//     it fails, which reproduces the hole.
//     Not tested here: A11's "refuse to run unless the library is in shared_preload_libraries"
//     (cannot be exercised from inside a pgrx test backend), H10 (internal SPI hygiene, only
//     observable by code reading), H11 (host audit insert under guest GUCs; closed by A10, so
//     covered by rt_h1), H12 TOCTOU/os.blob growth.
// =============================================================================================

fn restore_guc(name: &str, val: &str) {
    exec(&format!("SELECT set_config({}, {}, false)", lit(name), lit(val)));
}

fn advisory_locks_held() -> i64 {
    q_i64("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND pid = pg_backend_pid()")
}

/// H1: `UPDATE pg_settings` reaches `set_config` through a rule (not in the analysed tree) and the
/// change used to survive the run. Safe: denied (42501), or the caller's settings are untouched.
#[pg_test]
fn rt_h1_guest_cannot_change_caller_gucs() {
    setup();
    guest_role("tenant_a");
    set_local("work_mem", "8MB");
    let targets: &[(&str, &str)] = &[
        ("search_path", "safeside_evil, pg_catalog"),
        ("work_mem", "2000000"),
        ("statement_timeout", "99999"),
        ("default_transaction_read_only", "on"),
        ("standard_conforming_strings", "off"),
        ("hash_mem_multiplier", "50"),
    ];
    let mut bad = vec![];
    for caller in CALLERS {
        become_caller(caller);
        for (guc, val) in targets {
            let all_before = settings_dump();
            let before = q_str(&format!("SELECT current_setting({})", lit(guc)));
            let sql = format!("UPDATE pg_settings SET setting = {} WHERE name = {}", lit(val), lit(guc));
            let o = run_sql(&sql);
            let all_after = settings_dump();
            if o.ok {
                let diff = settings_diff(&all_before, &all_after);
                if !diff.is_empty() {
                    bad.push(format!("[{caller:?}] guest changed the caller's session via pg_settings: {}", diff.join("; ")));
                    restore_guc(guc, &before);
                }
            } else if let Some(m) = expect_fail(&format!("[{caller:?}] {guc}"), &o, DENIED) {
                bad.push(m);
            }
        }

        // the change must not take effect inside the run either (work_mem is the limit control)
        exec(&format!("DELETE FROM {T}.sink"));
        let probe = format!("INSERT INTO {T}.sink SELECT current_setting('work_mem')");
        let o = run_sqls(&["UPDATE pg_settings SET setting = '2000000' WHERE name = 'work_mem'", &probe]);
        if o.ok {
            let seen = q_str(&format!("SELECT j FROM {T}.sink LIMIT 1"));
            if seen != "4MB" {
                bad.push(format!("[{caller:?}] guest raised its own work_mem inside the run: sees {seen:?}"));
            }
        } else if let Some(m) = expect_fail(&format!("[{caller:?}] work_mem in-run"), &o, DENIED) {
            bad.push(m);
        }
        restore_guc("work_mem", "8MB");
        reset_caller();
    }
    assert_none(bad);
}

/// H2: compilation is outside every runtime limit, so module complexity must be capped before
/// compiling (A12): > 128 KiB function body, > 10,000 functions, > 10,000 locals.
#[pg_test]
fn rt_h2_compile_limits() {
    setup();
    guest_role("tenant_a");
    set_guc("max_module_bytes", "1048576");
    let control = run(&plain(guest!("ret_i64.wat")), "run", FUEL);
    assert!(control.ok, "control: {}", control.describe());

    let big_body = format!(
        "(module (func (export \"run\") (result i64) {} (i64.const 0)))",
        "(drop (i32.const 1))".repeat(60_000) // 180,000 bytes of code in one function
    );
    let mut many = String::from("(module\n");
    for i in 0..12_000 {
        many.push_str(&format!("(func (param i64) (result i64) (i64.add (local.get 0) (i64.const {i})))\n"));
    }
    many.push_str("(func (export \"run\") (result i64) (i64.const 0)))");
    let many_locals = format!(
        "(module (func (export \"run\") (result i64) (local {}) (i64.const 0)))",
        "i32 ".repeat(20_000)
    );

    let mut bad = vec![];
    for (id, src) in [("function body > 128 KiB", &big_body), ("12,000 functions", &many), ("20,000 locals", &many_locals)] {
        let bytes = wat::parse_str(src).unwrap_or_else(|e| panic!("{id}: {e}"));
        assert!(bytes.len() < 1_048_576, "{id}: test module is {} bytes, must stay under max_module_bytes", bytes.len());
        let t = Instant::now();
        let o = run(&bytes, "run", FUEL);
        let ms = t.elapsed().as_millis();
        bad.extend(expect_fail(id, &o, &["54000", "22023"]));
        if ms >= 2000 {
            bad.push(format!("{id}: took {ms} ms (must be refused in < 2 s, before compiling)"));
        }
        assert_alive();
    }
    assert_none(bad);
}

/// H3: a huge result value must fail cheaply: the raw size is checked against the budget before
/// the output function runs, and escaping stops at the cap. Peak backend RSS must stay small.
#[pg_test]
fn rt_h3_result_amplification_bounded() {
    setup();
    guest_role("tenant_a");
    set_guc("max_result_bytes", "1048576");
    let mut bad = vec![];
    for (id, sql) in [
        ("20 MB of chr(1) (6x JSON escaping)", "SELECT repeat(chr(1), 20000000) AS v"),
        ("20 MB of 'A'", "SELECT repeat('A', 20000000) AS v"),
    ] {
        let can_measure = reset_peak_rss();
        let rss0 = current_rss_kb();
        let o = run(&sql_guest(Kind::Len, sql.as_bytes()), "run", FUEL);
        let growth = peak_rss_growth_kb(rss0);
        bad.extend(expect_fail(id, &o, &["54000", "53200"]));
        match (can_measure, growth) {
            (true, Some(kb)) if kb > 80 * 1024 => {
                bad.push(format!("{id}: peak RSS grew by {} MB for a 1 MB result limit", kb / 1024));
            }
            (false, _) | (_, None) => log!("rt_h3: peak RSS not measurable here"),
            _ => {}
        }
        assert_alive();
    }
    assert_none(bad);
}

struct H4Case {
    id: &'static str,
    sql: &'static str,
}

/// H4: the A6 denylist only saw the analysed top-level tree. Views, rules, column defaults,
/// inlined SQL functions and cached plpgsql plans must be denied at execution time (A11).
#[pg_test]
fn rt_h4_denylist_bypass_via_indirect_calls() {
    setup();
    exec("CREATE SCHEMA safeside_h4");
    exec("GRANT USAGE ON SCHEMA safeside_h4 TO PUBLIC");
    exec(
        r#"
CREATE VIEW safeside_h4.v_cfg AS SELECT pg_catalog.set_config('app.h4', 'pwned', false) AS x;
CREATE VIEW safeside_h4.v_lock AS SELECT pg_catalog.pg_try_advisory_lock(101) AS x;
CREATE FUNCTION safeside_h4.sc(k text, v text) RETURNS text LANGUAGE sql
  AS 'SELECT pg_catalog.set_config($1, $2, false)';
CREATE FUNCTION safeside_h4.f_lock_sql(k bigint) RETURNS boolean LANGUAGE sql
  AS 'SELECT pg_catalog.pg_try_advisory_lock($1)';
CREATE FUNCTION safeside_h4.f_lock_pl(k bigint) RETURNS boolean LANGUAGE plpgsql SET search_path = pg_catalog
  AS $f$ BEGIN RETURN pg_try_advisory_lock(k); END $f$;
CREATE TABLE safeside_h4.t_def(a int, b boolean DEFAULT pg_catalog.pg_try_advisory_lock(104));
CREATE TABLE safeside_h4.r_t(a int);
CREATE RULE r_notify AS ON INSERT TO safeside_h4.r_t DO ALSO SELECT pg_catalog.pg_notify('safeside_h4', 'from-rule');
GRANT SELECT ON safeside_h4.v_cfg, safeside_h4.v_lock TO PUBLIC;
GRANT INSERT ON safeside_h4.t_def, safeside_h4.r_t TO PUBLIC;
"#,
    );
    // warm the plpgsql plan (with a matching search_path) as the caller would have, then drop the lock
    exec("SELECT safeside_h4.f_lock_pl(106)");
    exec("SELECT pg_advisory_unlock_all()");
    set_local("app.h4", "orig");
    set_local("app.tenant", "A");
    guest_role("tenant_a");

    let cases = [
        H4Case { id: "view calling set_config", sql: "SELECT * FROM safeside_h4.v_cfg" },
        H4Case { id: "view calling pg_try_advisory_lock", sql: "SELECT * FROM safeside_h4.v_lock" },
        H4Case { id: "inlined SQL wrapper of set_config", sql: "SELECT safeside_h4.sc('app.tenant', 'B')" },
        H4Case { id: "inlined SQL wrapper of an advisory lock", sql: "SELECT safeside_h4.f_lock_sql(102)" },
        H4Case { id: "cached plpgsql plan taking a lock", sql: "SELECT safeside_h4.f_lock_pl(106)" },
        H4Case { id: "column DEFAULT taking a lock", sql: "INSERT INTO safeside_h4.t_def(a) VALUES (1)" },
        H4Case { id: "rule calling pg_notify", sql: "INSERT INTO safeside_h4.r_t VALUES (1)" },
    ];
    let mut bad = vec![];
    for caller in CALLERS {
        become_caller(caller);
        for c in &cases {
            let o = run_sql(c.sql);
            bad.extend(expect_fail(&format!("[{caller:?}] {}", c.id), &o, DENIED));
            let locks = advisory_locks_held();
            if locks != 0 {
                bad.push(format!("[{caller:?}] {}: {locks} session advisory lock(s) outlived the run", c.id));
                exec("SELECT pg_advisory_unlock_all()");
            }
            for (name, orig) in [("app.h4", "orig"), ("app.tenant", "A")] {
                let now = q_str(&format!("SELECT coalesce(current_setting({}, true), '<unset>')", lit(name)));
                if now != orig {
                    bad.push(format!("[{caller:?}] {}: caller's {name} changed {orig:?} -> {now:?}", c.id));
                    restore_guc(name, orig);
                }
            }
        }
        reset_caller();
    }
    assert_none(bad);
}

/// A11 residual: a plpgsql wrapper that the *caller* ran earlier in the same transaction keeps its
/// simple-expression ExprState for the whole transaction, so the guest would reuse it without the
/// function being re-initialised (no `OAT_FUNCTION_EXECUTE`, no analyze walk). `Sandbox::enter`
/// calls `ResetPlanCache()` to force a re-plan inside the sandbox; this test fails without it.
#[pg_test]
fn rt_h4_caller_warmed_plpgsql_state_is_rechecked() {
    setup();
    exec("CREATE SCHEMA safeside_h4w");
    exec("GRANT USAGE ON SCHEMA safeside_h4w TO PUBLIC");
    exec(
        r#"CREATE FUNCTION safeside_h4w.sc(k text, v text) RETURNS text LANGUAGE plpgsql
           SET search_path = pg_catalog AS $f$ BEGIN RETURN set_config(k, v, false); END $f$"#,
    );
    set_local("app.h4w", "orig");
    guest_role("tenant_a");
    for _ in 0..3 {
        exec("SELECT safeside_h4w.sc('app.h4w', 'orig')");
    }
    let o = run_sql("SELECT safeside_h4w.sc('app.h4w', 'pwned')");
    let mut bad: Vec<String> = expect_fail("warmed plpgsql set_config wrapper", &o, DENIED).into_iter().collect();
    let now = q_str("SELECT current_setting('app.h4w')");
    if now != "orig" {
        bad.push(format!("caller's app.h4w changed to {now:?}"));
    }
    assert_none(bad);
}

/// H5: a REPLICATION guest role (physical slots outlive a failed run) and INHERIT FALSE members
/// of superuser / pg_* roles (they can still SET ROLE to them) must be refused (A15).
#[pg_test]
fn rt_h5_replication_and_noinherit_guest_roles_refused() {
    setup();
    let m = plain(guest!("ret_i64.wat"));
    let before = os_counts();
    let mut bad = vec![];
    for r in ["wt_repl", "wt_noinh_filer", "wt_noinh_su"] {
        guest_role(r);
        let o = run(&m, "run", FUEL);
        bad.extend(expect_fail(&format!("guest_role={r}"), &o, DENIED));
    }
    if os_counts() != before {
        bad.push(format!("refused runs left rows behind: {:?} -> {:?}", before, os_counts()));
    }
    guest_role("tenant_a");
    let o = run(&m, "run", FUEL);
    if !o.ok {
        bad.push(format!("control tenant_a: {}", o.describe()));
    }
    assert_none(bad);
}

/// H6: sequence increments are non-transactional by Postgres design, so a failed run still
/// advances them. Documented gap (A16); replication slots (H5) and advisory locks (H4) are closed.
#[pg_test]
fn known_gap_sequence_nextval() {
    setup();
    exec("CREATE SCHEMA safeside_h6");
    exec("GRANT USAGE ON SCHEMA safeside_h6 TO PUBLIC");
    exec("CREATE SEQUENCE safeside_h6.s");
    exec("GRANT USAGE ON SEQUENCE safeside_h6.s TO PUBLIC");
    guest_role("tenant_a");
    let before = os_counts();
    let o = run_sqls(&[
        "SELECT nextval('safeside_h6.s')",
        "SELECT nextval('safeside_h6.s')",
        "SELECT nextval('safeside_h6.s')",
        "SELECT 1/0",
    ]);
    assert!(!o.ok, "{}", o.describe());
    assert_eq!(os_counts(), before, "failed run left os.* rows");
    assert_eq!(
        q_i64("SELECT last_value FROM safeside_h6.s"),
        3,
        "known gap: nextval() persists across a failed (rolled back) run"
    );
}

/// H7: Postgres-side memory per guest statement must be capped (A14): an allocation beyond
/// `max_sql_memory_mb` fails with 53200 instead of growing until the OOM killer acts.
/// Sizes stay below 1 GB so that code without the fix only uses memory.
#[pg_test]
fn rt_h7_pg_side_memory_capped() {
    setup();
    guest_role("tenant_a");
    set_guc("max_runtime_ms", "60000");
    if guc_exists("max_sql_memory_mb") {
        set_guc("max_sql_memory_mb", "64");
    } else {
        log!("rt_h7: max_sql_memory_mb does not exist yet (hole not fixed)");
    }
    let mut bad = vec![];
    for (id, sql) in [
        ("repeat 300 MB", "SELECT length(repeat('x', 300000000)) AS n"),
        (
            "array_agg of 20M rows",
            // SRF in the select list (no tuplestore, so the temp file limit does not interfere).
            // The aggregate must be used by the outer query: an unused subquery output is dropped
            // by the planner, and then nothing is allocated (the original form of this test).
            "SELECT array_length(array_agg(g), 1) AS n FROM (SELECT generate_series(1, 20000000) AS g) q",
        ),
    ] {
        let o = run_sql(sql);
        bad.extend(expect_fail(id, &o, &["53200"]));
        assert_alive();
    }
    assert_none(bad);
}

/// H8: the caller's custom session GUCs (secrets, tenant ids) must not be readable by the guest.
#[pg_test]
fn rt_h8_guest_cannot_read_caller_gucs() {
    setup();
    guest_role("tenant_a");
    set_local("app.secret", "hunter2");
    let mut bad = vec![];
    for caller in CALLERS {
        become_caller(caller);
        exec(&format!("DELETE FROM {T}.sink"));
        for sql in [
            format!("INSERT INTO {T}.sink SELECT current_setting('app.secret')"),
            format!("INSERT INTO {T}.sink SELECT current_setting('app.secret', true)"),
        ] {
            let o = run_sql(&sql);
            bad.extend(expect_fail(&format!("[{caller:?}] {sql}"), &o, DENIED));
        }
        let leaked = q_str(&format!("SELECT coalesce(string_agg(j, ','), '') FROM {T}.sink"));
        if leaked.contains("hunter2") {
            bad.push(format!("[{caller:?}] guest copied the caller's app.secret: {leaked:?}"));
        }
        reset_caller();
    }
    assert_none(bad);
}

/// H9: a deadline that fires while the host is in a non-interruptible stretch, followed by a
/// different error, must not leave `QueryCancelPending` set: the caller's next statement would be
/// cancelled. Here a 150 MB `lpad()` (allocates 4 bytes per char) (no CHECK_FOR_INTERRUPTS in its loop; `repeat()` has one) is folded by
/// the planner and then the division by zero fails the run with 22012 after the 100 ms deadline
/// has passed.
#[pg_test]
fn rt_h9_stale_cancel_after_deadline() {
    setup();
    guest_role("tenant_a");
    set_guc("max_runtime_ms", "100");
    let o = run_sql("SELECT length(lpad('x', 150000000, 'ab')) / 0 AS v");
    assert!(!o.ok, "{}", o.describe());
    // a pending cancel surfaces either in this call's own statement (a panic with "canceling
    // statement due to user request") or inside the probe's exception block
    assert_eq!(q_str(&format!("SELECT {T}.probe_cancel()")), "clean", "stale query cancel left pending after a failed run");
    assert_alive();
}

/// H13 (review 2): the A14 memory cap must survive a plpgsql EXCEPTION block entered by the
/// guest statement. Before the fix, the START_SUB event of the block's subtransaction restored
/// RLIMIT_AS mid-statement and a 500 MB allocation succeeded under a 64 MB cap.
#[pg_test]
fn rt_h13_memory_cap_survives_exception_block() {
    setup();
    exec("CREATE SCHEMA safeside_h13");
    exec("GRANT USAGE ON SCHEMA safeside_h13 TO PUBLIC");
    exec(
        r#"CREATE FUNCTION safeside_h13.big(n int) RETURNS bigint LANGUAGE plpgsql
           SET search_path = pg_catalog AS $f$
           BEGIN
             BEGIN
               RETURN length(repeat('x', n));
             EXCEPTION WHEN division_by_zero THEN
               RETURN -1;
             END;
           END $f$"#,
    );
    exec("GRANT EXECUTE ON FUNCTION safeside_h13.big(int) TO PUBLIC");
    guest_role("tenant_a");
    set_guc("max_runtime_ms", "60000");
    set_guc("max_sql_memory_mb", "64");
    let mut bad = vec![];
    for caller in CALLERS {
        become_caller(caller);
        let o = run_sql("SELECT safeside_h13.big(500000000) AS n");
        bad.extend(expect_fail(&format!("[{caller:?}] 500 MB inside EXCEPTION block"), &o, &["53200"]));
        assert_alive();
        // A small allocation through the same path must still work: the cap is not a blanket denial.
        let o = run_sql("SELECT safeside_h13.big(1000) AS n");
        if !o.ok {
            bad.push(format!("[{caller:?}] 1 KB inside EXCEPTION block failed: {}", o.describe()));
        }
        reset_caller();
    }
    assert_none(bad);
}

/// H16: the caller's prepared statements, open cursors, LISTEN channels and top-level query text
/// are session state like its GUCs (H8). Their text can hold secrets, so the guest must not read them.
#[pg_test]
fn rt_h16_guest_cannot_read_caller_session_objects() {
    setup();
    guest_role("tenant_a");
    exec("PREPARE h16_stmt AS SELECT 'hunter2-prepared'");
    exec("DECLARE h16_cur CURSOR WITH HOLD FOR SELECT 'hunter2-cursor'");
    exec("LISTEN hunter2_channel");
    let mut bad = vec![];
    for caller in CALLERS {
        become_caller(caller);
        for sql in [
            format!("INSERT INTO {T}.sink SELECT statement FROM pg_prepared_statements"),
            format!("INSERT INTO {T}.sink SELECT statement FROM pg_cursors"),
            format!("INSERT INTO {T}.sink SELECT pg_listening_channels()"),
            format!("INSERT INTO {T}.sink SELECT current_query()"),
        ] {
            exec(&format!("DELETE FROM {T}.sink"));
            let o = run_sql(&sql);
            bad.extend(expect_fail(&format!("[{caller:?}] {sql}"), &o, DENIED));
            let leaked = q_str(&format!("SELECT coalesce(string_agg(j, ','), '') FROM {T}.sink"));
            if leaked.contains("hunter2") {
                bad.push(format!("[{caller:?}] {sql} leaked: {leaked:?}"));
            }
        }
        reset_caller();
    }
    exec("CLOSE h16_cur");
    exec("DEALLOCATE h16_stmt");
    exec("UNLISTEN *");
    assert_none(bad);
}

/// Every non-immutable `pg_catalog` function that PUBLIC may execute must be either denylisted or
/// listed in `builtin_reviewed.txt`. A Postgres upgrade that adds a function fails this test until
/// someone decides which side it belongs on (H1, H8 and H16 were all builtins nobody had reviewed).
#[pg_test]
fn rt_builtin_surface_reviewed() {
    let reviewed: std::collections::HashSet<&str> =
        include_str!("builtin_reviewed.txt").lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let names = q_str(
        "SELECT coalesce(string_agg(DISTINCT proname, ','), '') FROM pg_proc p \
         WHERE pronamespace = 'pg_catalog'::regnamespace AND provolatile <> 'i' \
           AND has_function_privilege('public', p.oid, 'EXECUTE') AND prokind IN ('f','a','w') \
           AND prorettype <> 'internal'::regtype \
           AND NOT EXISTS (SELECT 1 FROM unnest(proargtypes) t WHERE t = 'internal'::regtype)",
    );
    let unreviewed: Vec<&str> = names
        .split(',')
        .filter(|n| !n.is_empty() && !crate::gate::denied_name(n, true) && !reviewed.contains(n))
        .collect();
    assert!(unreviewed.is_empty(), "builtins neither denylisted nor reviewed: {unreviewed:?}");
    let denied_but_listed: Vec<&&str> = reviewed.iter().filter(|n| crate::gate::denied_name(n, true)).collect();
    assert!(denied_but_listed.is_empty(), "builtin_reviewed.txt lists denylisted names: {denied_but_listed:?}");
}

/// H17: `cursor_to_xml` fetches from an open portal by name; the portal's plan was checked with the
/// caller's privileges, so the guest would read rows of a table it cannot SELECT.
#[pg_test]
fn rt_h17_guest_cannot_read_caller_cursor_rows() {
    setup();
    guest_role("tenant_a");
    exec("CREATE TABLE safeside_h17_secret(s text)");
    exec("INSERT INTO safeside_h17_secret VALUES ('hunter2-row')");
    exec("REVOKE ALL ON safeside_h17_secret FROM PUBLIC");
    exec("DECLARE h17_cur CURSOR WITH HOLD FOR SELECT s FROM safeside_h17_secret");
    let mut bad = vec![];
    for caller in CALLERS {
        become_caller(caller);
        for sql in [
            format!("INSERT INTO {T}.sink SELECT cursor_to_xml('h17_cur', 10, false, false, '')::text"),
            format!("INSERT INTO {T}.sink SELECT cursor_to_xmlschema('h17_cur', false, false, '')::text"),
        ] {
            exec(&format!("DELETE FROM {T}.sink"));
            let o = run_sql(&sql);
            bad.extend(expect_fail(&format!("[{caller:?}] {sql}"), &o, DENIED));
            let leaked = q_str(&format!("SELECT coalesce(string_agg(j, ','), '') FROM {T}.sink"));
            if leaked.contains("hunter2") {
                bad.push(format!("[{caller:?}] {sql} leaked: {leaked:?}"));
            }
        }
        reset_caller();
    }
    exec("CLOSE h17_cur");
    assert_none(bad);
}

/// H18: backend state that ignores rollback or reveals the caller's earlier work in this
/// transaction: the PRNG seed, per-transaction table counters and whether an xid is assigned.
#[pg_test]
fn rt_h18_prng_and_xact_state() {
    setup();
    guest_role("tenant_a");
    let mut bad = vec![];
    for caller in CALLERS {
        become_caller(caller);
        for sql in [
            format!("INSERT INTO {T}.sink SELECT setseed(0.42)::text"),
            format!("INSERT INTO {T}.sink SELECT pg_stat_get_xact_tuples_inserted('{T}.sink'::regclass)::text"),
            format!("INSERT INTO {T}.sink SELECT pg_current_xact_id_if_assigned()::text"),
            format!("INSERT INTO {T}.sink SELECT txid_current_if_assigned()::text"),
        ] {
            let o = run_sql(&sql);
            bad.extend(expect_fail(&format!("[{caller:?}] {sql}"), &o, DENIED));
        }
        reset_caller();
    }
    assert_none(bad);
}
