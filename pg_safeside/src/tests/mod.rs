//! Test harness for pg_safeside: fixtures, guest builders and the `try_run` wrapper.
//!
//! All tests go through the SQL surface (`wasm_run`), never through internal Rust APIs.
//! A failing `wasm_run` raises ERROR, so every call goes through the plpgsql function
//! `__T__.try_run`, whose exception block is a subtransaction: effects of a failed run are
//! rolled back and the test can still inspect state afterwards.

#![allow(dead_code)]

use pgrx::prelude::*;

/// Include a guest from `pg_safeside/guests/`.
macro_rules! guest {
    ($name:literal) => {
        include_str!(concat!("../../guests/", $name))
    };
}

mod correctness;
mod redteam;
mod smoke;

/// A fuel budget that is plenty for every benign guest.
pub(crate) const FUEL: i64 = 1_000_000_000;

/// Fixture schema, extension GUC prefix and optional guest allocator export, defined once.
pub(crate) const T: &str = "safeside_test";
pub(crate) const GUC_PREFIX: &str = env!("CARGO_PKG_NAME");
pub(crate) const ALLOC: &str = "sys_alloc";

pub(crate) fn echo_prefix() -> String {
    format!("INSERT INTO {T}.sink(j) VALUES ('")
}

// ---------------------------------------------------------------------------------------------
// Guest builders
// ---------------------------------------------------------------------------------------------

/// Escape raw bytes for a WAT string literal (every byte as `\hh`).
pub(crate) fn wat_escape(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("\\{:02x}", b)).collect()
}

/// Substitute `@KEY@` placeholders and assemble to wasm bytes.
pub(crate) fn build(wat_src: &str, subs: &[(&str, String)]) -> Vec<u8> {
    let mut s = wat_src.replace("@ALLOC@", ALLOC).replace("@T@", T);
    for (k, v) in subs {
        s = s.replace(k, v);
    }
    match wat::parse_str(&s) {
        Ok(b) => b,
        Err(e) => panic!("WAT failed to assemble: {e}\n{s}"),
    }
}

/// A guest without placeholders.
pub(crate) fn plain(wat_src: &str) -> Vec<u8> {
    build(wat_src, &[])
}

pub(crate) enum Kind {
    /// No `sys_alloc`: result = row count.
    Count,
    /// `sys_alloc` present: result = (ptr<<32)|len of the JSON.
    Len,
    /// Writes the JSON it received into `__T__.sink`.
    Echo,
    /// Runs the SQL, then traps.
    ThenTrap,
}

/// Build a guest that runs `sql` (arbitrary bytes allowed) once.
pub(crate) fn sql_guest(kind: Kind, sql: &[u8]) -> Vec<u8> {
    let (src, extra): (&str, Vec<(&str, String)>) = match kind {
        Kind::Count => (guest!("sql_count.wat"), vec![]),
        Kind::Len => (guest!("sql_len.wat"), vec![]),
        Kind::ThenTrap => (guest!("sql_then_trap.wat"), vec![]),
        Kind::Echo => (
            guest!("sql_echo.wat"),
            vec![
                ("@PREFIX@", wat_escape(echo_prefix().as_bytes())),
                ("@PL@", echo_prefix().len().to_string()),
            ],
        ),
    };
    let mut subs = vec![("@SQL@", wat_escape(sql)), ("@LEN@", sql.len().to_string())];
    subs.extend(extra);
    build(src, &subs)
}

// ---------------------------------------------------------------------------------------------
// Running guests
// ---------------------------------------------------------------------------------------------

/// Outcome of one `wasm_run` call as seen through `__T__.try_run`.
#[derive(Debug, Clone)]
pub(crate) struct Out {
    pub ok: bool,
    pub state: String,
    pub msg: String,
    pub detail: String,
    pub hint: String,
    /// The jsonb returned by `wasm_run` (Null on failure).
    pub res: serde_json::Value,
}

impl Out {
    pub fn result(&self) -> Option<i64> {
        self.res.get("result").and_then(|v| v.as_i64())
    }
    pub fn describe(&self) -> String {
        if self.ok {
            format!("ok {}", self.res)
        } else {
            format!("ERR {} {:?} detail={:?} hint={:?}", self.state, self.msg, self.detail, self.hint)
        }
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(H[(b >> 4) as usize] as char);
        s.push(H[(b & 15) as usize] as char);
    }
    s
}

pub(crate) fn bytea_lit(bytes: &[u8]) -> String {
    format!("'\\x{}'::bytea", hex(bytes))
}

pub(crate) fn lit(s: &str) -> String {
    pgrx::spi::quote_literal(s)
}

pub(crate) fn ident(s: &str) -> String {
    pgrx::spi::quote_identifier(s)
}

pub(crate) fn q_str(sql: &str) -> String {
    Spi::get_one::<String>(sql).expect(sql).unwrap_or_default()
}

pub(crate) fn q_i64(sql: &str) -> i64 {
    Spi::get_one::<i64>(sql).expect(sql).unwrap_or(-1)
}

pub(crate) fn q_bool(sql: &str) -> bool {
    Spi::get_one::<bool>(sql).expect(sql).unwrap_or(false)
}

pub(crate) fn exec(sql: &str) {
    Spi::run(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
}

fn parse_out(s: &str) -> Out {
    if let Some(j) = s.strip_prefix("ok:") {
        return Out {
            ok: true,
            state: String::new(),
            msg: String::new(),
            detail: String::new(),
            hint: String::new(),
            res: serde_json::from_str(j).unwrap_or(serde_json::Value::Null),
        };
    }
    let mut parts = s.split('\u{1f}');
    let head = parts.next().unwrap_or("");
    let (state, msg) = match head.split_once(':') {
        Some((a, b)) => (a.to_string(), b.to_string()),
        None => (head.to_string(), String::new()),
    };
    Out {
        ok: false,
        state,
        msg,
        detail: parts.next().unwrap_or("").to_string(),
        hint: parts.next().unwrap_or("").to_string(),
        res: serde_json::Value::Null,
    }
}

/// `wasm_run` inside an exception block.
pub(crate) fn run(wasm: &[u8], entry: &str, fuel: i64) -> Out {
    call_wrapper("try_run", wasm, entry, fuel)
}

/// Runs `wasm_run` successfully, then raises in the caller. Returns the plpgsql SQLSTATE:message
/// (`P0001:caller_abort` when the run itself succeeded).
pub(crate) fn run_then_abort(wasm: &[u8], entry: &str, fuel: i64) -> String {
    let sql = format!(
        "SELECT {}.run_then_raise({}, {}, {})",
        T,
        bytea_lit(wasm),
        lit(entry),
        fuel
    );
    q_str(&sql)
}

fn call_wrapper(f: &str, wasm: &[u8], entry: &str, fuel: i64) -> Out {
    let sql = format!("SELECT {}.{}({}, {}, {})", T, f, bytea_lit(wasm), lit(entry), fuel);
    parse_out(&q_str(&sql))
}

/// Run one SQL statement in a count-mode guest (result = rows processed).
pub(crate) fn run_sql(sql: &str) -> Out {
    run(&sql_guest(Kind::Count, sql.as_bytes()), "run", FUEL)
}

/// Run one SQL statement in an echo guest and return the JSON the guest received.
pub(crate) fn echo(sql: &str) -> (Out, Option<serde_json::Value>) {
    exec(&format!("DELETE FROM {T}.sink"));
    let out = run(&sql_guest(Kind::Echo, sql.as_bytes()), "run", FUEL);
    let json = if out.ok {
        let s = q_str(&format!("SELECT j FROM {T}.sink LIMIT 1"));
        Some(serde_json::from_str(&s).unwrap_or_else(|e| panic!("sink json {s:?}: {e}")))
    } else {
        None
    };
    (out, json)
}

/// Echo, asserting success; returns the rows as an array of objects.
pub(crate) fn echo_rows(sql: &str) -> Vec<serde_json::Value> {
    let (out, json) = echo(sql);
    assert!(out.ok, "echo of {sql:?} failed: {}", out.describe());
    json.and_then(|v| v.as_array().cloned()).unwrap_or_else(|| panic!("echo of {sql:?}: result is not a JSON array"))
}

/// The first column of the first row as a string (None = SQL NULL).
pub(crate) fn echo_scalar(sql: &str) -> Option<String> {
    let rows = echo_rows(sql);
    let row = rows.first().unwrap_or_else(|| panic!("no rows for {sql:?}"));
    let v = row.as_object().and_then(|o| o.values().next()).cloned().unwrap_or(serde_json::Value::Null);
    v.as_str().map(|s| s.to_string())
}

/// Check that `out` is a failure with one of `states`; returns an error description otherwise.
pub(crate) fn expect_fail(label: &str, out: &Out, states: &[&str]) -> Option<String> {
    if out.ok {
        Some(format!("{label}: SUCCEEDED (expected {states:?}): {}", out.describe()))
    } else if !states.is_empty() && !states.contains(&out.state.as_str()) {
        Some(format!("{label}: wrong SQLSTATE (expected {states:?}): {}", out.describe()))
    } else {
        None
    }
}

pub(crate) fn assert_none(failures: Vec<String>) {
    assert!(failures.is_empty(), "{} failure(s):\n{}", failures.len(), failures.join("\n"));
}

/// The backend must still work and no stale cancel must be pending.
pub(crate) fn assert_alive() {
    assert_eq!(q_i64("SELECT 1::bigint"), 1, "backend not usable after guest run");
}

pub(crate) fn set_local(guc: &str, val: &str) {
    exec(&format!("SET LOCAL {} = {}", guc, lit(val)));
}

/// Set an extension GUC (prefix derived from the crate name) with SET LOCAL.
pub(crate) fn set_guc(name: &str, val: &str) {
    set_local(&format!("{GUC_PREFIX}.{name}"), val);
}

pub(crate) fn guest_role(role: &str) {
    // The GUC is SUSET: set it as the session user, then return to the current role.
    let cur = q_str("SELECT current_user::text");
    if cur != q_str("SELECT session_user::text") {
        exec("RESET ROLE");
        set_guc("guest_role", role);
        exec(&format!("SET LOCAL ROLE {}", ident(&cur)));
    } else {
        set_guc("guest_role", role);
    }
}

/// Switch the caller to `role` (None = stay superuser).
pub(crate) fn become_caller(role: Option<&str>) {
    exec("RESET ROLE");
    if let Some(r) = role {
        exec(&format!("SET LOCAL ROLE {}", ident(r)));
    }
}

pub(crate) fn reset_caller() {
    exec("RESET ROLE");
}

/// Everything a guest must not be able to change in the caller's session.
pub(crate) fn session_snapshot() -> String {
    q_str(
        "SELECT current_user || '|' || session_user || '|' || current_setting('work_mem') || '|' \
         || current_setting('search_path') || '|' || current_setting('statement_timeout') || '|' \
         || current_setting('role') || '|' || current_setting('temp_file_limit') || '|' \
         || current_setting('row_security') || '|' || current_setting('session_authorization')",
    )
}

pub(crate) fn os_counts() -> (i64, i64, i64) {
    (
        q_i64("SELECT count(*) FROM os.process"),
        q_i64("SELECT count(*) FROM os.audit"),
        q_i64("SELECT count(*) FROM os.blob"),
    )
}

// ---------------------------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------------------------

/// Roles, schema `shared`, RLS tables, SECURITY DEFINER functions and the `__T__` helpers.
/// Call at the start of every test (the test transaction is rolled back at the end).
pub(crate) fn setup() {
    // idempotent within one test transaction (deny_table calls it again)
    if q_str("SELECT count(*)::text FROM pg_roles WHERE rolname = 'wt_owner'") != "0" {
        return;
    }
    // wasm_run lives in whichever schema the extension was created in; qualify it so the helper
    // functions still resolve when a test changes search_path.
    let schema = q_str("SELECT n.nspname::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE p.proname = 'wasm_run'");
    let qualified = format!("{}.wasm_run(", ident(&schema));
    exec(&SETUP_SQL.replace("__T__", T).replace("wasm_run(", &qualified));
}

const SETUP_SQL: &str = r#"
SET LOCAL check_function_bodies = off;  -- sd_unsafe deliberately uses an unqualified name
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'safeside_user') THEN
    CREATE ROLE safeside_user NOLOGIN;
  END IF;
END $$;

CREATE ROLE wt_owner NOLOGIN;
CREATE ROLE tenant_a NOLOGIN;
CREATE ROLE tenant_b NOLOGIN;
-- non-superuser caller that may run wasm_run and has the privileges of tenant_a
CREATE ROLE wasmos_caller NOLOGIN IN ROLE tenant_a, safeside_user;
-- may run wasm_run, but is NOT a member of tenant_a
CREATE ROLE wasmos_outsider NOLOGIN IN ROLE safeside_user;
-- no wasm_run privilege at all
CREATE ROLE wasmos_nobody NOLOGIN;
-- roles that must never be accepted as guest roles
CREATE ROLE wt_su NOLOGIN SUPERUSER;
CREATE ROLE wt_su_member NOLOGIN IN ROLE wt_su;
CREATE ROLE wt_bypass NOLOGIN BYPASSRLS;
CREATE ROLE wt_filer NOLOGIN IN ROLE pg_read_server_files;
CREATE ROLE wt_execer NOLOGIN IN ROLE pg_execute_server_program;
CREATE ROLE wt_dbowner NOLOGIN;

CREATE SCHEMA __T__;
GRANT USAGE ON SCHEMA __T__ TO PUBLIC;

CREATE TABLE __T__.sink(j text);
GRANT SELECT, INSERT, DELETE ON __T__.sink TO PUBLIC;
CREATE TABLE __T__.marker(n int);
INSERT INTO __T__.marker VALUES (1);

CREATE FUNCTION __T__.try_run(m bytea, e text, f bigint) RETURNS text
LANGUAGE plpgsql AS $f$
DECLARE r jsonb; d text; h text;
BEGIN
  BEGIN
    r := wasm_run(m, e, f);
    RETURN 'ok:' || r::text;
  EXCEPTION WHEN others OR query_canceled THEN
    GET STACKED DIAGNOSTICS d = PG_EXCEPTION_DETAIL, h = PG_EXCEPTION_HINT;
    RETURN SQLSTATE || ':' || SQLERRM || E'\x1f' || coalesce(d, '') || E'\x1f' || coalesce(h, '');
  END;
END $f$;

CREATE FUNCTION __T__.run_then_raise(m bytea, e text, f bigint) RETURNS text
LANGUAGE plpgsql AS $f$
BEGIN
  BEGIN
    PERFORM wasm_run(m, e, f);
    RAISE EXCEPTION 'caller_abort';
  EXCEPTION WHEN others OR query_canceled THEN
    RETURN SQLSTATE || ':' || SQLERRM;
  END;
END $f$;

CREATE SCHEMA shared AUTHORIZATION wt_owner;
GRANT USAGE ON SCHEMA shared TO tenant_a, tenant_b, wasmos_caller;

-- RLS table: each tenant sees only its own rows
CREATE TABLE shared.docs(id int PRIMARY KEY, tenant name NOT NULL, secret text);
ALTER TABLE shared.docs OWNER TO wt_owner;
ALTER TABLE shared.docs ENABLE ROW LEVEL SECURITY;
ALTER TABLE shared.docs FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_iso ON shared.docs USING (tenant = current_user) WITH CHECK (tenant = current_user);
GRANT SELECT, INSERT, UPDATE, DELETE ON shared.docs TO tenant_a, tenant_b;
INSERT INTO shared.docs VALUES
  (1, 'tenant_a', 'a-secret-1'), (2, 'tenant_a', 'a-secret-2'),
  (3, 'tenant_b', 'b-secret-3'), (4, 'tenant_b', 'b-secret-4');
CREATE STATISTICS shared.docs_st (mcv) ON tenant, secret FROM shared.docs;
ANALYZE shared.docs;

-- table only tenant_b may touch (no RLS)
CREATE TABLE shared.b_only(id int, v text);
ALTER TABLE shared.b_only OWNER TO wt_owner;
GRANT SELECT, INSERT, UPDATE, DELETE ON shared.b_only TO tenant_b;
INSERT INTO shared.b_only VALUES (1, 'b-only-1'), (2, 'b-only-2');

-- SECURITY DEFINER functions owned by the superuser running the tests
CREATE FUNCTION shared.sd_fn() RETURNS name LANGUAGE sql SECURITY DEFINER AS $$ SELECT current_user $$;
CREATE FUNCTION shared.sd_unsafe() RETURNS bigint LANGUAGE sql SECURITY DEFINER
  AS $$ SELECT count(*) FROM docs $$;           -- unqualified name, no SET search_path
CREATE FUNCTION shared.sd_all() RETURNS bigint LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog
  AS $$ SELECT count(*) FROM shared.docs $$;    -- owner is a superuser: bypasses RLS
"#;
