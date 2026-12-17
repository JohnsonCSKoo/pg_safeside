//! Smoke tests for the engine, owned by the implementation (not the red-team suite).

use pgrx::pg_sys::panic::CaughtError;
use pgrx::prelude::*;
use pgrx::{JsonB, PgTryBuilder};

fn run(wat_src: &str, entry: &str, fuel: i64) -> JsonB {
    let bytes = wat::parse_str(wat_src).expect("valid WAT");
    Spi::get_one_with_args::<JsonB>(
        "SELECT wasm_run($1, $2, $3)",
        &[bytes.as_slice().into(), entry.into(), fuel.into()],
    )
    .expect("spi")
    .expect("non-null")
}

/// Run and return the SQLSTATE string of the error, if any.
fn run_err(wat_src: &str, entry: &str, fuel: i64) -> Option<String> {
    PgTryBuilder::new(|| {
        run(wat_src, entry, fuel);
        None
    })
    .catch_others(|e| match e {
        CaughtError::PostgresError(r) | CaughtError::ErrorReport(r) => {
            Some(crate::engine::sqlstate_string(r.sql_error_code() as i32))
        }
        CaughtError::RustPanic { .. } => Some("panic".to_string()),
    })
    .execute()
}

const SQL_GUEST: &str = r#"
(module
  (import "env" "sys_sql" (func $sql (param i32 i32) (result i64)))
  (memory (export "memory") 1)
  (data (i32.const 0) "@SQL@")
  (global $bump (mut i32) (i32.const 1024))
  (func (export "sys_alloc") (param i32) (result i32)
    (local i32)
    global.get $bump local.set 1
    global.get $bump local.get 0 i32.add global.set $bump
    local.get 1)
  (func (export "run") (result i64) (call $sql (i32.const 0) (i32.const @LEN@))))
"#;

fn sql_guest(sql: &str) -> String {
    SQL_GUEST.replace("@SQL@", sql).replace("@LEN@", &sql.len().to_string())
}

#[pg_test]
fn smoke_returns_constant() {
    let r = run(r#"(module (func (export "run") (result i64) i64.const 42))"#, "run", 1_000_000);
    assert_eq!(r.0["result"], 42);
    assert_eq!(r.0["sql_calls"], 0);
}

#[pg_test]
fn smoke_sql_round_trip() {
    let r = run(&sql_guest("SELECT 1 AS a"), "run", 1_000_000);
    // [{"a":"1"}] is 11 bytes, returned as (ptr << 32) | len
    let v = r.0["result"].as_i64().unwrap();
    assert_eq!(v & 0xffff_ffff, 11);
    assert_eq!(r.0["sql_calls"], 1);
}

#[pg_test]
fn smoke_fuel_exhaustion_is_54000() {
    let st = run_err(r#"(module (func (export "run") (loop $l (br $l))))"#, "run", 10_000);
    assert_eq!(st.as_deref(), Some("54000"));
}

#[pg_test]
fn smoke_reset_role_rejected() {
    let st = run_err(&sql_guest("RESET ROLE"), "run", 1_000_000);
    assert_eq!(st.as_deref(), Some("42501"));
}

#[pg_test]
fn smoke_runs_as_guest_role() {
    let r = run(&sql_guest("SELECT current_user::text AS u"), "run", 1_000_000);
    assert!(r.0["result"].as_i64().unwrap() > 0);
    // after the run we are back to ourselves
    let u = Spi::get_one::<String>("SELECT current_user::text").unwrap().unwrap();
    assert_ne!(u, "safeside_guest");
}
