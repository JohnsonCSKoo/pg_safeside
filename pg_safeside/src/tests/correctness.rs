//! Correctness tests: the benign contract of `wasm_run` and `sys_sql`.

use super::*;
use pgrx::prelude::*;

fn ok_run(wat: &[u8], entry: &str) -> Out {
    let o = run(wat, entry, FUEL);
    assert!(o.ok, "{entry}: {}", o.describe());
    o
}

#[pg_test]
fn c_entry_returns_i64() {
    setup();
    guest_role("tenant_a");
    let m = plain(guest!("ret_i64.wat"));
    assert_eq!(ok_run(&m, "run").result(), Some(42));
    assert_eq!(ok_run(&m, "run_neg").result(), Some(-1));
    assert_eq!(ok_run(&m, "run_big").result(), Some(9007199254740993));
}

#[pg_test]
fn c_entry_returns_i32() {
    setup();
    guest_role("tenant_a");
    assert_eq!(ok_run(&plain(guest!("ret_i32.wat")), "run").result(), Some(7));
}

#[pg_test]
fn c_entry_returns_nothing() {
    setup();
    guest_role("tenant_a");
    let o = ok_run(&plain(guest!("ret_none.wat")), "run");
    assert!(o.res.get("result").map(|v| v.is_null()).unwrap_or(false), "result must be JSON null: {}", o.res);
}

#[pg_test]
fn c_missing_entry_export() {
    setup();
    guest_role("tenant_a");
    let o = run(&plain(guest!("ret_i64.wat")), "does_not_exist", FUEL);
    assert!(expect_fail("missing entry", &o, &["38000"]).is_none(), "{}", o.describe());
}

#[pg_test]
fn c_wrong_entry_signature() {
    setup();
    guest_role("tenant_a");
    let m = plain(guest!("wrong_sig.wat"));
    let mut bad = vec![];
    for e in ["run_param", "run_f32", "run_two", "memory", "g"] {
        bad.extend(expect_fail(e, &run(&m, e, FUEL), &["38000"]));
    }
    assert_none(bad);
}

#[pg_test]
fn c_invalid_module_bytes() {
    setup();
    guest_role("tenant_a");
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", vec![]),
        ("text", b"not a wasm module".to_vec()),
        ("magic only", b"\0asm".to_vec()),
        ("header + garbage", b"\0asm\x01\0\0\0\xff\xff\xff\xff\xff".to_vec()),
        // compiles, but has no `run` export (instantiation-time failure: 38000)
        ("valid header, no entry", b"\0asm\x01\0\0\0".to_vec()),
        ("truncated", {
            let mut v = plain(guest!("ret_i64.wat"));
            v.truncate(v.len() - 3);
            v
        }),
    ];
    let mut bad = vec![];
    for (id, bytes) in &cases {
        let want: &[&str] = if id.starts_with("valid header") { &["38000"] } else { &["22023"] };
        bad.extend(expect_fail(id, &run(bytes, "run", FUEL), want));
        assert_alive();
    }
    assert_none(bad);
}

#[pg_test]
fn c_foreign_imports_refused() {
    setup();
    guest_role("tenant_a");
    let before = os_counts();
    let mut bad = vec![];
    for (id, wat) in [
        ("wasi fd_write", guest!("import_wasi.wat")),
        ("env.other", guest!("import_env_other.wat")),
        ("sys_sql wrong signature", guest!("import_badsig.wat")),
        ("imported memory", guest!("import_memory.wat")),
    ] {
        bad.extend(expect_fail(id, &run(&plain(wat), "run", FUEL), &["38000"]));
    }
    assert_eq!(os_counts(), before, "refused modules left rows");
    assert_none(bad);
}

#[pg_test]
fn c_blob_dedup_by_sha256() {
    setup();
    guest_role("tenant_a");
    let m = plain(guest!("ret_i64.wat"));
    ok_run(&m, "run");
    ok_run(&m, "run_neg");
    let h = format!("sha256({})", bytea_lit(&m));
    assert_eq!(q_i64(&format!("SELECT count(*) FROM os.blob WHERE hash = {h}")), 1, "one blob per distinct module");
    assert_eq!(q_i64(&format!("SELECT count(*) FROM os.process WHERE module_hash = {h}")), 2, "one process row per run");
    assert_eq!(q_i64(&format!("SELECT size FROM os.blob WHERE hash = {h}")), m.len() as i64);
    assert!(q_bool(&format!("SELECT bytes = {} FROM os.blob WHERE hash = {h}", bytea_lit(&m))));
}

#[pg_test]
fn c_result_jsonb_fields() {
    setup();
    guest_role("tenant_a");
    let o = ok_run(&plain(guest!("ret_i64.wat")), "run");
    for k in ["pid", "result", "fuel_used", "sql_calls", "elapsed_ms"] {
        assert!(o.res.get(k).is_some(), "missing field {k}: {}", o.res);
    }
    assert_eq!(o.res["sql_calls"], 0);
    let used = o.res["fuel_used"].as_i64().expect("fuel_used");
    assert!(used > 0 && used < FUEL, "fuel_used={used}");
    assert_eq!(o.res["pid"].as_i64(), Some(q_i64("SELECT max(pid) FROM os.process")));

    let o = run_sql("SELECT 1");
    assert!(o.ok);
    assert_eq!(o.res["sql_calls"], 1);
    assert_ne!(o.res["pid"], run_sql("SELECT 1").res["pid"], "pids must be unique per run");
}

#[pg_test]
fn c_sys_sql_select_json() {
    setup();
    guest_role("tenant_a");
    let rows = echo_rows(
        "SELECT 1::int AS i, NULL::text AS n, 'x'::text AS t, true AS b, 1.5::numeric AS d, \
         DATE '2020-01-02' AS dt, 'héllo' AS u, 'a\"b\\c' AS q, ''::text AS e",
    );
    assert_eq!(rows.len(), 1);
    let r = &rows[0];
    assert_eq!(r["i"], "1");
    assert!(r["n"].is_null(), "NULL must be JSON null: {r}");
    assert_eq!(r["t"], "x");
    assert_eq!(r["b"], "t");
    assert_eq!(r["d"], "1.5");
    assert_eq!(r["dt"], "2020-01-02");
    assert_eq!(r["u"], "héllo");
    assert_eq!(r["q"], "a\"b\\c");
    assert_eq!(r["e"], "");

    let rows = echo_rows("SELECT g, g * 2 AS dbl FROM generate_series(1, 3) g");
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[2]["g"], "3");
    assert_eq!(rows[2]["dbl"], "6");

    assert_eq!(echo_rows("SELECT 1 AS x WHERE false").len(), 0);
}

#[pg_test]
fn c_sys_sql_len_matches_json() {
    setup();
    guest_role("tenant_a");
    let sql = "SELECT 1 AS a, 'x' AS b";
    let o = run(&sql_guest(Kind::Len, sql.as_bytes()), "run", FUEL);
    assert!(o.ok, "{}", o.describe());
    let r = o.result().expect("result") as u64;
    let (ptr, len) = (r >> 32, r & 0xffff_ffff);
    assert!(ptr >= 20000, "pointer should come from sys_alloc allocator, got {ptr}");
    let (_, json) = echo(sql);
    assert_eq!(len as usize, json.expect("echo").to_string().len(), "len must equal the JSON byte length");
}

#[pg_test]
fn c_sys_sql_insert_returns_count() {
    setup();
    guest_role("tenant_a");
    let o = run_sql("INSERT INTO shared.docs SELECT g + 100, 'tenant_a', 'x' FROM generate_series(1, 3) g");
    assert!(o.ok && o.result() == Some(3), "{}", o.describe());
    assert_eq!(q_i64("SELECT count(*) FROM shared.docs WHERE id > 100"), 3);
    let o = run_sql("UPDATE shared.docs SET secret = 'y' WHERE id > 100");
    assert!(o.ok && o.result() == Some(3), "{}", o.describe());
    let o = run_sql("DELETE FROM shared.docs WHERE id > 100");
    assert!(o.ok && o.result() == Some(3), "{}", o.describe());
}

#[pg_test]
fn c_max_rows_truncates() {
    setup();
    guest_role("tenant_a");
    set_guc("max_rows", "5");
    let o = run_sql("SELECT g FROM generate_series(1, 100) g");
    assert!(o.ok && o.result() == Some(5), "{}", o.describe());
    let rows = echo_rows("SELECT g FROM generate_series(1, 100) g");
    assert_eq!(rows.len(), 5);
}

#[pg_test]
fn c_max_result_bytes_exceeded() {
    setup();
    guest_role("tenant_a");
    set_guc("max_result_bytes", "1024");
    let o = run(&sql_guest(Kind::Len, b"SELECT g, md5(g::text) FROM generate_series(1, 1000) g"), "run", FUEL);
    assert!(expect_fail("oversized result", &o, &["54000"]).is_none(), "{}", o.describe());
    let o = run(&sql_guest(Kind::Len, b"SELECT 1 AS a"), "run", FUEL);
    assert!(o.ok, "small result control: {}", o.describe());
}

#[pg_test]
fn c_entry_name_validation() {
    setup();
    guest_role("tenant_a");
    let m = plain(guest!("entry_names.wat"));
    assert_eq!(ok_run(&m, "run").result(), Some(1));
    let mut bad = vec![];
    for e in ["bad name", "a;b", "1abc", "ru-n", "ru'n", "run\n", "", "run; DROP TABLE x", &"a".repeat(65), "\u{fc}ber"] {
        bad.extend(expect_fail(&format!("entry {e:?}"), &run(&m, e, FUEL), &["22023"]));
        assert_alive();
    }
    assert_none(bad);
}

#[pg_test]
fn c_fuel_above_max_refused() {
    setup();
    guest_role("tenant_a");
    set_guc("max_fuel", "100000");
    let m = plain(guest!("ret_i64.wat"));
    assert!(run(&m, "run", 100_000).ok, "fuel == max_fuel must be accepted");
    let before = os_counts();
    let o = run(&m, "run", 100_001);
    assert!(expect_fail("fuel above max", &o, &["54000"]).is_none(), "{}", o.describe());
    let o = run(&m, "run", -5);
    assert!(expect_fail("negative fuel", &o, &["54000"]).is_none(), "{}", o.describe());
    assert_eq!(os_counts(), before);
}

#[pg_test]
fn c_module_above_max_bytes_refused() {
    setup();
    guest_role("tenant_a");
    set_guc("max_module_bytes", "2048");
    let m = plain(guest!("ret_i64.wat"));
    assert!(run(&m, "run", FUEL).ok);
    // append a custom section of 4000 bytes: id 0, size LEB(4002), name "p", payload
    let mut big = m.clone();
    big.extend_from_slice(&[0x00, 0xa2, 0x1f, 0x01, b'p']);
    big.extend(std::iter::repeat(0u8).take(4000));
    let before = os_counts();
    let o = run(&big, "run", FUEL);
    assert!(expect_fail("oversized module", &o, &["54000"]).is_none(), "{}", o.describe());
    assert_eq!(os_counts(), before);
}

#[pg_test]
fn c_execute_revoked_from_public() {
    setup();
    let m = plain(guest!("ret_i64.wat"));
    guest_role("tenant_a");
    assert_eq!(
        q_i64("SELECT count(*) FROM pg_proc p, aclexplode(p.proacl) a WHERE p.proname = 'wasm_run' AND a.grantee = 0"),
        0,
        "PUBLIC has EXECUTE on wasm_run"
    );
    assert!(q_bool("SELECT has_function_privilege('safeside_user', p.oid, 'EXECUTE') FROM pg_proc p WHERE p.proname = 'wasm_run'"));
    assert!(!q_bool(&format!("SELECT has_function_privilege('{R_NOBODY}', p.oid, 'EXECUTE') FROM pg_proc p WHERE p.proname = 'wasm_run'")));
    become_caller(Some(R_NOBODY));
    let o = run(&m, "run", FUEL);
    assert!(expect_fail("non-member", &o, &["42501"]).is_none(), "{}", o.describe());
    become_caller(Some(R_CALLER));
    assert!(run(&m, "run", FUEL).ok, "safeside_user member must be able to run");
    reset_caller();
}
