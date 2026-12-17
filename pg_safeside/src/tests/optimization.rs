//! Tests for the revision-2 optimizations (ARCHITECTURE.md "Optimization (revision 2)"):
//! the per-backend compiled-module cache and the host bookkeeping paths. The cache counters are
//! per backend and other tests share the backend, so every test uses its own module constants
//! and compares counters before and after.

use super::*;
use crate::modcache;
use sha2::{Digest, Sha256};

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// `run` returns `n`; the constant makes the module (and so its hash) unique.
fn const_module(n: i64) -> Vec<u8> {
    wat::parse_str(format!("(module (func (export \"run\") (result i64) (i64.const {n})))"))
        .unwrap_or_else(|e| panic!("wat: {e}"))
}

/// A module with `funcs` small functions; `seed` makes it unique. Compiles to a few hundred KB.
fn big_module(seed: i64, funcs: usize) -> Vec<u8> {
    let mut s = String::from("(module\n");
    for i in 0..funcs {
        s.push_str(&format!(
            "(func (param i64) (result i64) (i64.mul (i64.add (local.get 0) (i64.const {})) (i64.const {})))\n",
            seed * 1_000_003 + i as i64,
            i + 3
        ));
    }
    s.push_str(&format!("(func (export \"run\") (result i64) (i64.const {seed})))"));
    wat::parse_str(&s).unwrap_or_else(|e| panic!("wat: {e}"))
}

fn ok_result(m: &[u8]) -> i64 {
    let o = run(m, "run", FUEL);
    assert!(o.ok, "{}", o.describe());
    o.result().unwrap_or(i64::MIN)
}

#[pg_test]
fn c_cache_second_run_is_a_hit() {
    setup();
    guest_role("tenant_a");
    set_guc("module_cache_mb", "64");
    let m = const_module(910_001);
    let h = digest(&m);
    assert!(!modcache::contains(&h));
    let (h0, m0) = modcache::stats();
    assert_eq!(ok_result(&m), 910_001);
    assert_eq!(modcache::stats(), (h0, m0 + 1), "first run must compile (miss)");
    assert!(modcache::contains(&h), "the compiled module must be cached after the first run");
    for _ in 0..3 {
        assert_eq!(ok_result(&m), 910_001);
    }
    assert_eq!(modcache::stats(), (h0 + 3, m0 + 1), "later runs must hit the cache");
    assert_alive();
}

#[pg_test]
fn c_cache_hit_is_faster_than_compile() {
    setup();
    guest_role("tenant_a");
    set_guc("module_cache_mb", "64");
    let m = big_module(910_002, 1500);
    let t = std::time::Instant::now();
    assert_eq!(ok_result(&m), 910_002);
    let first = t.elapsed();
    let t = std::time::Instant::now();
    assert_eq!(ok_result(&m), 910_002);
    let second = t.elapsed();
    log!("cache timing: first {first:?}, second {second:?}");
    assert!(second < first, "cached run ({second:?}) must be faster than the compiling run ({first:?})");
}

#[pg_test]
fn c_cache_distinct_hash_never_returns_other_module() {
    setup();
    guest_role("tenant_a");
    set_guc("module_cache_mb", "64");
    let a = const_module(910_011);
    let b = const_module(910_012); // differs from `a` in one byte
    assert_ne!(digest(&a), digest(&b));
    let (h0, m0) = modcache::stats();
    // interleave so a wrong lookup would show up as the other module's result
    for _ in 0..3 {
        assert_eq!(ok_result(&a), 910_011);
        assert_eq!(ok_result(&b), 910_012);
    }
    assert_eq!(modcache::stats(), (h0 + 4, m0 + 2), "one compile per distinct module, the rest are hits");
    assert!(modcache::contains(&digest(&a)) && modcache::contains(&digest(&b)));
    // a module that is only a prefix / extension of a cached one is a different key
    let mut longer = a.clone();
    longer.extend_from_slice(&[0, 2, 1, 0x78]); // custom section "x": valid, different bytes
    assert_ne!(digest(&a), digest(&longer));
    assert_eq!(ok_result(&longer), 910_011);
    assert!(modcache::contains(&digest(&longer)));
    // an invalid module is never cached and never served from the cache
    let mut broken = a.clone();
    broken.truncate(broken.len() - 1);
    let o = run(&broken, "run", FUEL);
    assert!(expect_fail("truncated module", &o, &["22023"]).is_none(), "{}", o.describe());
    assert!(!modcache::contains(&digest(&broken)));
}

#[pg_test]
fn c_cache_disabled_with_zero() {
    setup();
    guest_role("tenant_a");
    set_guc("module_cache_mb", "64");
    let m = const_module(910_021);
    assert_eq!(ok_result(&m), 910_021);
    assert!(modcache::contains(&digest(&m)));
    set_guc("module_cache_mb", "0");
    let (h0, m0) = modcache::stats();
    assert_eq!(ok_result(&m), 910_021);
    assert_eq!(ok_result(&m), 910_021);
    assert_eq!(modcache::stats(), (h0, m0 + 2), "module_cache_mb = 0 must compile every time");
    assert_eq!(modcache::usage(), (0, 0), "module_cache_mb = 0 must drop the cached modules");
    assert!(!modcache::contains(&digest(&m)));
}

#[pg_test]
fn c_cache_is_bounded_lru() {
    setup();
    guest_role("tenant_a");
    set_guc("module_cache_mb", "1");
    let mods: Vec<Vec<u8>> = (0..12).map(|i| big_module(910_100 + i, 1200)).collect();
    for (i, m) in mods.iter().enumerate() {
        assert_eq!(ok_result(m), 910_100 + i as i64);
        let (n, bytes) = modcache::usage();
        assert!(bytes <= 1 << 20, "cache holds {bytes} bytes ({n} entries) with a 1 MB budget");
    }
    let (n, bytes) = modcache::usage();
    log!("lru: {n} entries, {bytes} bytes estimated after 12 modules");
    assert!(n < 12, "a 1 MB budget cannot hold 12 modules of this size");
    assert!(modcache::contains(&digest(&mods[11])), "the most recent module must be cached");
    assert!(!modcache::contains(&digest(&mods[0])), "the least recently used module must be evicted");
    // an evicted module still runs (recompiled)
    assert_eq!(ok_result(&mods[0]), 910_100);
    // lowering the budget to 0 empties the cache
    set_guc("module_cache_mb", "0");
    assert_eq!(ok_result(&mods[0]), 910_100);
    assert_eq!(modcache::usage(), (0, 0));
}

/// O1 red team: the caps pre-pass runs on every call. A module compiled and cached under the
/// default caps must be refused after the caps are lowered below what it needs.
#[pg_test]
fn rt_cache_respects_lowered_caps() {
    setup();
    guest_role("tenant_a");
    set_guc("module_cache_mb", "64");
    let body = "(drop (i32.const 1))".repeat(200); // about 600 bytes of code
    let src = format!(
        "(module\n\
         (func $a (param i64) (result i64) (local.get 0))\n\
         (func $b (param i64) (result i64) (local.get 0))\n\
         (func (export \"run\") (result i64) (local i32 i32 i32 i32 i32) {body} (i64.const 910031)))"
    );
    let m = wat::parse_str(&src).unwrap_or_else(|e| panic!("wat: {e}"));
    let h = digest(&m);

    // control: runs and is cached
    assert_eq!(ok_result(&m), 910_031);
    assert!(modcache::contains(&h));
    assert_eq!(ok_result(&m), 910_031);

    let mut bad = vec![];
    for (guc, low, normal) in [
        ("max_function_body_bytes", "100", "131072"),
        ("max_functions", "2", "10000"),
        ("max_function_locals", "2", "10000"),
    ] {
        let before = modcache::stats();
        set_guc(guc, low);
        let o = run(&m, "run", FUEL);
        bad.extend(expect_fail(&format!("{guc}={low} after caching"), &o, &["54000"]));
        if modcache::stats() != before {
            bad.push(format!("{guc}: a refused run must not reach the cache lookup"));
        }
        set_guc(guc, normal);
        // back to the normal cap: runs again, from the cache
        let o = run(&m, "run", FUEL);
        if !o.ok || o.result() != Some(910_031) {
            bad.push(format!("{guc}: control after restoring the cap failed: {}", o.describe()));
        }
        assert_alive();
    }
    // the same module is also refused when the module-size cap drops below its length
    set_guc("max_module_bytes", &(m.len() - 1).to_string());
    let o = run(&m, "run", FUEL);
    bad.extend(expect_fail("max_module_bytes lowered after caching", &o, &["54000"]));
    assert_none(bad);
}

// ---------------------------------------------------------------------------------------------
// O3: host bookkeeping through kept plans
// ---------------------------------------------------------------------------------------------

#[pg_test]
fn c_host_rows_written_once_per_module_and_once_per_run() {
    setup();
    guest_role("tenant_a");
    let m = const_module(910_041);
    let hex = bytea_lit(&digest(&m));
    let (p0, a0, b0) = os_counts();
    assert_eq!(ok_result(&m), 910_041);
    assert_eq!(ok_result(&m), 910_041);
    assert_eq!(ok_result(&m), 910_041);
    let (p1, a1, b1) = os_counts();
    assert_eq!((p1 - p0, a1 - a0, b1 - b0), (3, 3, 1), "3 process rows, 3 audit rows, 1 blob row");
    // the process row carries the same hash, role, entry and invoker as before
    assert_eq!(
        q_i64(&format!(
            "SELECT count(*) FROM os.process WHERE module_hash = {hex} AND owner_role = 'tenant_a' \
             AND entry = 'run' AND fuel_budget = {FUEL} AND invoker = current_user"
        )),
        3
    );
    assert_eq!(
        q_i64(&format!(
            "SELECT count(*) FROM os.audit a JOIN os.process p USING (pid) WHERE a.module_hash = {hex} \
             AND a.status = 'ok' AND a.owner_role = p.owner_role AND a.invoker = p.invoker AND a.finished_at >= a.started_at"
        )),
        3
    );
    assert_eq!(q_i64(&format!("SELECT size FROM os.blob WHERE hash = {hex}")), m.len() as i64);
}

#[pg_test]
fn c_host_statements_survive_invalidation_and_hostile_search_path() {
    setup();
    guest_role("tenant_a");
    let m = const_module(910_051);
    assert_eq!(ok_result(&m), 910_051);
    // relcache / plan invalidation of every table the kept plans use
    exec("ALTER TABLE os.audit ADD COLUMN o3_probe int");
    exec("ALTER TABLE os.process ADD COLUMN o3_probe int");
    exec("ALTER TABLE os.blob ADD COLUMN o3_probe int");
    assert_eq!(ok_result(&m), 910_051);
    // a search_path with a decoy schema holding look-alike tables must not matter
    exec("CREATE SCHEMA o3_decoy");
    exec("CREATE TABLE o3_decoy.blob (hash bytea, bytes bytea, size int)");
    exec("CREATE TABLE o3_decoy.process (pid bigint)");
    exec("CREATE TABLE o3_decoy.audit (id int)");
    set_local("search_path", "o3_decoy, pg_temp, public");
    let (_, a0, _) = os_counts();
    assert_eq!(ok_result(&m), 910_051);
    set_local("search_path", "public");
    assert_eq!(q_i64("SELECT count(*) FROM o3_decoy.blob") + q_i64("SELECT count(*) FROM o3_decoy.audit"), 0);
    assert_eq!(os_counts().1, a0 + 1);
}

// ---------------------------------------------------------------------------------------------
// O4: denylist resolution by catalog lookups instead of a pg_proc scan through SPI
// ---------------------------------------------------------------------------------------------

/// The resolution the extension used before O4: scan `pg_proc` through SPI, filter with
/// `denied_name`.
fn old_scan_denylist() -> Vec<u32> {
    let mut v: Vec<u32> = Spi::connect(|c| {
        let t = c.select(
            "SELECT p.oid, p.proname::pg_catalog.text, p.pronamespace \
             FROM pg_catalog.pg_proc p \
             WHERE p.pronamespace OPERATOR(pg_catalog.=) 'pg_catalog'::pg_catalog.regnamespace \
                OR p.proname OPERATOR(pg_catalog.~~) 'dblink%' \
                OR p.proname OPERATOR(pg_catalog.=) 'pg_stat_statements_reset' \
                OR p.proname OPERATOR(pg_catalog.=) 'wasm_run'",
            None,
            &[],
        )?;
        let mut v = vec![];
        for row in t {
            let oid = row.get::<pg_sys::Oid>(1)?;
            let name = row.get::<String>(2)?;
            let ns = row.get::<pg_sys::Oid>(3)?;
            if let (Some(oid), Some(name), Some(ns)) = (oid, name, ns) {
                if crate::gate::denied_name(&name, ns == pg_sys::Oid::from(pg_sys::PG_CATALOG_NAMESPACE)) {
                    v.push(oid.to_u32());
                }
            }
        }
        Ok::<_, pgrx::spi::Error>(v)
    })
    .expect("old denylist scan");
    v.sort_unstable();
    v.dedup();
    v
}

fn oid_of(regproc: &str) -> u32 {
    q_i64(&format!("SELECT '{regproc}'::regprocedure::oid::bigint")) as u32
}

#[pg_test]
fn c_denylist_lookup_matches_old_scan() {
    setup();
    guest_role("tenant_a");
    exec("CREATE SCHEMA o4_decoy");
    exec(
        r#"
CREATE FUNCTION o4_decoy.dblink_probe() RETURNS int LANGUAGE sql AS 'SELECT 1';
CREATE FUNCTION o4_decoy.dblink() RETURNS int LANGUAGE sql AS 'SELECT 1';
CREATE FUNCTION o4_decoy.dblink_exec(text) RETURNS int LANGUAGE sql AS 'SELECT 1';
CREATE FUNCTION o4_decoy.pg_stat_statements_reset() RETURNS int LANGUAGE sql AS 'SELECT 1';
CREATE FUNCTION o4_decoy.wasm_run(int) RETURNS int LANGUAGE sql AS 'SELECT 1';
-- outside pg_catalog these names are not on the list
CREATE FUNCTION o4_decoy.lo_probe() RETURNS int LANGUAGE sql AS 'SELECT 1';
CREATE FUNCTION o4_decoy.pg_advisory_probe() RETURNS int LANGUAGE sql AS 'SELECT 1';
CREATE FUNCTION o4_decoy.set_config(int) RETURNS int LANGUAGE sql AS 'SELECT 1';
CREATE FUNCTION o4_decoy.dblin() RETURNS int LANGUAGE sql AS 'SELECT 1';
"#,
    );
    let new = crate::gate::resolve_for_test();
    let old = old_scan_denylist();
    assert!(old.len() > 40, "the old scan found only {} functions", old.len());
    assert_eq!(new, old, "catalog lookups and the old scan must resolve the same OIDs");

    for f in [
        "pg_catalog.set_config(text,text,boolean)",
        "pg_catalog.current_setting(text)",
        "pg_catalog.current_setting(text,boolean)",
        "pg_catalog.pg_advisory_lock(bigint)",
        "pg_catalog.pg_try_advisory_lock(bigint)",
        "pg_catalog.lo_import(text)",
        "pg_catalog.loread(integer,integer)",
        "pg_catalog.pg_read_file(text)",
        "pg_catalog.pg_ls_dir(text)",
        "pg_catalog.pg_sleep(double precision)",
        "pg_catalog.pg_notify(text,text)",
        "o4_decoy.dblink_probe()",
        "o4_decoy.dblink()",
        "o4_decoy.dblink_exec(text)",
        "o4_decoy.pg_stat_statements_reset()",
        "o4_decoy.wasm_run(integer)",
        "public.wasm_run(bytea,text,bigint)",
    ] {
        // `public.wasm_run` lives in whichever schema the extension is installed in
        let sig = if f.starts_with("public.") {
            let schema = q_str(
                "SELECT n.nspname::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace \
                 WHERE p.proname = 'wasm_run' AND p.pronargs = 3",
            );
            f.replacen("public", &ident(&schema), 1)
        } else {
            f.to_string()
        };
        assert!(new.binary_search(&oid_of(&sig)).is_ok(), "{sig} must be on the denylist");
    }
    for f in ["o4_decoy.lo_probe()", "o4_decoy.pg_advisory_probe()", "o4_decoy.set_config(integer)", "o4_decoy.dblin()"] {
        assert!(new.binary_search(&oid_of(f)).is_err(), "{f} is outside pg_catalog and must not be on the list");
    }

    // the backend's live list follows the catalog: the syscache callback marks it dirty, the next
    // run re-resolves it
    let m = const_module(910_061);
    assert_eq!(ok_result(&m), 910_061);
    let live = crate::gate::denylist_snapshot();
    assert_eq!(live, new, "the live denylist must match a fresh resolution after a catalog change");
    // and the guest is still refused for the decoy and for the real functions
    let o = run_sql("SELECT o4_decoy.dblink_probe() AS x");
    assert!(expect_fail("decoy dblink", &o, &["42501"]).is_none(), "{}", o.describe());
    let o = run_sql("SELECT pg_catalog.set_config('app.x', '1', false) AS x");
    assert!(expect_fail("set_config", &o, &["42501"]).is_none(), "{}", o.describe());
}
