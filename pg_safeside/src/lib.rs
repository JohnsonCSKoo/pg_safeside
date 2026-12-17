//! pg_safeside: run untrusted WebAssembly inside Postgres with the authority of
//! one low-privilege role. See docs/ARCHITECTURE.md (the binding spec).

use pgrx::guc::{GucContext, GucFlags, GucRegistry, GucSetting};
use pgrx::pg_sys;
use pgrx::prelude::*;
use pgrx::JsonB;
use sha2::{Digest, Sha256};
use std::ffi::{CStr, CString};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

mod engine;
mod gate;
mod memlimit;
mod modcache;
mod sandbox;
mod syscall;

::pgrx::pg_module_magic!(name, version);

/// The extension name. Everything else (GUC prefix, message prefixes) derives from it.
pub const EXT_NAME: &str = env!("CARGO_PKG_NAME");

// ---------------------------------------------------------------------------
// GUCs (all SUSET)
// ---------------------------------------------------------------------------

macro_rules! guc_name {
    ($n:literal) => {
        // concat! of the crate name and the setting name, as a C string
        match CStr::from_bytes_with_nul(concat!(env!("CARGO_PKG_NAME"), ".", $n, "\0").as_bytes())
        {
            Ok(s) => s,
            Err(_) => panic!("bad GUC name"),
        }
    };
}

static GUEST_ROLE: GucSetting<Option<CString>> =
    GucSetting::<Option<CString>>::new(Some(c"safeside_guest"));
static MAX_FUEL: GucSetting<f64> = GucSetting::<f64>::new(1e10);
static MAX_MODULE_BYTES: GucSetting<i32> = GucSetting::<i32>::new(1024 * 1024);
static MAX_FUNCTIONS: GucSetting<i32> = GucSetting::<i32>::new(10_000);
static MAX_FUNCTION_BODY_BYTES: GucSetting<i32> = GucSetting::<i32>::new(128 * 1024);
static MAX_FUNCTION_LOCALS: GucSetting<i32> = GucSetting::<i32>::new(10_000);
static MAX_SQL_MEMORY_MB: GucSetting<i32> = GucSetting::<i32>::new(256);
static MAX_RUNTIME_MS: GucSetting<i32> = GucSetting::<i32>::new(5000);
static MAX_MEMORY_MB: GucSetting<i32> = GucSetting::<i32>::new(64);
static MAX_SQL_BYTES: GucSetting<i32> = GucSetting::<i32>::new(65536);
static MAX_SQL_CALLS: GucSetting<i32> = GucSetting::<i32>::new(1000);
static MAX_ROWS: GucSetting<i32> = GucSetting::<i32>::new(10000);
static MAX_RESULT_BYTES: GucSetting<i32> = GucSetting::<i32>::new(1024 * 1024);
static GUEST_WORK_MEM: GucSetting<i32> = GucSetting::<i32>::new(4096);
static GUEST_TEMP_FILE_LIMIT: GucSetting<i32> = GucSetting::<i32>::new(65536);
static MODULE_CACHE_MB: GucSetting<i32> = GucSetting::<i32>::new(64);

fn define_guc_int(
    name: &'static CStr,
    desc: &'static CStr,
    setting: &'static GucSetting<i32>,
    min: i32,
    max: i32,
    flags: GucFlags,
) {
    GucRegistry::define_int_guc(name, desc, desc, setting, min, max, GucContext::Suset, flags);
}

fn define_gucs() {
    GucRegistry::define_string_guc(
        guc_name!("guest_role"),
        c"Fixed low-privilege role guest SQL runs as",
        c"Fixed low-privilege role guest SQL runs as",
        &GUEST_ROLE,
        GucContext::Suset,
        GucFlags::default(),
    );
    GucRegistry::define_float_guc(
        guc_name!("max_fuel"),
        c"Maximum fuel a single run may request",
        c"Maximum fuel a single run may request",
        &MAX_FUEL,
        0.0,
        1e15,
        GucContext::Suset,
        GucFlags::default(),
    );
    define_guc_int(
        guc_name!("max_module_bytes"),
        c"Maximum module size in bytes",
        &MAX_MODULE_BYTES,
        1,
        i32::MAX,
        GucFlags::default(),
    );
    define_guc_int(
        guc_name!("max_functions"),
        c"Maximum number of functions in a module (checked before compiling)",
        &MAX_FUNCTIONS,
        1,
        1_000_000,
        GucFlags::default(),
    );
    define_guc_int(
        guc_name!("max_function_body_bytes"),
        c"Maximum size of one function body in bytes (checked before compiling)",
        &MAX_FUNCTION_BODY_BYTES,
        1,
        i32::MAX,
        GucFlags::default(),
    );
    define_guc_int(
        guc_name!("max_function_locals"),
        c"Maximum number of locals in one function (checked before compiling)",
        &MAX_FUNCTION_LOCALS,
        0,
        1_000_000,
        GucFlags::default(),
    );
    define_guc_int(
        guc_name!("max_sql_memory_mb"),
        c"Address space one guest statement may add while SPI runs it, in MB (0 disables)",
        &MAX_SQL_MEMORY_MB,
        0,
        1_048_576,
        GucFlags::default(),
    );
    define_guc_int(
        guc_name!("max_runtime_ms"),
        c"Wall-clock limit for one run",
        &MAX_RUNTIME_MS,
        1,
        i32::MAX,
        GucFlags::UNIT_MS,
    );
    define_guc_int(
        guc_name!("max_memory_mb"),
        c"Guest linear memory limit in MB",
        &MAX_MEMORY_MB,
        1,
        4096,
        GucFlags::default(),
    );
    define_guc_int(
        guc_name!("max_sql_bytes"),
        c"Maximum size of one guest SQL statement",
        &MAX_SQL_BYTES,
        1,
        i32::MAX,
        GucFlags::default(),
    );
    define_guc_int(
        guc_name!("max_sql_calls"),
        c"Maximum sys_sql calls per run",
        &MAX_SQL_CALLS,
        0,
        i32::MAX,
        GucFlags::default(),
    );
    define_guc_int(
        guc_name!("max_rows"),
        c"Maximum rows one guest statement may return",
        &MAX_ROWS,
        0,
        i32::MAX - 1,
        GucFlags::default(),
    );
    define_guc_int(
        guc_name!("max_result_bytes"),
        c"Maximum JSON result size of one guest statement",
        &MAX_RESULT_BYTES,
        1,
        i32::MAX,
        GucFlags::default(),
    );
    define_guc_int(
        guc_name!("guest_work_mem"),
        c"work_mem forced while guest code runs",
        &GUEST_WORK_MEM,
        64,
        i32::MAX,
        GucFlags::UNIT_KB,
    );
    define_guc_int(
        guc_name!("guest_temp_file_limit"),
        c"temp_file_limit forced while guest code runs",
        &GUEST_TEMP_FILE_LIMIT,
        0,
        i32::MAX,
        GucFlags::UNIT_KB,
    );
    define_guc_int(
        guc_name!("module_cache_mb"),
        c"Per-backend cache of compiled modules, in MB (0 disables it)",
        &MODULE_CACHE_MB,
        0,
        4096,
        GucFlags::default(),
    );
}

/// Backstop for A14: whatever happens to the transaction, the address-space limit is back to
/// normal once it ends. Allocation-free and free of Postgres calls.
unsafe extern "C-unwind" fn xact_callback(_event: pg_sys::XactEvent::Type, _arg: *mut std::ffi::c_void) {
    memlimit::restore();
}

unsafe extern "C-unwind" fn subxact_callback(
    event: pg_sys::SubXactEvent::Type,
    my: pg_sys::SubTransactionId,
    _parent: pg_sys::SubTransactionId,
    _arg: *mut std::ffi::c_void,
) {
    // Subtransactions are numbered in increasing order within a transaction. Starting or ending
    // a subtransaction opened inside the guest statement (a plpgsql EXCEPTION block) must not
    // lift the limit; only aborting the subtransaction the limit was lowered in, or an
    // enclosing one, means the guest statement is gone (review 2, H13).
    if event == pg_sys::SubXactEvent::SUBXACT_EVENT_ABORT_SUB && my <= memlimit::lowered_at() {
        memlimit::restore();
    }
}

#[pg_guard]
pub extern "C-unwind" fn _PG_init() {
    define_gucs();
    unsafe {
        gate::PRELOADED.store(pg_sys::process_shared_preload_libraries_in_progress, Ordering::SeqCst);
        pg_sys::MarkGUCPrefixReserved(concat!(env!("CARGO_PKG_NAME"), "\0").as_ptr().cast());
        gate::install_hook();
        pg_sys::RegisterXactCallback(Some(xact_callback), std::ptr::null_mut());
        pg_sys::RegisterSubXactCallback(Some(subxact_callback), std::ptr::null_mut());
    }
}


// ---------------------------------------------------------------------------
// Schema and roles
// ---------------------------------------------------------------------------

extension_sql!(
    r#"
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'safeside_user') THEN
        CREATE ROLE safeside_user NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'safeside_guest') THEN
        CREATE ROLE safeside_guest NOLOGIN;
    END IF;
END
$$;
-- callers must hold the privileges of the guest role (A1: no privilege gain)
GRANT safeside_guest TO safeside_user;

CREATE SCHEMA os;

CREATE TABLE os.blob (
    hash       bytea PRIMARY KEY,
    bytes      bytea NOT NULL,
    size       int NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE os.process (
    pid         bigserial PRIMARY KEY,
    owner_role  name NOT NULL,
    module_hash bytea NOT NULL REFERENCES os.blob (hash),
    fuel_budget bigint NOT NULL,
    entry       text NOT NULL,
    invoker     name NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE os.audit (
    id          bigserial PRIMARY KEY,
    pid         bigint,
    owner_role  name,
    invoker     name,
    module_hash bytea,
    entry       text,
    fuel_budget bigint,
    fuel_used   bigint,
    sql_calls   int,
    status      text,
    detail      text,
    started_at  timestamptz,
    finished_at timestamptz
);

REVOKE ALL ON SCHEMA os FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA os FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA os FROM PUBLIC;
"#,
    name = "bootstrap_schema",
    bootstrap
);

extension_sql!(
    r#"
REVOKE EXECUTE ON FUNCTION wasm_run(bytea, text, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION wasm_run(bytea, text, bigint) TO safeside_user;
"#,
    name = "grants",
    requires = [wasm_run]
);

// ---------------------------------------------------------------------------
// wasm_run
// ---------------------------------------------------------------------------

fn raise(code: PgSqlErrorCode, msg: String) -> ! {
    pgrx::pg_sys::panic::ErrorReport::new(code, msg, "wasm_run").report(pgrx::pg_sys::elog::PgLogLevel::ERROR);
    unreachable!()
}

fn is_ident(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

fn role_name(oid: pg_sys::Oid) -> String {
    unsafe { CStr::from_ptr(pg_sys::GetUserNameFromId(oid, false)).to_string_lossy().into_owned() }
}

/// Run `f` as the extension owner (host writes) with the security-restricted-operation bit set,
/// restoring the previous user id afterwards. Must be called inside `sandbox::host_scope` so the
/// statements run under a pinned `search_path` and are immune to GUCs chosen by the caller or the
/// guest (A10).
fn as_extension_owner<R>(f: impl FnOnce() -> R) -> R {
    let owner: pg_sys::Oid = Spi::get_one_with_args::<pg_sys::Oid>(
        "SELECT extowner FROM pg_catalog.pg_extension WHERE extname OPERATOR(pg_catalog.=) $1",
        &[EXT_NAME.into()],
    )
    .ok()
    .flatten()
    .unwrap_or_else(|| raise(PgSqlErrorCode::ERRCODE_INTERNAL_ERROR, format!("{EXT_NAME}: extension owner not found")));
    let mut uid = pg_sys::InvalidOid;
    let mut sec: i32 = 0;
    unsafe {
        pg_sys::GetUserIdAndSecContext(&mut uid, &mut sec);
        pg_sys::SetUserIdAndSecContext(
            owner,
            sec | pg_sys::SECURITY_LOCAL_USERID_CHANGE as i32
                | pg_sys::SECURITY_RESTRICTED_OPERATION as i32,
        );
    }
    let r = f();
    unsafe { pg_sys::SetUserIdAndSecContext(uid, sec) };
    r
}

#[pg_extern]
fn wasm_run(module: &[u8], entry: &str, fuel: i64) -> JsonB {
    if gate::IN_GUEST.load(Ordering::SeqCst) {
        raise(
            PgSqlErrorCode::ERRCODE_INSUFFICIENT_PRIVILEGE,
            format!("{EXT_NAME}: denied: nested wasm_run is not permitted"),
        );
    }
    // A11: the execution-time denylist hooks only see functions whose FmgrInfo was built after
    // this library loaded. Without shared_preload_libraries that cannot be guaranteed.
    if !gate::PRELOADED.load(Ordering::SeqCst) {
        raise(
            PgSqlErrorCode::ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE,
            format!("{EXT_NAME}: the library must be loaded through shared_preload_libraries; wasm_run refuses to run"),
        );
    }
    syscall::PG_ERROR_CAUGHT.store(false, Ordering::SeqCst);
    engine::ensure_timeouts();

    // --- input caps (3), A12 complexity caps: nothing below touches Postgres state ---
    if fuel < 0 || fuel as f64 > MAX_FUEL.get() {
        raise(
            PgSqlErrorCode::ERRCODE_PROGRAM_LIMIT_EXCEEDED,
            format!("{EXT_NAME}: fuel must be between 0 and {}", MAX_FUEL.get()),
        );
    }
    if module.len() > MAX_MODULE_BYTES.get() as usize {
        raise(
            PgSqlErrorCode::ERRCODE_PROGRAM_LIMIT_EXCEEDED,
            format!("{EXT_NAME}: module exceeds {}.max_module_bytes", EXT_NAME),
        );
    }
    if !is_ident(entry) {
        raise(
            PgSqlErrorCode::ERRCODE_INVALID_PARAMETER_VALUE,
            format!("{EXT_NAME}: invalid entry point name"),
        );
    }
    let caps = engine::Caps {
        max_functions: MAX_FUNCTIONS.get() as u32,
        max_body_bytes: MAX_FUNCTION_BODY_BYTES.get() as u32,
        max_locals: MAX_FUNCTION_LOCALS.get() as u32,
    };
    match engine::precheck(module, &caps) {
        Ok(()) => {}
        Err(engine::Precheck::Limit(m)) => raise(
            PgSqlErrorCode::ERRCODE_PROGRAM_LIMIT_EXCEEDED,
            format!("{EXT_NAME}: module too complex: {m}"),
        ),
        Err(engine::Precheck::Invalid(m)) => raise(
            PgSqlErrorCode::ERRCODE_INVALID_PARAMETER_VALUE,
            format!("{EXT_NAME}: invalid module: {m}"),
        ),
    }

    // --- host reads: denylist OIDs (A11) and role (A1/A15), under a pinned search_path ---
    let role_str = GUEST_ROLE
        .get()
        .map(|c| c.to_string_lossy().into_owned())
        .unwrap_or_default();
    let owner = match sandbox::host_scope(|| {
        gate::refresh_denylist();
        sandbox::validate_role(&role_str)
    }) {
        Ok(o) => o,
        Err(m) => raise(
            PgSqlErrorCode::ERRCODE_INSUFFICIENT_PRIVILEGE,
            format!("{EXT_NAME}: {m}"),
        ),
    };
    let invoker = role_name(unsafe { pg_sys::GetUserId() });

    // --- compile (host only; no guest code; not interruptible, bounded by the A12 caps) ---
    // O1: the caps pre-pass above ran on this call's bytes, so a cached module cannot bypass caps
    // lowered after it was cached. Only the compiled artifact is reused; the Store and Instance
    // are fresh on every run (O2).
    let hash_arr: [u8; 32] = Sha256::digest(module).into();
    let compiled = match modcache::get_or_compile(&hash_arr, module, MODULE_CACHE_MB.get()) {
        Ok(m) => m,
        Err(m) => raise(
            PgSqlErrorCode::ERRCODE_INVALID_PARAMETER_VALUE,
            format!("{EXT_NAME}: invalid module: {m}"),
        ),
    };
    let hash: Vec<u8> = hash_arr.to_vec();

    // --- host writes as extension owner (4), in their own GUC nest level (A10) ---
    let pid: i64 = sandbox::host_scope(|| {
        as_extension_owner(|| {
            Spi::run_with_args(
                "INSERT INTO os.blob (hash, bytes, size) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
                &[hash.as_slice().into(), module.into(), (module.len() as i32).into()],
            )
            .unwrap_or_else(|e| raise(PgSqlErrorCode::ERRCODE_INTERNAL_ERROR, format!("{EXT_NAME}: {e}")));
            Spi::connect_mut(|c| {
                let t = c.update(
                    "INSERT INTO os.process (owner_role, module_hash, fuel_budget, entry, invoker) \
                     VALUES ($1::pg_catalog.name, $2, $3, $4, $5::pg_catalog.name) RETURNING pid",
                    None,
                    &[
                        role_str.as_str().into(),
                        hash.as_slice().into(),
                        fuel.into(),
                        entry.into(),
                        invoker.as_str().into(),
                    ],
                )?;
                Ok::<_, spi::Error>(t.first().get_one::<i64>()?.unwrap_or(0))
            })
            .unwrap_or_else(|e| raise(PgSqlErrorCode::ERRCODE_INTERNAL_ERROR, format!("{EXT_NAME}: {e}")))
        })
    });

    // --- sandbox ---
    let max_runtime = MAX_RUNTIME_MS.get();
    let started = Instant::now();
    let deadline = started + Duration::from_millis(max_runtime as u64);
    let cfg = engine::RunCfg {
        max_memory_bytes: (MAX_MEMORY_MB.get() as usize) << 20,
        max_sql_bytes: MAX_SQL_BYTES.get() as u32,
        max_sql_calls: MAX_SQL_CALLS.get() as u32,
        max_rows: MAX_ROWS.get() as u32,
        max_result_bytes: MAX_RESULT_BYTES.get() as usize,
        max_sql_memory_bytes: (MAX_SQL_MEMORY_MB.get() as u64) << 20,
    };
    // `enter` re-validates the role immediately before switching (A15).
    let sb = match sandbox::Sandbox::enter(
        &role_str,
        owner,
        &sandbox::SandboxCfg {
            work_mem_kb: GUEST_WORK_MEM.get(),
            temp_file_limit_kb: GUEST_TEMP_FILE_LIMIT.get(),
            max_runtime_ms: max_runtime,
        },
    ) {
        Ok(sb) => sb,
        Err(m) => raise(PgSqlErrorCode::ERRCODE_INSUFFICIENT_PRIVILEGE, format!("{EXT_NAME}: {m}")),
    };
    let res = engine::execute(&compiled, entry, fuel as u64, &cfg, deadline);

    // Leave first: timers disarmed, user id restored, every GUC change of the run rolled back.
    // After this point Postgres work (the audit insert) runs in a clean state (A10).
    sb.leave();
    // H9: read the deadline flag after disarming, whatever fault the run ended with, and clear
    // only the cancel our own DEADLINE handler raised.
    let hit = engine::finish_deadline();
    let res = match res {
        Ok(_) if hit => Err(engine::Fault::Deadline),
        other => other,
    };

    match res {
        Ok(outcome) => {
            // H10: a caught guest SQL error always ends the run in an ERROR (the trap cannot be
            // handled by the guest), so a success with a caught error is an internal bug. Refuse
            // to touch Postgres further rather than run host SPI after a caught error.
            if syscall::PG_ERROR_CAUGHT.load(Ordering::SeqCst) {
                raise(
                    PgSqlErrorCode::ERRCODE_INTERNAL_ERROR,
                    format!("{EXT_NAME}: internal error: run succeeded after a caught SQL error"),
                );
            }
            let elapsed = started.elapsed();
            let elapsed_ms = elapsed.as_millis() as i64;
            let secs = elapsed.as_secs_f64();
            sandbox::host_scope(|| {
                as_extension_owner(|| {
                    Spi::run_with_args(
                        "INSERT INTO os.audit (pid, owner_role, invoker, module_hash, entry, fuel_budget, \
                         fuel_used, sql_calls, status, detail, started_at, finished_at) \
                         VALUES ($1, $2::pg_catalog.name, $3::pg_catalog.name, $4, $5, $6, $7, $8, 'ok', NULL, \
                         pg_catalog.clock_timestamp() OPERATOR(pg_catalog.-) pg_catalog.make_interval(secs => $9), \
                         pg_catalog.clock_timestamp())",
                        &[
                            pid.into(),
                            role_str.as_str().into(),
                            invoker.as_str().into(),
                            hash.as_slice().into(),
                            entry.into(),
                            fuel.into(),
                            (outcome.fuel_used as i64).into(),
                            (outcome.sql_calls as i32).into(),
                            secs.into(),
                        ],
                    )
                    .unwrap_or_else(|e| raise(PgSqlErrorCode::ERRCODE_INTERNAL_ERROR, format!("{EXT_NAME}: {e}")));
                })
            });
            JsonB(serde_json::json!({
                "pid": pid,
                "result": outcome.result,
                "fuel_used": outcome.fuel_used,
                "sql_calls": outcome.sql_calls,
                "elapsed_ms": elapsed_ms,
            }))
        }
        // No host SPI on this path (H10): only a LOG line and the ERROR; abort rolls the rest back.
        Err(fault) => fail(fault, pid, &role_str, &hash),
    }
}

/// LOG the failure and raise the mapped ERROR (A3: everything else rolls back).
fn fail(fault: engine::Fault, pid: i64, role: &str, hash: &[u8]) -> ! {
    let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
    log!("{EXT_NAME}: run failed pid={pid} role={role} module={hex} status={}", fault.status());
    if matches!(fault, engine::Fault::Cancel) {
        // Let Postgres report the real reason (user cancel, shutdown, ...).
        pgrx::check_for_interrupts();
    }
    raise(fault.sqlstate(), fault.message())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(any(test, feature = "pg_test"))]
mod tests;

// pgrx rejects #[pg_schema] on a file module, so the #[pg_test] wrappers are created
// in the default schema and moved to `tests` (created by the pgrx test framework) here.
#[cfg(any(test, feature = "pg_test"))]
extension_sql!(
    r#"
DO $$
DECLARE r record;
BEGIN
    FOR r IN
        SELECT p.oid::pg_catalog.regprocedure AS sig
        FROM pg_catalog.pg_proc p
        JOIN pg_catalog.pg_depend d ON d.objid = p.oid AND d.deptype = 'e'
        JOIN pg_catalog.pg_extension e ON e.oid = d.refobjid AND e.extname = 'pg_safeside'
        WHERE p.prosrc LIKE '%\_wrapper' AND p.proname <> 'wasm_run'
    LOOP
        EXECUTE pg_catalog.format('ALTER FUNCTION %s SET SCHEMA tests', r.sig);
    END LOOP;
END
$$;
"#,
    name = "tests_schema",
    finalize
);

/// Required by `cargo pgrx test`.
#[cfg(test)]
pub mod pg_test {
    pub fn setup(_options: Vec<&str>) {}

    #[must_use]
    pub fn postgresql_conf_options() -> Vec<&'static str> {
        // A11: wasm_run refuses to run unless the library was loaded by the postmaster.
        vec![concat!("shared_preload_libraries = '", env!("CARGO_PKG_NAME"), "'")]
    }
}
