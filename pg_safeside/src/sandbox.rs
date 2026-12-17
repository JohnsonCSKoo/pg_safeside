//! Role validation (A1, A15) and sandbox enter/leave (A2, A10).

use crate::engine;
use crate::gate::IN_GUEST;
use pgrx::pg_sys;
use pgrx::prelude::*;
use std::ffi::CString;
use std::sync::atomic::Ordering;

/// Set a GUC at the current nest level (GUC_ACTION_SAVE), as if by a function's SET clause.
pub fn force_guc(name: &str, value: &str) {
    let n = CString::new(name).unwrap();
    let v = CString::new(value).unwrap();
    unsafe {
        pg_sys::set_config_option(
            n.as_ptr(),
            v.as_ptr(),
            pg_sys::GucContext::PGC_SUSET,
            pg_sys::GucSource::PGC_S_SESSION,
            pg_sys::GucAction::GUC_ACTION_SAVE,
            true,
            pg_sys::ERROR as i32,
            false,
        );
    }
}

/// Run host work (catalog reads, the audit inserts) under its own GUC nest level with
/// `search_path = pg_catalog`, and roll every GUC change back afterwards (A10). Host SPI must
/// not run under GUC values chosen by the caller or by the guest.
pub fn host_scope<R>(f: impl FnOnce() -> R) -> R {
    debug_assert!(!IN_GUEST.load(Ordering::SeqCst), "host SPI while the guest is active");
    // H10: after a caught guest SQL error the run must end in ERROR; no host SPI may follow.
    debug_assert!(
        !crate::syscall::PG_ERROR_CAUGHT.load(Ordering::SeqCst),
        "host SPI after a caught guest SQL error"
    );
    let nest = unsafe { pg_sys::NewGUCNestLevel() };
    force_guc("search_path", "pg_catalog");
    let r = f();
    unsafe { pg_sys::AtEOXact_GUC(false, nest) };
    r
}

/// A1/A15: validate the configured guest role and return its oid.
///
/// The guest role must not be, and must not be a member of (by `is_member_of_role`, i.e. even
/// through INHERIT FALSE / SET-only grants, which can still `SET ROLE`), any role that is
/// superuser, BYPASSRLS, REPLICATION or named `pg_*`.
pub fn validate_role(name: &str) -> Result<pg_sys::Oid, String> {
    let cname = CString::new(name).map_err(|_| "guest role name contains NUL".to_string())?;
    let oid = unsafe { pg_sys::get_role_oid(cname.as_ptr(), true) };
    if oid == pg_sys::InvalidOid {
        return Err(format!("guest role \"{name}\" does not exist"));
    }
    // Must run inside `host_scope` (search_path = pg_catalog); names are qualified anyway.
    let (bad, owns_db): (bool, bool) = Spi::connect(|c| {
        let q = "SELECT \
            EXISTS (SELECT 1 FROM pg_catalog.pg_roles r \
                    WHERE (r.rolsuper OR r.rolbypassrls OR r.rolreplication \
                           OR pg_catalog.left(r.rolname, 3) OPERATOR(pg_catalog.=) 'pg_') \
                      AND pg_catalog.pg_has_role($1, r.oid, 'MEMBER')), \
            EXISTS (SELECT 1 FROM pg_catalog.pg_database d \
                    WHERE d.oid OPERATOR(pg_catalog.=) (SELECT oid FROM pg_catalog.pg_database \
                                                        WHERE datname OPERATOR(pg_catalog.=) pg_catalog.current_database()) \
                      AND d.datdba OPERATOR(pg_catalog.=) $1)";
        let t = c.select(q, Some(1), &[oid.into()])?;
        let row = t.first();
        Ok::<_, spi::Error>((
            row.get::<bool>(1)?.unwrap_or(true),
            row.get::<bool>(2)?.unwrap_or(true),
        ))
    })
    .map_err(|e| format!("role validation failed: {e}"))?;
    if bad {
        return Err(format!(
            "guest role \"{name}\" is or is a member of a superuser, BYPASSRLS, REPLICATION or pg_* role"
        ));
    }
    if owns_db {
        return Err(format!("guest role \"{name}\" owns the current database"));
    }
    let caller = unsafe { pg_sys::GetUserId() };
    if !unsafe { pg_sys::superuser_arg(caller) } && !unsafe { pg_sys::has_privs_of_role(caller, oid) }
    {
        return Err(format!(
            "caller does not have the privileges of guest role \"{name}\""
        ));
    }
    Ok(oid)
}

pub struct Sandbox {
    saved_uid: pg_sys::Oid,
    saved_sec: i32,
    nest: i32,
    active: bool,
}

pub struct SandboxCfg {
    pub work_mem_kb: i32,
    pub temp_file_limit_kb: i32,
    pub max_runtime_ms: i32,
}

impl Sandbox {
    /// Enter: re-validate the role (A15, closes the window between the first validation and
    /// use), nest GUC level, force GUCs, switch user with SRO, arm timers, flag IN_GUEST.
    pub fn enter(role: &str, owner: pg_sys::Oid, cfg: &SandboxCfg) -> Result<Sandbox, String> {
        let again = host_scope(|| validate_role(role))?;
        if again != owner {
            return Err(format!("guest role \"{role}\" changed while the run was being set up"));
        }

        // Invalidate every cached plan so that anything the caller warmed earlier in this
        // transaction (plpgsql keeps the ExprState of a "simple expression" for the whole
        // transaction) is re-planned and re-initialised inside the sandbox, where the analyze
        // walk and the OAT_FUNCTION_EXECUTE hook see its functions. Costs the caller a re-plan
        // of its cached statements after each run.
        unsafe { pg_sys::ResetPlanCache() };

        let nest = unsafe { pg_sys::NewGUCNestLevel() };
        force_guc("work_mem", &format!("{}kB", cfg.work_mem_kb));
        force_guc("hash_mem_multiplier", "1");
        // maintenance_work_mem has a 1MB floor
        force_guc("maintenance_work_mem", &format!("{}kB", cfg.work_mem_kb.max(1024)));
        force_guc("logical_decoding_work_mem", &format!("{}kB", cfg.work_mem_kb.max(64)));
        force_guc("temp_file_limit", &format!("{}kB", cfg.temp_file_limit_kb));
        force_guc("search_path", "\"$user\"");
        force_guc("statement_timeout", "0");
        force_guc("row_security", "on");
        // A caller running with session_replication_role = replica would otherwise let the
        // guest's writes skip triggers and foreign keys.
        force_guc("session_replication_role", "origin");
        // Parallel workers are separate processes: IN_GUEST, the denylist hooks and RLIMIT_AS do not
        // follow the guest into them (review 2, finding 2). Today SPI with read_only=false never
        // plans parallel, but do not rely on that.
        force_guc("max_parallel_workers_per_gather", "0");
        force_guc("max_parallel_maintenance_workers", "0");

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
        engine::arm_timeouts(cfg.max_runtime_ms);
        IN_GUEST.store(true, Ordering::SeqCst);
        Ok(Sandbox { saved_uid: uid, saved_sec: sec, nest, active: true })
    }

    fn drop_privileges_state(&mut self) {
        if self.active {
            IN_GUEST.store(false, Ordering::SeqCst);
            engine::disarm_timeouts();
            crate::memlimit::restore();
            unsafe { pg_sys::SetUserIdAndSecContext(self.saved_uid, self.saved_sec) };
            self.active = false;
        }
    }

    /// Leave on every path that returns to `wasm_run` (success or failure): restore the user id
    /// and security context, then discard every GUC change made during the run, including the
    /// ones made indirectly (the `pg_settings` rule, function SET clauses): `AtEOXact_GUC(false,
    /// ..)` rolls back instead of merging into the outer level (A10, H1). Must happen before any
    /// host SPI.
    pub fn leave(mut self) {
        self.drop_privileges_state();
        unsafe { pg_sys::AtEOXact_GUC(false, self.nest) };
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        // Reached only on unwind; keep it free of Postgres calls beyond plain
        // state restoration (abort handles the rest).
        self.drop_privileges_state();
    }
}
