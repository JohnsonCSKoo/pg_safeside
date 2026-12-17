//! Role validation (A1) and sandbox enter/leave (A2).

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

/// A1: validate the configured guest role and return its oid.
pub fn validate_role(name: &str) -> Result<pg_sys::Oid, String> {
    let cname = CString::new(name).map_err(|_| "guest role name contains NUL".to_string())?;
    let oid = unsafe { pg_sys::get_role_oid(cname.as_ptr(), true) };
    if oid == pg_sys::InvalidOid {
        return Err(format!("guest role \"{name}\" does not exist"));
    }
    // search_path is pinned to pg_catalog by the caller; names are qualified anyway.
    let (bad, owns_db): (bool, bool) = Spi::connect(|c| {
        let q = "SELECT \
            EXISTS (SELECT 1 FROM pg_catalog.pg_roles r \
                    WHERE (r.rolsuper OR r.rolbypassrls OR pg_catalog.left(r.rolname, 3) OPERATOR(pg_catalog.=) 'pg_') \
                      AND pg_catalog.pg_has_role($1, r.oid, 'USAGE')), \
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
            "guest role \"{name}\" is or inherits a superuser, BYPASSRLS or pg_* role"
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
    /// Enter: nest GUC level, force GUCs, switch user with SRO, arm timers, flag IN_GUEST.
    pub fn enter(owner: pg_sys::Oid, cfg: &SandboxCfg) -> Sandbox {
        let nest = unsafe { pg_sys::NewGUCNestLevel() };
        force_guc("work_mem", &format!("{}kB", cfg.work_mem_kb));
        force_guc("temp_file_limit", &format!("{}kB", cfg.temp_file_limit_kb));
        force_guc("search_path", "\"$user\"");
        force_guc("statement_timeout", "0");
        force_guc("row_security", "on");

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
        Sandbox { saved_uid: uid, saved_sec: sec, nest, active: true }
    }

    fn drop_privileges_state(&mut self) {
        if self.active {
            IN_GUEST.store(false, Ordering::SeqCst);
            engine::disarm_timeouts();
            unsafe { pg_sys::SetUserIdAndSecContext(self.saved_uid, self.saved_sec) };
            self.active = false;
        }
    }

    /// Success path: exact restore of user id, security context and GUCs.
    pub fn leave_ok(mut self) {
        self.drop_privileges_state();
        unsafe { pg_sys::AtEOXact_GUC(true, self.nest) };
    }

    /// Failure path: no GUC work (transaction abort restores those), no SQL.
    pub fn leave_failed(mut self) {
        self.drop_privileges_state();
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        // Reached only on unwind; keep it free of Postgres calls beyond plain
        // state restoration (abort handles the rest).
        self.drop_privileges_state();
    }
}
