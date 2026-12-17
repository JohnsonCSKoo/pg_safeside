//! Statement gate (A5) and function denylist (A6, A11).
//!
//! The denylist is enforced in three places:
//! * at parse-analysis time (`post_parse_analyze_hook`), as an early and clearer error for
//!   the statements the guest submits;
//! * at execution-initialisation time (`object_access_hook`, `OAT_FUNCTION_EXECUTE`), for every
//!   function the executor is about to evaluate, wherever the call came from (views, rules,
//!   column defaults, inlined SQL functions, cached plans, nested SPI), builtin functions
//!   included;
//! * at call time (`needs_fmgr_hook` / `fmgr_hook`, A11), for non-builtin functions. `fmgr_info`
//!   never consults these hooks for builtins, which is why the object-access hook exists.
//!
//! The last two are the security boundary; the first is only a clearer early error.

use crate::engine::Fault;
use pgrx::pg_sys;
use pgrx::prelude::*;
use std::ffi::{c_void, CStr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

/// True while guest code is running (also the nested-call guard).
pub static IN_GUEST: AtomicBool = AtomicBool::new(false);

/// True when the library was loaded through `shared_preload_libraries` (set in `_PG_init`).
/// `needs_fmgr_hook` is only consulted when an `FmgrInfo` is built, so a library loaded lazily
/// into a backend that already holds cached `FmgrInfo`s (cached plans, plpgsql) would miss them.
pub static PRELOADED: AtomicBool = AtomicBool::new(false);

static mut PREV_HOOK: pg_sys::post_parse_analyze_hook_type = None;
static mut PREV_NEEDS_FMGR: pg_sys::needs_fmgr_hook_type = None;
static mut PREV_FMGR: pg_sys::fmgr_hook_type = None;
static mut PREV_OBJECT_ACCESS: pg_sys::object_access_hook_type = None;

/// Install the hooks (chained). Called once from `_PG_init`.
pub unsafe fn install_hook() {
    PREV_HOOK = pg_sys::post_parse_analyze_hook;
    pg_sys::post_parse_analyze_hook = Some(analyze_hook);
    PREV_NEEDS_FMGR = pg_sys::needs_fmgr_hook;
    pg_sys::needs_fmgr_hook = Some(needs_fmgr_hook);
    PREV_FMGR = pg_sys::fmgr_hook;
    pg_sys::fmgr_hook = Some(fmgr_hook);
    PREV_OBJECT_ACCESS = pg_sys::object_access_hook;
    pg_sys::object_access_hook = Some(object_access);
    // pg_proc changed: re-resolve the denylist OIDs at the next wasm_run (outside the guest).
    pg_sys::CacheRegisterSyscacheCallback(
        pg_sys::SysCacheIdentifier::PROCOID as i32,
        Some(proc_inval),
        pg_sys::Datum::from(0usize),
    );
}

// ---------------------------------------------------------------------------
// Parse gate
// ---------------------------------------------------------------------------

unsafe fn select_has_into(s: *mut pg_sys::SelectStmt) -> bool {
    if s.is_null() {
        return false;
    }
    !(*s).intoClause.is_null() || select_has_into((*s).larg) || select_has_into((*s).rarg)
}

/// Exactly one statement; SELECT (no INTO) / INSERT / UPDATE / DELETE / MERGE.
/// Raises a Postgres syntax error for unparsable input (caught by the caller).
pub unsafe fn parse_gate(sql: &CStr) -> Result<(), Fault> {
    let list = pg_sys::pg_parse_query(sql.as_ptr());
    let n = if list.is_null() { 0 } else { (*list).length };
    if n != 1 {
        return Err(Fault::Denied(format!(
            "exactly one statement is required (got {})",
            n
        )));
    }
    let raw = (*(*list).elements).ptr_value as *mut pg_sys::RawStmt;
    let node = (*raw).stmt;
    if node.is_null() {
        return Err(Fault::Denied("empty statement".into()));
    }
    let ok = if is_a(node, pg_sys::NodeTag::T_SelectStmt) {
        !select_has_into(node as *mut pg_sys::SelectStmt)
    } else {
        is_a(node, pg_sys::NodeTag::T_InsertStmt)
            || is_a(node, pg_sys::NodeTag::T_UpdateStmt)
            || is_a(node, pg_sys::NodeTag::T_DeleteStmt)
            || is_a(node, pg_sys::NodeTag::T_MergeStmt)
    };
    if ok {
        Ok(())
    } else {
        Err(Fault::Denied("statement type is not permitted".into()))
    }
}

// ---------------------------------------------------------------------------
// Function denylist
// ---------------------------------------------------------------------------

/// Exact `pg_catalog` function names.
const EXACT: &[&str] = &[
    "set_config",
    // Reads the caller's session GUCs, including custom ones such as `app.jwt_secret` (H8).
    "current_setting",
    // Source of the `pg_settings` view; its UPDATE rule reaches `set_config` (H1).
    "pg_show_all_settings",
    "pg_notify",
    "pg_terminate_backend",
    "pg_cancel_backend",
    "pg_reload_conf",
    "pg_rotate_logfile",
    "pg_logical_emit_message",
    "pg_switch_wal",
    "pg_create_restore_point",
    "pg_stat_file",
    "loread",
    "lowrite",
    // The caller's session objects and statement text: prepared statements, open cursors, LISTEN
    // channels and the top-level query (H16, same class as H8).
    "pg_prepared_statement",
    "pg_cursor",
    "pg_listening_channels",
    "current_query",
    // Fetch from any open portal by name with the plan checked as the caller: reads rows of the
    // caller's cursors the guest has no privilege on (H17).
    "cursor_to_xml",
    "cursor_to_xmlschema",
    // The backend PRNG state is not transactional: a guest seed makes the caller's later
    // random() predictable (H18).
    "setseed",
    // Whether the caller's transaction has written anything yet (H18).
    "pg_current_xact_id_if_assigned",
    "txid_current_if_assigned",
];

/// `pg_catalog` function name prefixes.
const PREFIX: &[&str] = &[
    "pg_advisory",
    "pg_try_advisory",
    "lo_",
    "pg_read_file",
    "pg_read_binary_file",
    "pg_ls_",
    "pg_sleep",
    "pg_stat_reset",
    // replication slots and origins survive a failed run (H5, H6)
    "pg_logical_slot_",
    "pg_replication_origin",
    "pg_replication_slot",
    "pg_create_physical_replication_slot",
    "pg_create_logical_replication_slot",
    "pg_drop_replication_slot",
    "pg_copy_physical_replication_slot",
    "pg_copy_logical_replication_slot",
    "pg_get_replication_slots",
    // Counters of what the caller did earlier in this transaction, on any table (H18).
    "pg_stat_get_xact_",
];

/// Names matched in any schema: functions of extensions that are installed outside
/// `pg_catalog` (`dblink*` and `pg_stat_statements_reset` when they exist) and this
/// extension's own entry point.
fn denied_anywhere(name: &str) -> bool {
    name.starts_with("dblink") || name == "pg_stat_statements_reset" || name == "wasm_run"
}

pub(crate) fn denied_name(name: &str, in_catalog: bool) -> bool {
    if denied_anywhere(name) {
        return true;
    }
    in_catalog && (EXACT.contains(&name) || PREFIX.iter().any(|p| name.starts_with(p)))
}

// ---------------------------------------------------------------------------
// Execution-time enforcement (A11)
// ---------------------------------------------------------------------------

/// Sorted OIDs of denylisted functions in this backend. Resolved by `refresh_denylist`
/// (outside the guest); read by the fmgr hooks.
static DENY_OIDS: Mutex<Vec<u32>> = Mutex::new(Vec::new());
/// Set when pg_proc may have changed (syscache callback) and at startup.
static DENY_DIRTY: AtomicBool = AtomicBool::new(true);

unsafe extern "C-unwind" fn proc_inval(_arg: pg_sys::Datum, _cacheid: i32, _hashvalue: u32) {
    // Only an atomic store: this runs inside invalidation processing.
    DENY_DIRTY.store(true, Ordering::SeqCst);
}

fn is_denied_oid(oid: pg_sys::Oid) -> bool {
    let guard = match DENY_OIDS.try_lock() {
        Ok(g) => g,
        Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
        // Cannot happen on the single backend thread; fail closed.
        Err(std::sync::TryLockError::WouldBlock) => return true,
    };
    guard.binary_search(&oid.to_u32()).is_ok()
}

/// Names looked up exactly (syscache list lookups): the `EXACT` entries plus the names matched in
/// any schema that are not prefixes.
fn exact_needles() -> impl Iterator<Item = &'static str> {
    EXACT.iter().copied().chain(["pg_stat_statements_reset", "wasm_run"])
}

/// Prefixes looked up as an index range (`proname >= prefix`, stop at the first name that no
/// longer starts with it): the `PREFIX` entries plus `dblink`.
fn prefix_needles() -> impl Iterator<Item = &'static str> {
    PREFIX.iter().copied().chain(["dblink"])
}

unsafe fn proc_form(tup: pg_sys::HeapTuple) -> *const pg_sys::FormData_pg_proc {
    // GETSTRUCT: the fixed-size part of the tuple data starts at t_hoff
    let hdr = (*tup).t_data;
    (hdr as *const u8).add((*hdr).t_hoff as usize) as *const pg_sys::FormData_pg_proc
}

unsafe fn proc_name(form: *const pg_sys::FormData_pg_proc) -> String {
    CStr::from_ptr((*form).proname.data.as_ptr()).to_string_lossy().into_owned()
}

/// Catalog lookups for the denylist (O4): no SQL, no row-by-row scan of `pg_proc`.
/// * exact names: `SearchSysCacheList1(PROCNAMEARGSNSP, name)` returns every overload in every
///   schema; each is filtered through `denied_name` with its real namespace, as before;
/// * prefixes: one range scan of the `(proname, proargtypes, pronamespace)` index per prefix.
///
/// The result is the set the old `SELECT ... FROM pg_proc WHERE pronamespace = 'pg_catalog' OR
/// proname LIKE 'dblink%' OR ...` produced after `denied_name` filtering (a test compares the two).
unsafe fn resolve_denylist() -> Vec<u32> {
    let catalog = pg_sys::Oid::from(pg_sys::PG_CATALOG_NAMESPACE);
    let mut v: Vec<u32> = Vec::new();

    for needle in exact_needles() {
        let c = std::ffi::CString::new(needle).unwrap_or_default();
        let list = pg_sys::SearchSysCacheList(
            pg_sys::SysCacheIdentifier::PROCNAMEARGSNSP as i32,
            1,
            pg_sys::Datum::from(c.as_ptr() as usize),
            pg_sys::Datum::from(0usize),
            pg_sys::Datum::from(0usize),
        );
        let n = (*list).n_members as usize;
        for i in 0..n {
            let ct = *(*list).members.as_slice(n).get_unchecked(i);
            let form = proc_form(&mut (*ct).tuple as pg_sys::HeapTuple);
            if denied_name(&proc_name(form), (*form).pronamespace == catalog) {
                v.push((*form).oid.to_u32());
            }
        }
        pg_sys::ReleaseCatCacheList(list);
    }

    let rel = pg_sys::table_open(pg_sys::ProcedureRelationId, pg_sys::AccessShareLock as i32);
    for prefix in prefix_needles() {
        let c = std::ffi::CString::new(prefix).unwrap_or_default();
        let mut key: pg_sys::ScanKeyData = std::mem::zeroed();
        pg_sys::ScanKeyInit(
            &mut key,
            pg_sys::Anum_pg_proc_proname as pg_sys::AttrNumber,
            pg_sys::BTGreaterEqualStrategyNumber as pg_sys::StrategyNumber,
            pg_sys::RegProcedure::from(pg_sys::F_NAMEGE),
            pg_sys::Datum::from(c.as_ptr() as usize),
        );
        let scan = pg_sys::systable_beginscan(
            rel,
            pg_sys::Oid::from(pg_sys::ProcedureNameArgsNspIndexId),
            true,
            std::ptr::null_mut(),
            1,
            &mut key,
        );
        // Index order is only guaranteed for an index scan; with `IgnoreSystemIndexes` (or a
        // reindex in progress) the scan is a filtered heap scan and must be read to the end.
        let ordered = !(*scan).irel.is_null();
        loop {
            let tup = pg_sys::systable_getnext(scan);
            if tup.is_null() {
                break;
            }
            let form = proc_form(tup);
            let name = proc_name(form);
            if !name.starts_with(prefix) {
                if ordered {
                    break;
                }
                continue;
            }
            if denied_name(&name, (*form).pronamespace == catalog) {
                v.push((*form).oid.to_u32());
            }
        }
        pg_sys::systable_endscan(scan);
    }
    pg_sys::table_close(rel, pg_sys::AccessShareLock as i32);
    v.sort_unstable();
    v.dedup();
    v
}

/// Resolve the denylisted function OIDs, once per backend and again after pg_proc changes.
/// Must run outside the guest, as the caller, with a pinned `search_path` (all names are
/// qualified anyway). Names that do not exist are skipped.
pub fn refresh_denylist() {
    if !DENY_DIRTY.swap(false, Ordering::SeqCst) {
        return;
    }
    // The flag is cleared before the lookup: an invalidation that arrives during it sets it
    // again and forces another refresh at the next call. If anything raises an ERROR the flag is
    // set again so the next call retries.
    struct Redirty(bool);
    impl Drop for Redirty {
        fn drop(&mut self) {
            if self.0 {
                DENY_DIRTY.store(true, Ordering::SeqCst);
            }
        }
    }
    let mut guard = Redirty(true);
    let v = unsafe { resolve_denylist() };
    guard.0 = false;
    let mut g = DENY_OIDS.lock().unwrap_or_else(|p| p.into_inner());
    *g = v;
}

/// The currently resolved denylist (sorted), for the tests.
#[cfg(any(test, feature = "pg_test"))]
pub fn denylist_snapshot() -> Vec<u32> {
    DENY_OIDS.lock().unwrap_or_else(|p| p.into_inner()).clone()
}

/// Resolve now, bypassing the dirty flag, for the tests.
#[cfg(any(test, feature = "pg_test"))]
pub fn resolve_for_test() -> Vec<u32> {
    unsafe { resolve_denylist() }
}

#[pg_guard]
unsafe extern "C-unwind" fn needs_fmgr_hook(fn_oid: pg_sys::Oid) -> bool {
    if is_denied_oid(fn_oid) {
        return true;
    }
    match PREV_NEEDS_FMGR {
        Some(prev) => prev(fn_oid),
        None => false,
    }
}

#[pg_guard]
unsafe extern "C-unwind" fn fmgr_hook(
    event: pg_sys::FmgrHookEventType::Type,
    flinfo: *mut pg_sys::FmgrInfo,
    arg: *mut pg_sys::Datum,
) {
    if event == pg_sys::FmgrHookEventType::FHET_START
        && IN_GUEST.load(Ordering::SeqCst)
        && !flinfo.is_null()
        && is_denied_oid((*flinfo).fn_oid)
    {
        deny_function((*flinfo).fn_oid);
    }
    if let Some(prev) = PREV_FMGR {
        prev(event, flinfo, arg);
    }
}

/// Raise 42501 for a denylisted function.
unsafe fn deny_function(oid: pg_sys::Oid) -> ! {
    let p = pg_sys::get_func_name(oid);
    let name = if p.is_null() {
        format!("oid {}", oid.to_u32())
    } else {
        CStr::from_ptr(p).to_string_lossy().into_owned()
    };
    ereport!(
        ERROR,
        PgSqlErrorCode::ERRCODE_INSUFFICIENT_PRIVILEGE,
        format!("{}: denied: function {name} is not permitted", crate::EXT_NAME)
    );
}

/// `OAT_FUNCTION_EXECUTE`: the executor reports every function it is about to evaluate
/// (`ExecInitFunc`, aggregates, set-returning functions, window functions, ...), for builtin
/// functions too.
///
/// This is needed on top of `fmgr_hook` because `fmgr_info()` takes a fast path for builtin
/// functions (everything in `fmgr_builtins[]`, which includes `set_config`, `current_setting`,
/// `pg_advisory_lock`, `pg_notify` and the replication-slot functions) *before* it consults
/// `needs_fmgr_hook`, so the fmgr hook never sees them. See "Implementation notes (revision 1)".
#[pg_guard]
unsafe extern "C-unwind" fn object_access(
    access: pg_sys::ObjectAccessType::Type,
    class_id: pg_sys::Oid,
    object_id: pg_sys::Oid,
    sub_id: i32,
    arg: *mut c_void,
) {
    if access == pg_sys::ObjectAccessType::OAT_FUNCTION_EXECUTE
        && IN_GUEST.load(Ordering::SeqCst)
        && is_denied_oid(object_id)
    {
        deny_function(object_id);
    }
    if let Some(prev) = PREV_OBJECT_ACCESS {
        prev(access, class_id, object_id, sub_id, arg);
    }
}

// ---------------------------------------------------------------------------
// Analyze-time walk (early, clearer error; not a security boundary)
// ---------------------------------------------------------------------------

struct WalkCtx {
    hit: Option<String>,
}

unsafe extern "C-unwind" fn func_checker(funcid: pg_sys::Oid, ctx: *mut c_void) -> bool {
    let ctx = &mut *(ctx as *mut WalkCtx);
    let name_ptr = pg_sys::get_func_name(funcid);
    if name_ptr.is_null() {
        return false;
    }
    let name = CStr::from_ptr(name_ptr).to_string_lossy().into_owned();
    let in_catalog = pg_sys::get_func_namespace(funcid) == pg_sys::Oid::from(pg_sys::PG_CATALOG_NAMESPACE);
    if denied_name(&name, in_catalog) {
        ctx.hit = Some(name);
        return true;
    }
    false
}

unsafe extern "C-unwind" fn walker(node: *mut pg_sys::Node, ctx: *mut c_void) -> bool {
    if node.is_null() {
        return false;
    }
    if is_a(node, pg_sys::NodeTag::T_Query) {
        return pg_sys::query_tree_walker_impl(node as *mut pg_sys::Query, Some(walker), ctx, 0);
    }
    if is_a(node, pg_sys::NodeTag::T_Aggref) {
        let agg = node as *mut pg_sys::Aggref;
        if func_checker((*agg).aggfnoid, ctx) {
            return true;
        }
    }
    if pg_sys::check_functions_in_node(node, Some(func_checker), ctx) {
        return true;
    }
    pg_sys::expression_tree_walker_impl(node, Some(walker), ctx)
}

#[pg_guard]
unsafe extern "C-unwind" fn analyze_hook(
    pstate: *mut pg_sys::ParseState,
    query: *mut pg_sys::Query,
    jstate: *mut pg_sys::JumbleState,
) {
    if IN_GUEST.load(Ordering::SeqCst) {
        check_query(query);
    }
    if let Some(prev) = PREV_HOOK {
        prev(pstate, query, jstate);
    }
}

unsafe fn check_query(query: *mut pg_sys::Query) {
    if !(*query).utilityStmt.is_null() {
        ereport!(
            ERROR,
            PgSqlErrorCode::ERRCODE_INSUFFICIENT_PRIVILEGE,
            format!("{}: denied: utility statements are not permitted", crate::EXT_NAME)
        );
    }
    let mut ctx = WalkCtx { hit: None };
    let found =
        pg_sys::query_tree_walker_impl(query, Some(walker), &mut ctx as *mut _ as *mut c_void, 0);
    if found {
        let name = ctx.hit.unwrap_or_else(|| "?".to_string());
        ereport!(
            ERROR,
            PgSqlErrorCode::ERRCODE_INSUFFICIENT_PRIVILEGE,
            format!("{}: denied: function {name} is not permitted", crate::EXT_NAME)
        );
    }
}

#[inline]
unsafe fn is_a(node: *mut pg_sys::Node, tag: pg_sys::NodeTag) -> bool {
    !node.is_null() && (*node).type_ == tag
}
