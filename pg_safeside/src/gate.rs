//! Statement gate (A5) and function denylist (A6).

use crate::engine::Fault;
use pgrx::pg_sys;
use pgrx::prelude::*;
use std::ffi::{c_void, CStr};
use std::sync::atomic::{AtomicBool, Ordering};

/// True while guest code is running (also the nested-call guard).
pub static IN_GUEST: AtomicBool = AtomicBool::new(false);

static mut PREV_HOOK: pg_sys::post_parse_analyze_hook_type = None;

/// Install the denylist hook (chained). Called once from `_PG_init`.
pub unsafe fn install_hook() {
    PREV_HOOK = pg_sys::post_parse_analyze_hook;
    pg_sys::post_parse_analyze_hook = Some(analyze_hook);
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

const EXACT: &[&str] = &[
    "set_config",
    "pg_notify",
    "pg_terminate_backend",
    "pg_cancel_backend",
    "pg_reload_conf",
    "pg_rotate_logfile",
    "pg_logical_emit_message",
    "pg_switch_wal",
    "pg_create_restore_point",
    "pg_stat_file",
    "pg_stat_statements_reset",
    "loread",
    "lowrite",
    "wasm_run",
];
const PREFIX: &[&str] = &[
    "pg_advisory",
    "pg_try_advisory",
    "lo_",
    "pg_read_file",
    "pg_read_binary_file",
    "pg_ls_",
    "pg_sleep",
    "pg_stat_reset",
];

fn denied_name(name: &str, in_catalog: bool) -> bool {
    // dblink lives in an extension schema; match it anywhere.
    if name.starts_with("dblink") {
        return true;
    }
    if !in_catalog && name != "wasm_run" {
        return false;
    }
    EXACT.contains(&name) || PREFIX.iter().any(|p| name.starts_with(p))
}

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
