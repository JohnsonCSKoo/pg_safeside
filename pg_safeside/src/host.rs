//! Host bookkeeping (optimization O3, ARCHITECTURE.md "Optimization (revision 2)").
//!
//! The statements the host itself runs on every `wasm_run` (role validation, blob + process
//! insert, audit insert) are prepared once per backend with `SPI_prepare` + `SPI_keepplan` and
//! executed with parameters. They run under exactly the same rules as before: inside
//! `sandbox::host_scope` (own GUC nest level, `search_path = pg_catalog`) and, for the writes,
//! as the extension owner with `SECURITY_RESTRICTED_OPERATION`.
//!
//! Invalidation needs no code of our own: a kept plan is a plan-cache entry, so a relcache or
//! syscache invalidation (including the `ResetPlanCache()` at every sandbox entry) marks it
//! stale and the next execution re-analyzes and re-plans it, resolving every name again and
//! honouring the current `search_path` and role. Nothing is reused unchecked. If preparing
//! fails, nothing is stored and the next call prepares again.
//!
//! The extension-owner lookup is one prepared statement, done once per run (it ran twice before).

use crate::{raise, EXT_NAME};
use pgrx::pg_sys;
use pgrx::prelude::*;
use pgrx::spi::{OwnedPreparedStatement, SpiClient};
use std::cell::Cell;
use std::thread::LocalKey;

type Slot = Cell<Option<&'static OwnedPreparedStatement>>;

thread_local! {
    static ROLE_CHECK: Slot = const { Cell::new(None) };
    static BLOB_PROCESS: Slot = const { Cell::new(None) };
    static AUDIT: Slot = const { Cell::new(None) };
    static OWNER: Slot = const { Cell::new(None) };
}

const OWNER_SQL: &str =
    "SELECT extowner FROM pg_catalog.pg_extension WHERE extname OPERATOR(pg_catalog.=) $1";

const ROLE_CHECK_SQL: &str = "SELECT \
    EXISTS (SELECT 1 FROM pg_catalog.pg_roles r \
            WHERE (r.rolsuper OR r.rolbypassrls OR r.rolreplication \
                   OR pg_catalog.left(r.rolname, 3) OPERATOR(pg_catalog.=) 'pg_') \
              AND pg_catalog.pg_has_role($1, r.oid, 'MEMBER')), \
    EXISTS (SELECT 1 FROM pg_catalog.pg_database d \
            WHERE d.oid OPERATOR(pg_catalog.=) (SELECT oid FROM pg_catalog.pg_database \
                                                WHERE datname OPERATOR(pg_catalog.=) pg_catalog.current_database()) \
              AND d.datdba OPERATOR(pg_catalog.=) $1)";

/// Blob upsert and process row in one statement. The FK from `os.process` to `os.blob` is
/// checked at the end of the statement, after the CTE's insert is visible.
const BLOB_PROCESS_SQL: &str = "WITH b AS (\
        INSERT INTO os.blob (hash, bytes, size) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING) \
    INSERT INTO os.process (owner_role, module_hash, fuel_budget, entry, invoker) \
    VALUES ($4::pg_catalog.name, $1, $5, $6, $7::pg_catalog.name) RETURNING pid";

const AUDIT_SQL: &str = "INSERT INTO os.audit (pid, owner_role, invoker, module_hash, entry, fuel_budget, \
     fuel_used, sql_calls, status, detail, started_at, finished_at) \
     VALUES ($1, $2::pg_catalog.name, $3::pg_catalog.name, $4, $5, $6, $7, $8, 'ok', NULL, \
     pg_catalog.clock_timestamp() OPERATOR(pg_catalog.-) pg_catalog.make_interval(secs => $9), \
     pg_catalog.clock_timestamp())";

fn oid(b: PgBuiltInOids) -> PgOid {
    PgOid::BuiltIn(b)
}

/// The kept plan in `slot`, prepared on first use. Plans are leaked on purpose: they live as long
/// as the backend, and freeing them from a thread-local destructor at exit buys nothing.
fn kept(
    slot: &'static LocalKey<Slot>,
    client: &SpiClient<'_>,
    sql: &str,
    args: &[PgOid],
    mutating: bool,
) -> Result<&'static OwnedPreparedStatement, spi::Error> {
    if let Some(p) = slot.with(|c| c.get()) {
        return Ok(p);
    }
    let stmt = if mutating { client.prepare_mut(sql, args)? } else { client.prepare(sql, args)? };
    let p: &'static OwnedPreparedStatement = Box::leak(Box::new(stmt.keep()));
    slot.with(|c| c.set(Some(p)));
    Ok(p)
}

/// A1/A15: `(is or is a member of a privileged role, owns the current database)` for `role`.
/// Must run inside `host_scope`.
pub fn role_flags(role: pg_sys::Oid) -> Result<(bool, bool), spi::Error> {
    Spi::connect(|c| {
        let stmt = kept(&ROLE_CHECK, &c, ROLE_CHECK_SQL, &[oid(PgBuiltInOids::OIDOID)], false)?;
        let t = c.select(stmt, Some(1), &[role.into()])?;
        let row = t.first();
        Ok((row.get::<bool>(1)?.unwrap_or(true), row.get::<bool>(2)?.unwrap_or(true)))
    })
}

/// The extension owner, once per run (the former duplicate lookups are merged into this one).
/// Must run inside `host_scope`. Raises if the extension is not found.
pub fn extension_owner() -> pg_sys::Oid {
    Spi::connect(|c| {
        let stmt = kept(&OWNER, &c, OWNER_SQL, &[oid(PgBuiltInOids::TEXTOID)], false)?;
        let t = c.select(stmt, Some(1), &[EXT_NAME.into()])?;
        Ok::<_, spi::Error>(t.first().get_one::<pg_sys::Oid>()?)
    })
    .ok()
    .flatten()
    .unwrap_or_else(|| raise(PgSqlErrorCode::ERRCODE_INTERNAL_ERROR, format!("{EXT_NAME}: extension owner not found")))
}

/// Insert the blob (if new) and the process row; returns the pid. Run as the extension owner.
#[allow(clippy::too_many_arguments)]
pub fn insert_blob_and_process(
    hash: &[u8],
    module: &[u8],
    role: &str,
    fuel: i64,
    entry: &str,
    invoker: &str,
) -> i64 {
    Spi::connect_mut(|c| {
        let stmt = kept(
            &BLOB_PROCESS,
            &c,
            BLOB_PROCESS_SQL,
            &[
                oid(PgBuiltInOids::BYTEAOID),
                oid(PgBuiltInOids::BYTEAOID),
                oid(PgBuiltInOids::INT4OID),
                oid(PgBuiltInOids::TEXTOID),
                oid(PgBuiltInOids::INT8OID),
                oid(PgBuiltInOids::TEXTOID),
                oid(PgBuiltInOids::TEXTOID),
            ],
            true,
        )?;
        let t = c.update(
            stmt,
            None,
            &[
                hash.into(),
                module.into(),
                (module.len() as i32).into(),
                role.into(),
                fuel.into(),
                entry.into(),
                invoker.into(),
            ],
        )?;
        Ok::<_, spi::Error>(t.first().get_one::<i64>()?.unwrap_or(0))
    })
    .unwrap_or_else(|e| raise(PgSqlErrorCode::ERRCODE_INTERNAL_ERROR, format!("{EXT_NAME}: {e}")))
}

/// Insert the success audit row. Run as the extension owner.
#[allow(clippy::too_many_arguments)]
pub fn insert_audit(
    pid: i64,
    role: &str,
    invoker: &str,
    hash: &[u8],
    entry: &str,
    fuel: i64,
    fuel_used: i64,
    sql_calls: i32,
    secs: f64,
) {
    Spi::connect_mut(|c| {
        let stmt = kept(
            &AUDIT,
            &c,
            AUDIT_SQL,
            &[
                oid(PgBuiltInOids::INT8OID),
                oid(PgBuiltInOids::TEXTOID),
                oid(PgBuiltInOids::TEXTOID),
                oid(PgBuiltInOids::BYTEAOID),
                oid(PgBuiltInOids::TEXTOID),
                oid(PgBuiltInOids::INT8OID),
                oid(PgBuiltInOids::INT8OID),
                oid(PgBuiltInOids::INT4OID),
                oid(PgBuiltInOids::FLOAT8OID),
            ],
            true,
        )?;
        c.update(
            stmt,
            None,
            &[
                pid.into(),
                role.into(),
                invoker.into(),
                hash.into(),
                entry.into(),
                fuel.into(),
                fuel_used.into(),
                sql_calls.into(),
                secs.into(),
            ],
        )?;
        Ok::<_, spi::Error>(())
    })
    .unwrap_or_else(|e| raise(PgSqlErrorCode::ERRCODE_INTERNAL_ERROR, format!("{EXT_NAME}: {e}")))
}
