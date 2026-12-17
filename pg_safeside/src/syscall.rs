//! `env.sys_sql(ptr, len) -> i64`, the only syscall.
//!
//! Every violation is fatal: the host records a `Fault` in the store and returns
//! a wasmtime error (a trap). Postgres errors and Rust panics raised while the
//! statement runs are caught here (`PgTryBuilder`) so that neither a longjmp nor
//! an unwind ever crosses wasm frames. Only SQLSTATE + message survive (A7).

use crate::engine::{Fault, HostState, RunCfg};
use crate::gate;
use pgrx::pg_sys;
use pgrx::PgTryBuilder;
use std::ffi::{CStr, CString};
use std::sync::atomic::Ordering;
use wasmtime::{Caller, Extern, Memory};

/// Name of the optional guest allocator export.
const ALLOC_EXPORT: &str = "sys_alloc";

enum SqlOut {
    Processed(u64),
    Json(Vec<u8>),
}

enum SysErr {
    Fault(Fault),
    /// An error from running guest code (the allocator); classified by the engine.
    Wasm(wasmtime::Error),
}

pub fn sys_sql(mut caller: Caller<'_, HostState>, ptr: i32, len: i32) -> wasmtime::Result<i64> {
    match sys_sql_inner(&mut caller, ptr as u32, len as u32) {
        Ok(v) => Ok(v),
        Err(SysErr::Wasm(e)) => Err(e),
        Err(SysErr::Fault(f)) => {
            let msg = f.message();
            caller.data_mut().fault = Some(f);
            Err(wasmtime::Error::msg(msg))
        }
    }
}

fn get_memory(caller: &mut Caller<'_, HostState>) -> Result<Memory, SysErr> {
    match caller.get_export("memory") {
        Some(Extern::Memory(m)) => Ok(m),
        _ => Err(SysErr::Fault(Fault::Trap("guest does not export `memory`".into()))),
    }
}

fn sys_sql_inner(caller: &mut Caller<'_, HostState>, ptr: u32, len: u32) -> Result<i64, SysErr> {
    let fatal = |f: Fault| SysErr::Fault(f);
    if !gate::IN_GUEST.load(Ordering::SeqCst) {
        return Err(fatal(Fault::Denied("sys_sql outside the sandbox".into())));
    }
    let cfg: RunCfg = caller.data().cfg.clone();
    {
        let st = caller.data_mut();
        st.sql_calls += 1;
        if st.sql_calls > cfg.max_sql_calls {
            return Err(fatal(Fault::Limit("max_sql_calls".into())));
        }
    }

    // 1. bounds, size, UTF-8, NUL
    if len > cfg.max_sql_bytes {
        return Err(fatal(Fault::Trap("sys_sql: statement exceeds max_sql_bytes".into())));
    }
    let mem = get_memory(caller)?;
    let sql: CString = {
        let data = mem.data(&*caller);
        let end = ptr
            .checked_add(len)
            .ok_or_else(|| fatal(Fault::Trap("sys_sql: pointer overflow".into())))?;
        if end as usize > data.len() {
            return Err(fatal(Fault::Trap("sys_sql: pointer out of bounds".into())));
        }
        let bytes = &data[ptr as usize..end as usize];
        if std::str::from_utf8(bytes).is_err() {
            return Err(fatal(Fault::Trap("sys_sql: SQL is not valid UTF-8".into())));
        }
        CString::new(bytes)
            .map_err(|_| fatal(Fault::Trap("sys_sql: SQL contains a NUL byte".into())))?
    };

    let want_json = matches!(caller.get_export(ALLOC_EXPORT), Some(Extern::Func(_)));

    // 2-5. gate + SPI, with PG errors and panics converted to a Fault.
    let out = run_sql(&sql, &cfg, want_json).map_err(fatal)?;

    match out {
        SqlOut::Processed(n) => Ok(n.min(i64::MAX as u64) as i64),
        SqlOut::Json(json) => {
            let alloc = match caller.get_export(ALLOC_EXPORT) {
                Some(Extern::Func(f)) => f,
                _ => return Err(fatal(Fault::Trap("allocator vanished".into()))),
            };
            let typed = alloc
                .typed::<i32, i32>(&*caller)
                .map_err(|_| fatal(Fault::Trap(format!("{ALLOC_EXPORT} must be (i32) -> i32"))))?;
            let n = json.len() as u32;
            let p = typed.call(&mut *caller, n as i32).map_err(SysErr::Wasm)? as u32;
            // memory may have grown/moved during the allocator call; re-fetch
            let mem = get_memory(caller)?;
            let data = mem.data_mut(&mut *caller);
            let end = p
                .checked_add(n)
                .ok_or_else(|| fatal(Fault::Trap("allocator returned a bad pointer".into())))?;
            if end as usize > data.len() {
                return Err(fatal(Fault::Trap("allocator returned a bad pointer".into())));
            }
            data[p as usize..end as usize].copy_from_slice(&json);
            Ok((((p as u64) << 32) | n as u64) as i64)
        }
    }
}

/// Run the gate and the statement. Never unwinds.
fn run_sql(sql: &CStr, cfg: &RunCfg, want_json: bool) -> Result<SqlOut, Fault> {
    let old_ctx = unsafe { pg_sys::CurrentMemoryContext };
    let tmp = unsafe {
        pg_sys::AllocSetContextCreateInternal(
            old_ctx,
            c"sys_sql".as_ptr(),
            0,
            8 * 1024,
            pg_sys::ALLOCSET_DEFAULT_MAXSIZE as usize,
        )
    };
    unsafe { pg_sys::MemoryContextSwitchTo(tmp) };
    let cfg2 = cfg.clone();
    let res = PgTryBuilder::new(|| unsafe { exec(sql, &cfg2, want_json) })
        .catch_others(|e| {
            // Restore the context first; nothing else may touch Postgres here.
            unsafe { pg_sys::MemoryContextSwitchTo(old_ctx) };
            Err(fault_from_caught(e))
        })
        .execute();
    unsafe {
        pg_sys::MemoryContextSwitchTo(old_ctx);
        pg_sys::MemoryContextDelete(tmp);
    }
    res
}

fn fault_from_caught(e: pgrx::pg_sys::panic::CaughtError) -> Fault {
    use pgrx::pg_sys::panic::CaughtError::*;
    match e {
        PostgresError(r) | ErrorReport(r) => Fault::Sql {
            sqlstate: r.sql_error_code() as i32,
            message: r.message().to_string(),
        },
        RustPanic { .. } => Fault::Trap("internal error (panic) while running SQL".into()),
    }
}

unsafe fn exec(sql: &CStr, cfg: &RunCfg, want_json: bool) -> Result<SqlOut, Fault> {
    gate::parse_gate(sql)?;

    if pg_sys::SPI_connect() < 0 {
        return Err(Fault::Trap("SPI_connect failed".into()));
    }
    // Fetch one more than max_rows so truncation is detected rather than silent
    // (a truncated UPDATE .. RETURNING would otherwise be a partial write).
    let rc = pg_sys::SPI_execute(sql.as_ptr(), false, cfg.max_rows as i64 + 1);
    if rc < 0 {
        return Err(Fault::Trap(format!("SPI_execute failed ({rc})")));
    }
    let mut processed = pg_sys::SPI_processed;
    if processed > cfg.max_rows as u64 {
        // A plain SELECT is truncated to max_rows. A DML ... RETURNING stopped early would be a
        // silent partial write, so that is fatal instead.
        if rc == pg_sys::SPI_OK_SELECT as i32 {
            processed = cfg.max_rows as u64;
        } else {
            return Err(Fault::Limit("max_rows".into()));
        }
    }

    let out = if want_json {
        SqlOut::Json(build_json(cfg, processed as usize)?)
    } else {
        SqlOut::Processed(processed)
    };
    let tt = pg_sys::SPI_tuptable;
    if !tt.is_null() {
        pg_sys::SPI_freetuptable(tt);
    }
    pg_sys::SPI_finish();
    Ok(out)
}

fn push_json_str(buf: &mut Vec<u8>, s: &str) {
    // serde_json::to_writer on a Vec cannot fail.
    let _ = serde_json::to_writer(&mut *buf, s);
}

unsafe fn build_json(cfg: &RunCfg, nrows: usize) -> Result<Vec<u8>, Fault> {
    let limit = cfg.max_result_bytes;
    let too_big = || Fault::Limit("max_result_bytes".into());
    let mut buf: Vec<u8> = Vec::with_capacity(256);
    buf.push(b'[');
    let tt = pg_sys::SPI_tuptable;
    if !tt.is_null() {
        let tupdesc = (*tt).tupdesc;
        let natts = (*tupdesc).natts;
        let mut names: Vec<String> = Vec::with_capacity(natts as usize);
        for c in 1..=natts {
            let p = pg_sys::SPI_fname(tupdesc, c);
            names.push(if p.is_null() {
                String::new()
            } else {
                CStr::from_ptr(p).to_string_lossy().into_owned()
            });
        }
        for r in 0..nrows.min((*tt).numvals as usize) {
            if r > 0 {
                buf.push(b',');
            }
            buf.push(b'{');
            let tuple = *(*tt).vals.add(r);
            for (i, name) in names.iter().enumerate() {
                if i > 0 {
                    buf.push(b',');
                }
                push_json_str(&mut buf, name);
                buf.push(b':');
                let v = pg_sys::SPI_getvalue(tuple, tupdesc, i as i32 + 1);
                if v.is_null() {
                    buf.extend_from_slice(b"null");
                } else {
                    push_json_str(&mut buf, &CStr::from_ptr(v).to_string_lossy());
                    pg_sys::pfree(v as *mut _);
                }
                if buf.len() > limit {
                    return Err(too_big());
                }
            }
            buf.push(b'}');
            if buf.len() > limit {
                return Err(too_big());
            }
        }
    }
    buf.push(b']');
    if buf.len() > limit {
        return Err(too_big());
    }
    Ok(buf)
}
