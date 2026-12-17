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
use crate::memlimit;
use std::sync::atomic::{AtomicBool, Ordering};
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
            // A14: undo the address-space cap before anything else (allocation-free, no PG calls).
            memlimit::restore();
            // H10 invariant: from here on the run must end in ERROR. The error is returned as a
            // `Fault`, wasmtime turns it into an uncatchable trap, and `wasm_run` re-raises. No
            // host SPI may run after this point; `host_scope` asserts it in debug builds.
            PG_ERROR_CAUGHT.store(true, Ordering::SeqCst);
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

/// Set once a Postgres error or panic was caught inside `sys_sql` (H10). After it is set the run
/// can only end in an ERROR: the caught error left LWLocks, buffer pins and the snapshot stack of
/// the failed statement in place (no subtransaction was used), so Postgres must not be asked to
/// do any further work (SPI) until transaction abort has cleaned up.
pub static PG_ERROR_CAUGHT: AtomicBool = AtomicBool::new(false);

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

/// Runs inside `PgTryBuilder`: a Postgres ERROR here unwinds out of this function (so no SPI
/// cleanup is attempted on that path; transaction abort does it).
unsafe fn exec(sql: &CStr, cfg: &RunCfg, want_json: bool) -> Result<SqlOut, Fault> {
    gate::parse_gate(sql)?;

    if pg_sys::SPI_connect() < 0 {
        return Err(Fault::Trap("SPI_connect failed".into()));
    }
    let r = exec_connected(sql, cfg, want_json);
    // Every non-error exit leaves the SPI connection (this also frees the tuple table).
    pg_sys::SPI_finish();
    r
}

unsafe fn exec_connected(sql: &CStr, cfg: &RunCfg, want_json: bool) -> Result<SqlOut, Fault> {
    // Fetch one more than max_rows so truncation is detected rather than silent
    // (a truncated UPDATE .. RETURNING would otherwise be a partial write).
    let rc = {
        // A14: only Postgres code runs under the lowered limit (no Rust-heap work).
        let _cap = memlimit::lower(cfg.max_sql_memory_bytes)
            .map_err(|m| Fault::Trap(format!("cannot establish the SQL memory limit: {m}")))?;
        pg_sys::SPI_execute(sql.as_ptr(), false, cfg.max_rows as i64 + 1)
    };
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

    if want_json {
        Ok(SqlOut::Json(build_json(cfg, processed as usize)?))
    } else {
        Ok(SqlOut::Processed(processed))
    }
}

// ---------------------------------------------------------------------------
// Result marshalling (A13): budgeted before allocation
// ---------------------------------------------------------------------------

fn too_big() -> Fault {
    Fault::Limit("max_result_bytes".into())
}

/// JSON output buffer that never grows past `limit` and reports allocation failure as a fault
/// (Rust's default allocator aborts the process instead).
struct JsonOut {
    buf: Vec<u8>,
    limit: usize,
}

impl JsonOut {
    fn room(&self) -> usize {
        self.limit.saturating_sub(self.buf.len())
    }

    /// Make room for `n` more bytes, failing as soon as the cap would be crossed.
    fn ensure(&mut self, n: usize) -> Result<(), Fault> {
        let need = match self.buf.len().checked_add(n) {
            Some(x) if x <= self.limit => x,
            _ => return Err(too_big()),
        };
        if self.buf.capacity() < need {
            let target = need.max(self.buf.capacity().saturating_mul(2)).min(self.limit);
            self.buf
                .try_reserve_exact(target - self.buf.len())
                .map_err(|_| Fault::Limit("out of memory while building the result".into()))?;
        }
        Ok(())
    }

    fn put(&mut self, b: &[u8]) -> Result<(), Fault> {
        self.ensure(b.len())?;
        self.buf.extend_from_slice(b);
        Ok(())
    }

    /// Append `s` as a JSON string (same escaping as `serde_json`), checking the cap per piece.
    fn put_json_str(&mut self, s: &str) -> Result<(), Fault> {
        self.put(b"\"")?;
        let bytes = s.as_bytes();
        let mut run = 0;
        for (i, &c) in bytes.iter().enumerate() {
            let esc: Option<[u8; 6]> = match c {
                b'"' => Some(*b"\\\"\0\0\0\0"),
                b'\\' => Some(*b"\\\\\0\0\0\0"),
                0x08 => Some(*b"\\b\0\0\0\0"),
                0x0c => Some(*b"\\f\0\0\0\0"),
                b'\n' => Some(*b"\\n\0\0\0\0"),
                b'\r' => Some(*b"\\r\0\0\0\0"),
                b'\t' => Some(*b"\\t\0\0\0\0"),
                0..=0x1f => {
                    const HEX: &[u8; 16] = b"0123456789abcdef";
                    Some([b'\\', b'u', b'0', b'0', HEX[(c >> 4) as usize], HEX[(c & 15) as usize]])
                }
                _ => None,
            };
            if let Some(e) = esc {
                self.put(&bytes[run..i])?;
                let n = if e[1] == b'u' { 6 } else { 2 };
                self.put(&e[..n])?;
                run = i + 1;
            }
        }
        self.put(&bytes[run..])?;
        self.put(b"\"")
    }
}

/// Header bytes of a varlena datum (4-byte header), subtracted from the raw size.
const VARHDRSZ: usize = 4;

unsafe fn build_json(cfg: &RunCfg, nrows: usize) -> Result<Vec<u8>, Fault> {
    let mut out = JsonOut { buf: Vec::new(), limit: cfg.max_result_bytes };
    out.put(b"[")?;
    let tt = pg_sys::SPI_tuptable;
    if !tt.is_null() {
        let tupdesc = (*tt).tupdesc;
        let natts = (*tupdesc).natts;
        let mut names: Vec<String> = Vec::new();
        names.try_reserve(natts as usize).map_err(|_| too_big())?;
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
                out.put(b",")?;
            }
            out.put(b"{")?;
            let tuple = *(*tt).vals.add(r);
            for (i, name) in names.iter().enumerate() {
                if i > 0 {
                    out.put(b",")?;
                }
                out.put_json_str(name)?;
                out.put(b":")?;

                // Budget the value before it is detoasted or run through an output function:
                // `toast_raw_datum_size` reads the (uncompressed) size from the header without
                // fetching the value. The text form of a varlena is never smaller than its payload
                // for the types that matter here, so this bounds what the output function allocates.
                let mut isnull = false;
                let datum = pg_sys::SPI_getbinval(tuple, tupdesc, i as i32 + 1, &mut isnull);
                if isnull {
                    out.put(b"null")?;
                    continue;
                }
                let attr = (*tupdesc).attrs.as_slice(natts as usize).get(i);
                if attr.map_or(false, |a| a.attlen == -1) {
                    let raw = pg_sys::toast_raw_datum_size(datum) as usize;
                    if raw.saturating_sub(VARHDRSZ) > out.room() {
                        return Err(too_big());
                    }
                }
                let v = pg_sys::SPI_getvalue(tuple, tupdesc, i as i32 + 1);
                if v.is_null() {
                    out.put(b"null")?;
                    continue;
                }
                // The output function already ran; its result is at least as long as the JSON
                // string's payload, so check before allocating the escaped copy.
                let bytes = CStr::from_ptr(v).to_bytes();
                let too_long = bytes.len() > out.room();
                let res = if too_long {
                    Err(too_big())
                } else {
                    out.put_json_str(&String::from_utf8_lossy(bytes))
                };
                pg_sys::pfree(v as *mut _);
                res?;
            }
            out.put(b"}")?;
        }
    }
    out.put(b"]")?;
    Ok(out.buf)
}
