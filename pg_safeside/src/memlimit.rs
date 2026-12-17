//! A14: cap the address space while SPI executes one guest statement.
//!
//! Postgres has no per-backend memory limit, and a statement such as
//! `SELECT repeat('x', 1e9)` or a runaway hash join can drive the machine into the OOM killer,
//! which restarts the whole cluster. While SPI runs a guest statement, `RLIMIT_AS` is lowered to
//! the current `VmSize` plus `max_sql_memory_mb`. A `malloc`/`mmap` failure inside Postgres then
//! becomes an ordinary `ERROR: out of memory` for this backend only.
//!
//! The limit is restored on every path:
//! * normally, by dropping the guard immediately after `SPI_execute` returns;
//! * while unwinding a Postgres ERROR (pgrx turns it into a Rust panic), by the same guard's `Drop`;
//! * first thing in the `PgTry` catch handler in `syscall::run_sql`;
//! * as a backstop, from transaction and subtransaction abort/commit callbacks (`lib.rs`), so that
//!   it can never stay lowered for the rest of the backend's life, e.g. if an error escaped to a
//!   plpgsql handler without passing through our catch.
//!
//! Residual risk (see "Implementation notes (revision 1)" in docs/ARCHITECTURE.md): between the
//! failing allocation and the restore, code that is not ours runs with the limit still lowered:
//! Postgres' error machinery (uses the pre-allocated `ErrorContext`, safe), then pgrx's error
//! catch (`CaughtPostgresError::catch`: it creates a small memory context and copies the error
//! data, and it makes a few small Rust allocations). If one of those small allocations also
//! fails, a Postgres allocation raises another ERROR (still a normal error), but a failing Rust
//! allocation aborts the process, which is a crash and a cluster restart. This needs the guest to
//! consume the full budget and leave less than a few KiB of slack, and it is the same outcome
//! as the OOM killer today, not a new one. Third-party code that aborts on allocation failure
//! has the same property.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

#[cfg(target_os = "linux")]
static ACTIVE: AtomicBool = AtomicBool::new(false);
#[cfg(target_os = "linux")]
static OLD_CUR: AtomicU64 = AtomicU64::new(0);
#[cfg(target_os = "linux")]
static OLD_MAX: AtomicU64 = AtomicU64::new(0);
/// Subtransaction that was current when the limit was lowered. Only the abort of this
/// subtransaction (or an enclosing one) may restore the limit: subtransactions opened *inside*
/// the guest statement (plpgsql EXCEPTION blocks) must not lift it (review 2, H13).
static LOWERED_AT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

#[cfg(not(target_os = "linux"))]
static ACTIVE: AtomicBool = AtomicBool::new(false);
#[cfg(not(target_os = "linux"))]
static OLD_CUR: AtomicU64 = AtomicU64::new(0);

/// Restores the previous limit when dropped.
pub struct Guard(());

impl Drop for Guard {
    fn drop(&mut self) {
        restore();
    }
}

/// Current virtual size of this process in bytes (`/proc/self/statm`, first field).
#[cfg(target_os = "linux")]
fn vm_size() -> Result<u64, String> {
    let s = std::fs::read_to_string("/proc/self/statm").map_err(|e| format!("/proc/self/statm: {e}"))?;
    let pages: u64 = s
        .split_whitespace()
        .next()
        .and_then(|t| t.parse().ok())
        .ok_or_else(|| "unparsable /proc/self/statm".to_string())?;
    let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if page <= 0 {
        return Err("sysconf(_SC_PAGESIZE) failed".into());
    }
    Ok(pages.saturating_mul(page as u64))
}

/// Lower `RLIMIT_AS` to `VmSize + extra_bytes`. `extra_bytes == 0` disables the feature. Fails
/// closed: if the limit cannot be established, the statement must not run unbounded.
#[cfg(target_os = "linux")]
pub fn lower(extra_bytes: u64) -> Result<Guard, String> {
    if extra_bytes == 0 {
        return Ok(Guard(()));
    }
    // Everything that allocates happens before the limit is lowered.
    let vm = vm_size()?;
    let mut old = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    if unsafe { libc::getrlimit(libc::RLIMIT_AS, &mut old) } != 0 {
        return Err("getrlimit(RLIMIT_AS) failed".into());
    }
    let mut want = vm.saturating_add(extra_bytes);
    if old.rlim_cur != libc::RLIM_INFINITY {
        want = want.min(old.rlim_cur as u64);
    }
    if old.rlim_max != libc::RLIM_INFINITY {
        want = want.min(old.rlim_max as u64);
    }
    OLD_CUR.store(old.rlim_cur as u64, Ordering::SeqCst);
    OLD_MAX.store(old.rlim_max as u64, Ordering::SeqCst);
    LOWERED_AT.store(unsafe { pgrx::pg_sys::GetCurrentSubTransactionId() }, Ordering::SeqCst);
    ACTIVE.store(true, Ordering::SeqCst);
    let new = libc::rlimit { rlim_cur: want as libc::rlim_t, rlim_max: old.rlim_max };
    if unsafe { libc::setrlimit(libc::RLIMIT_AS, &new) } != 0 {
        ACTIVE.store(false, Ordering::SeqCst);
        return Err("setrlimit(RLIMIT_AS) failed".into());
    }
    Ok(Guard(()))
}

#[cfg(not(target_os = "linux"))]
pub fn lower(extra_bytes: u64) -> Result<Guard, String> {
    let _ = (extra_bytes, &ACTIVE, &OLD_CUR);
    Ok(Guard(()))
}

/// Restore the limit saved by `lower`. Idempotent, allocation-free, no Postgres calls, so it is
/// safe from a catch handler and from transaction callbacks.
pub fn restore() {
    #[cfg(target_os = "linux")]
    {
        if ACTIVE.swap(false, Ordering::SeqCst) {
            let old = libc::rlimit {
                rlim_cur: OLD_CUR.load(Ordering::SeqCst) as libc::rlim_t,
                rlim_max: OLD_MAX.load(Ordering::SeqCst) as libc::rlim_t,
            };
            unsafe { libc::setrlimit(libc::RLIMIT_AS, &old) };
        }
    }
}

/// Subtransaction id recorded by `lower`.
pub fn lowered_at() -> u32 {
    LOWERED_AT.load(Ordering::SeqCst)
}

/// True while the limit is lowered (for assertions).
#[allow(dead_code)]
pub fn is_lowered() -> bool {
    ACTIVE.load(Ordering::SeqCst)
}
