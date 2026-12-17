//! Wasmtime engine configuration, per-run store, resource limits, and the
//! wall-clock plumbing (A8): two Postgres timeouts drive the wasm epoch.
//!
//! Design notes
//! * One `Engine` per backend, kept in a static so the TICK/DEADLINE signal
//!   handlers can reach it. Handlers only do atomic operations.
//! * TICK (10 ms) bumps the epoch. The epoch-deadline callback runs on the
//!   backend thread, checks for cancellation/deadline and re-arms TICK.
//! * DEADLINE sets QueryCancelPending/InterruptPending (so an SPI statement is
//!   cancelled at its next CHECK_FOR_INTERRUPTS), flags `DEADLINE_HIT` and bumps
//!   the epoch (so a pure-wasm loop notices too).

use pgrx::pg_sys;
use pgrx::prelude::PgSqlErrorCode;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::OnceLock;
use std::time::Instant;
use wasmtime::{
    Config, Engine, Extern, Linker, Module, ResourceLimiter, Store, StoreLimits,
    StoreLimitsBuilder, Trap, UpdateDeadline, Val, ValType,
};

/// Interval between epoch ticks.
pub const TICK_MS: i32 = 10;

static ENGINE: OnceLock<Engine> = OnceLock::new();
static TICK_ID: AtomicI32 = AtomicI32::new(-1);
static DEADLINE_ID: AtomicI32 = AtomicI32::new(-1);
/// Set by the DEADLINE timeout handler (or the epoch callback) when the wall
/// clock limit has expired.
pub static DEADLINE_HIT: AtomicBool = AtomicBool::new(false);
/// Set by the DEADLINE handler only when *it* raised `QueryCancelPending` (no other cancel was
/// already pending). Lets the cleanup after the run clear exactly the cancel we caused (H9).
static OUR_CANCEL: AtomicBool = AtomicBool::new(false);

// ---------------------------------------------------------------------------
// Faults
// ---------------------------------------------------------------------------

/// Everything that can end a run abnormally. Mapped to SQLSTATEs in `lib.rs`.
#[derive(Debug, Clone)]
pub enum Fault {
    /// Out of fuel (54000).
    Fuel,
    /// Wall-clock limit (57014).
    Deadline,
    /// Cancelled by the user / postmaster (let Postgres raise its own error).
    Cancel,
    /// Linear memory / table limit (53200).
    Memory,
    /// Denied statement or function (42501).
    Denied(String),
    /// A configured limit (sql calls, rows, result bytes, ...) (54000).
    Limit(String),
    /// Bad pointer, bad module, other trap (38000).
    Trap(String),
    /// An SQL error raised by the guest's statement: original code + message only.
    Sql { sqlstate: i32, message: String },
}

impl Fault {
    pub fn status(&self) -> &'static str {
        match self {
            Fault::Fuel => "fuel",
            Fault::Deadline => "deadline",
            Fault::Cancel => "cancelled",
            Fault::Memory => "memory",
            Fault::Denied(_) => "denied",
            Fault::Limit(_) => "limit",
            Fault::Trap(_) => "trap",
            Fault::Sql { .. } => "sql_error",
        }
    }

    pub fn sqlstate(&self) -> PgSqlErrorCode {
        match self {
            Fault::Fuel | Fault::Limit(_) => PgSqlErrorCode::ERRCODE_PROGRAM_LIMIT_EXCEEDED,
            Fault::Deadline | Fault::Cancel => PgSqlErrorCode::ERRCODE_QUERY_CANCELED,
            Fault::Memory => PgSqlErrorCode::ERRCODE_OUT_OF_MEMORY,
            Fault::Denied(_) => PgSqlErrorCode::ERRCODE_INSUFFICIENT_PRIVILEGE,
            Fault::Trap(_) => PgSqlErrorCode::ERRCODE_EXTERNAL_ROUTINE_EXCEPTION,
            Fault::Sql { sqlstate, .. } => PgSqlErrorCode::from(*sqlstate),
        }
    }

    pub fn message(&self) -> String {
        match self {
            Fault::Fuel => format!("{}: fuel exhausted", crate::EXT_NAME),
            Fault::Deadline => format!("{}: wall-clock limit exceeded", crate::EXT_NAME),
            Fault::Cancel => format!("{}: cancelled", crate::EXT_NAME),
            Fault::Memory => format!("{}: guest memory limit exceeded", crate::EXT_NAME),
            Fault::Denied(m) => format!("{}: denied: {m}", crate::EXT_NAME),
            Fault::Limit(m) => format!("{}: limit exceeded: {m}", crate::EXT_NAME),
            Fault::Trap(m) => format!("{}: guest trap: {m}", crate::EXT_NAME),
            Fault::Sql { sqlstate, message } => {
                let known = PgSqlErrorCode::from(*sqlstate) as i32 == *sqlstate;
                if known {
                    format!("{}: guest SQL error: {message}", crate::EXT_NAME)
                } else {
                    format!(
                        "{}: guest SQL error [SQLSTATE {}]: {message}",
                        crate::EXT_NAME,
                        sqlstate_string(*sqlstate)
                    )
                }
            }
        }
    }
}

/// Decode a packed Postgres error code (MAKE_SQLSTATE) into its 5 characters.
pub fn sqlstate_string(code: i32) -> String {
    (0..5).map(|i| (((code >> (6 * i)) & 0x3F) as u8 + b'0') as char).collect()
}

// ---------------------------------------------------------------------------
// Host state / limits
// ---------------------------------------------------------------------------

/// Resource limiter: `StoreLimits` plus a flag so a refused growth is reported
/// as a memory fault rather than a generic trap.
pub struct Limiter {
    inner: StoreLimits,
    pub denied: bool,
}

impl ResourceLimiter for Limiter {
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        match self.inner.memory_growing(current, desired, maximum) {
            Ok(true) => Ok(true),
            other => {
                self.denied = true;
                other
            }
        }
    }
    fn memory_grow_failed(&mut self, error: wasmtime::Error) -> wasmtime::Result<()> {
        self.denied = true;
        self.inner.memory_grow_failed(error)
    }
    fn table_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        match self.inner.table_growing(current, desired, maximum) {
            Ok(true) => Ok(true),
            other => {
                self.denied = true;
                other
            }
        }
    }
    fn table_grow_failed(&mut self, error: wasmtime::Error) -> wasmtime::Result<()> {
        self.denied = true;
        self.inner.table_grow_failed(error)
    }
    fn instances(&self) -> usize {
        self.inner.instances()
    }
    fn tables(&self) -> usize {
        self.inner.tables()
    }
    fn memories(&self) -> usize {
        self.inner.memories()
    }
}

/// Per-run limits that the `sys_sql` host function enforces.
#[derive(Clone, Debug)]
pub struct RunCfg {
    pub max_memory_bytes: usize,
    pub max_sql_bytes: u32,
    pub max_sql_calls: u32,
    pub max_rows: u32,
    pub max_result_bytes: usize,
    /// Extra address space allowed while SPI runs a guest statement (A14); 0 disables.
    pub max_sql_memory_bytes: u64,
}

pub struct HostState {
    pub limiter: Limiter,
    pub cfg: RunCfg,
    pub sql_calls: u32,
    /// First fatal host-side fault, recorded by `sys_sql` before it traps.
    pub fault: Option<Fault>,
}

pub struct Outcome {
    pub result: Option<i64>,
    pub fuel_used: u64,
    pub sql_calls: u32,
}

// ---------------------------------------------------------------------------
// Engine
// ---------------------------------------------------------------------------

fn build_engine() -> Result<Engine, String> {
    let mut c = Config::new();
    c.consume_fuel(true);
    c.epoch_interruption(true);
    c.max_wasm_stack(512 * 1024);
    // A9: no SIGSEGV handlers, no multi-GiB virtual reservations in a backend.
    c.signals_based_traps(false);
    c.memory_reservation(0);
    c.memory_guard_size(0);
    c.memory_reservation_for_growth(0);
    c.guard_before_linear_memory(false);
    Engine::new(&c).map_err(|e| format!("{e:#}"))
}

pub fn engine() -> Result<&'static Engine, String> {
    if let Some(e) = ENGINE.get() {
        return Ok(e);
    }
    let e = build_engine()?;
    Ok(ENGINE.get_or_init(|| e))
}

/// Compile (and validate) a module. Pure host work, no guest code runs.
pub fn compile(bytes: &[u8]) -> Result<Module, String> {
    let e = engine()?;
    Module::new(e, bytes).map_err(|e| format!("{e:#}"))
}

/// Module complexity caps enforced before compiling (A12).
#[derive(Clone, Copy, Debug)]
pub struct Caps {
    pub max_functions: u32,
    pub max_body_bytes: u32,
    pub max_locals: u32,
}

/// Fixed cap for every other countable section (types, imports, exports, globals, data...).
const MAX_SECTION_ITEMS: u32 = 10_000;

pub enum Precheck {
    /// A cap was exceeded (SQLSTATE 54000).
    Limit(String),
    /// Not a parseable module (SQLSTATE 22023).
    Invalid(String),
}

/// Cheap linear pre-pass over the binary with `wasmparser`: no validation and no code
/// generation, so a module that is too complex is refused before Cranelift sees it.
/// Compilation itself is not interruptible (no `CHECK_FOR_INTERRUPTS` in Cranelift); these caps
/// are what bounds its CPU time and memory.
pub fn precheck(bytes: &[u8], caps: &Caps) -> Result<(), Precheck> {
    use wasmparser::{Parser, Payload};
    let lim = |what: &str, got: u64, max: u64| -> Result<(), Precheck> {
        if got > max {
            Err(Precheck::Limit(format!("module has {got} {what}, the limit is {max}")))
        } else {
            Ok(())
        }
    };
    let mut bodies: u64 = 0;
    let mut declared: u64 = 0;
    for payload in Parser::new(0).parse_all(bytes) {
        let payload = payload.map_err(|e| Precheck::Invalid(e.to_string()))?;
        match payload {
            Payload::Version { encoding, .. } => {
                if !matches!(encoding, wasmparser::Encoding::Module) {
                    return Err(Precheck::Invalid("not a core module".into()));
                }
            }
            Payload::TypeSection(r) => lim("types", r.count() as u64, MAX_SECTION_ITEMS as u64)?,
            Payload::ImportSection(r) => lim("imports", r.count() as u64, MAX_SECTION_ITEMS as u64)?,
            Payload::ExportSection(r) => lim("exports", r.count() as u64, MAX_SECTION_ITEMS as u64)?,
            Payload::GlobalSection(r) => lim("globals", r.count() as u64, MAX_SECTION_ITEMS as u64)?,
            Payload::ElementSection(r) => {
                lim("element segments", r.count() as u64, MAX_SECTION_ITEMS as u64)?
            }
            Payload::DataSection(r) => lim("data segments", r.count() as u64, MAX_SECTION_ITEMS as u64)?,
            Payload::FunctionSection(r) => {
                declared += r.count() as u64;
                lim("functions", declared, caps.max_functions as u64)?
            }
            Payload::CodeSectionStart { count, .. } => {
                lim("function bodies", count as u64, caps.max_functions as u64)?
            }
            Payload::CodeSectionEntry(body) => {
                bodies += 1;
                lim("function bodies", bodies, caps.max_functions as u64)?;
                let r = body.range();
                lim("bytes in one function body", r.end - r.start, caps.max_body_bytes as u64)?;
                let locals = body.get_locals_reader().map_err(|e| Precheck::Invalid(e.to_string()))?;
                let mut total: u64 = 0;
                for l in locals {
                    let (n, _) = l.map_err(|e| Precheck::Invalid(e.to_string()))?;
                    total += n as u64;
                    lim("locals in one function", total, caps.max_locals as u64)?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Timeouts (A8)
// ---------------------------------------------------------------------------

extern "C-unwind" fn tick_handler() {
    // Async-signal-safe: one atomic load and one atomic add. No allocation, no PG calls.
    if let Some(e) = ENGINE.get() {
        e.increment_epoch();
    }
}

extern "C-unwind" fn deadline_handler() {
    DEADLINE_HIT.store(true, Ordering::SeqCst);
    unsafe {
        // Async-signal-safe: a volatile read and an atomic store.
        if std::ptr::read_volatile(std::ptr::addr_of!(pg_sys::QueryCancelPending)) == 0 {
            OUR_CANCEL.store(true, Ordering::SeqCst);
        }
        std::ptr::write_volatile(std::ptr::addr_of_mut!(pg_sys::QueryCancelPending), 1);
        std::ptr::write_volatile(std::ptr::addr_of_mut!(pg_sys::InterruptPending), 1);
    }
    if let Some(e) = ENGINE.get() {
        e.increment_epoch();
    }
}

/// Register the two timeouts, once per backend. Registrations made in the
/// postmaster are discarded by `InitializeTimeouts()` in each backend, so this
/// is called lazily from `wasm_run`.
pub fn ensure_timeouts() {
    if TICK_ID.load(Ordering::Relaxed) < 0 {
        let t = unsafe { pg_sys::RegisterTimeout(pg_sys::TimeoutId::USER_TIMEOUT, Some(tick_handler)) };
        TICK_ID.store(t as i32, Ordering::Relaxed);
        let d = unsafe { pg_sys::RegisterTimeout(pg_sys::TimeoutId::USER_TIMEOUT, Some(deadline_handler)) };
        DEADLINE_ID.store(d as i32, Ordering::Relaxed);
    }
}

fn timeout_id(a: &AtomicI32) -> pg_sys::TimeoutId::Type {
    a.load(Ordering::Relaxed) as pg_sys::TimeoutId::Type
}

fn arm_tick() {
    unsafe { pg_sys::enable_timeout_after(timeout_id(&TICK_ID), TICK_MS) };
}

pub fn arm_timeouts(max_runtime_ms: i32) {
    DEADLINE_HIT.store(false, Ordering::SeqCst);
    OUR_CANCEL.store(false, Ordering::SeqCst);
    unsafe {
        pg_sys::enable_timeout_after(timeout_id(&DEADLINE_ID), max_runtime_ms.max(1));
    }
    arm_tick();
}

/// Disable both timeouts. Safe to call repeatedly / when never armed.
pub fn disarm_timeouts() {
    if TICK_ID.load(Ordering::Relaxed) >= 0 {
        unsafe {
            pg_sys::disable_timeout(timeout_id(&TICK_ID), false);
            pg_sys::disable_timeout(timeout_id(&DEADLINE_ID), false);
        }
    }
}

/// Called once per run, after the timers are disarmed. Returns whether the wall-clock limit was
/// hit (whatever fault the run ended with) and clears the `QueryCancelPending` that our own
/// DEADLINE handler raised (H9). A cancel that was already pending when DEADLINE fired, a
/// statement timeout, or a shutdown request is left alone so Postgres reports it.
///
/// Residual: an external `pg_cancel_backend` that lands after DEADLINE fired in the same window
/// shares the flag and is cleared with ours (the run itself still fails with 57014).
pub fn finish_deadline() -> bool {
    let hit = DEADLINE_HIT.swap(false, Ordering::SeqCst);
    let ours = OUR_CANCEL.swap(false, Ordering::SeqCst);
    if hit && ours {
        let stmt_timeout = unsafe {
            pg_sys::get_timeout_indicator(pg_sys::TimeoutId::STATEMENT_TIMEOUT, false)
        };
        let die = unsafe { std::ptr::read_volatile(std::ptr::addr_of!(pg_sys::ProcDiePending)) != 0 };
        if !stmt_timeout && !die {
            unsafe { std::ptr::write_volatile(std::ptr::addr_of_mut!(pg_sys::QueryCancelPending), 0) };
        }
    }
    hit
}

fn cancel_pending() -> bool {
    unsafe {
        std::ptr::read_volatile(std::ptr::addr_of!(pg_sys::QueryCancelPending)) != 0
            || std::ptr::read_volatile(std::ptr::addr_of!(pg_sys::ProcDiePending)) != 0
    }
}

// ---------------------------------------------------------------------------
// Execution
// ---------------------------------------------------------------------------

/// Instantiate and run `entry`. Must be called with the sandbox already
/// entered and the timeouts armed (start functions can call `sys_sql`).
pub fn execute(
    module: &Module,
    entry: &str,
    fuel: u64,
    cfg: &RunCfg,
    deadline: Instant,
) -> Result<Outcome, Fault> {
    let engine = engine().map_err(Fault::Trap)?;

    let limits = StoreLimitsBuilder::new()
        .memory_size(cfg.max_memory_bytes)
        .memories(1)
        .tables(1)
        .table_elements(10_000)
        .instances(1)
        .trap_on_grow_failure(true)
        .build();
    let mut store = Store::new(
        engine,
        HostState {
            limiter: Limiter { inner: limits, denied: false },
            cfg: cfg.clone(),
            sql_calls: 0,
            fault: None,
        },
    );
    store.limiter(|s| &mut s.limiter);
    store.set_fuel(fuel).map_err(|e| Fault::Trap(format!("{e:#}")))?;
    store.set_epoch_deadline(1);
    store.epoch_deadline_callback(move |_ctx| {
        if DEADLINE_HIT.load(Ordering::SeqCst) || cancel_pending() {
            return Ok(UpdateDeadline::Interrupt);
        }
        if Instant::now() >= deadline {
            DEADLINE_HIT.store(true, Ordering::SeqCst);
            return Ok(UpdateDeadline::Interrupt);
        }
        arm_tick();
        Ok(UpdateDeadline::Continue(1))
    });

    let mut linker: Linker<HostState> = Linker::new(engine);
    linker
        .func_wrap("env", "sys_sql", crate::syscall::sys_sql)
        .map_err(|e| Fault::Trap(format!("{e:#}")))?;

    let mut run = || -> wasmtime::Result<Option<i64>> {
        let instance = linker.instantiate(&mut store, module)?;
        let func = match instance.get_export(&mut store, entry) {
            Some(Extern::Func(f)) => f,
            _ => wasmtime::bail!("entry point `{entry}` is not an exported function"),
        };
        let ty = func.ty(&store);
        if ty.params().len() != 0 {
            wasmtime::bail!("entry point `{entry}` must take no parameters");
        }
        let results: Vec<ValType> = ty.results().collect();
        let mut out = [Val::I32(0)];
        match results.as_slice() {
            [] => {
                func.call(&mut store, &[], &mut [])?;
                Ok(None)
            }
            [ValType::I32] => {
                func.call(&mut store, &[], &mut out)?;
                Ok(Some(out[0].unwrap_i32() as i64))
            }
            [ValType::I64] => {
                let mut o = [Val::I64(0)];
                func.call(&mut store, &[], &mut o)?;
                Ok(Some(o[0].unwrap_i64()))
            }
            _ => wasmtime::bail!("entry point `{entry}` must return nothing, i32 or i64"),
        }
    };
    let res = run();

    let remaining = store.get_fuel().unwrap_or(0);
    let fuel_used = fuel.saturating_sub(remaining);
    let sql_calls = store.data().sql_calls;
    match res {
        Ok(result) => Ok(Outcome { result, fuel_used, sql_calls }),
        Err(err) => Err(classify(err, store.data_mut())),
    }
}

fn classify(err: wasmtime::Error, st: &mut HostState) -> Fault {
    let hit = DEADLINE_HIT.load(Ordering::SeqCst);
    if let Some(f) = st.fault.take() {
        return match f {
            Fault::Sql { sqlstate, .. }
                if hit && sqlstate == PgSqlErrorCode::ERRCODE_QUERY_CANCELED as i32 =>
            {
                Fault::Deadline
            }
            other => other,
        };
    }
    if let Some(t) = err.downcast_ref::<Trap>() {
        return match t {
            Trap::OutOfFuel => Fault::Fuel,
            Trap::Interrupt => {
                if hit {
                    Fault::Deadline
                } else {
                    Fault::Cancel
                }
            }
            Trap::StackOverflow => Fault::Trap("call stack exhausted".to_string()),
            other => Fault::Trap(other.to_string()),
        };
    }
    if st.limiter.denied {
        return Fault::Memory;
    }
    Fault::Trap(format!("{err:#}"))
}
