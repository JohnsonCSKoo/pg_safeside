//! Per-backend compiled-module cache (optimization O1, ARCHITECTURE.md "Optimization (revision 2)").
//!
//! * Key: the SHA-256 of the module bytes (the same hash as `os.blob`). Value: the
//!   `wasmtime::Module` compiled by this backend's own `Engine`.
//! * In memory only and per process. Compiled code is never serialized, written to a table or a
//!   file, or read back (`Module::serialize` / `deserialize` are not used anywhere): native code
//!   from a tamperable source would be code execution.
//! * Bounded: LRU by an estimate of each module's size, limited by `pg_safeside.module_cache_mb`
//!   (0 disables the cache and drops everything it holds).
//! * The cache holds only the compiled artifact. Every run still passes the `wasmparser` caps
//!   pre-pass first and builds a fresh `Store` and `Instance` (O2: no instance reuse).

use crate::engine;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use wasmtime::Module;

/// Fixed per-entry overhead added to the size estimate (module metadata, name maps, the `Arc`s).
const ENTRY_OVERHEAD: usize = 4096;

struct Entry {
    module: Module,
    /// Length of the wasm the module was compiled from; compared on a hit as a sanity check.
    wasm_len: usize,
    size: usize,
    last_used: u64,
}

struct Cache {
    map: HashMap<[u8; 32], Entry>,
    bytes: usize,
    clock: u64,
}

static CACHE: Mutex<Option<Cache>> = Mutex::new(None);

/// Counters, read by the tests (and cheap enough to always keep).
static HITS: AtomicU64 = AtomicU64::new(0);
static MISSES: AtomicU64 = AtomicU64::new(0);

fn lock() -> std::sync::MutexGuard<'static, Option<Cache>> {
    // Only plain data structure updates happen under the lock, and nothing in it can raise a
    // Postgres ERROR, so a poisoned lock still holds a consistent cache.
    CACHE.lock().unwrap_or_else(|p| p.into_inner())
}

fn estimate(module: &Module, wasm_len: usize) -> usize {
    let r = module.image_range();
    let image = (r.end as usize).saturating_sub(r.start as usize);
    image.saturating_add(wasm_len).saturating_add(ENTRY_OVERHEAD)
}

impl Cache {
    fn evict_to(&mut self, budget: usize) {
        while self.bytes > budget {
            let victim = match self.map.iter().min_by_key(|(_, e)| e.last_used) {
                Some((k, _)) => *k,
                None => {
                    self.bytes = 0;
                    return;
                }
            };
            if let Some(e) = self.map.remove(&victim) {
                self.bytes = self.bytes.saturating_sub(e.size);
            }
        }
    }
}

/// The compiled module for `bytes` (whose SHA-256 is `hash`): from the cache when present,
/// otherwise compiled now and cached when it fits the budget. `budget_mb == 0` disables the cache.
///
/// The caller must already have run the caps pre-pass on `bytes` for this call.
pub fn get_or_compile(hash: &[u8; 32], bytes: &[u8], budget_mb: i32) -> Result<Module, String> {
    let budget = (budget_mb.max(0) as usize) << 20;
    if budget == 0 {
        *lock() = None;
        MISSES.fetch_add(1, Ordering::Relaxed);
        return engine::compile(bytes);
    }
    {
        let mut g = lock();
        if let Some(c) = g.as_mut() {
            // the GUC may have been lowered since the entries were added
            c.evict_to(budget);
            c.clock += 1;
            let now = c.clock;
            if let Some(e) = c.map.get_mut(hash) {
                if e.wasm_len == bytes.len() {
                    e.last_used = now;
                    HITS.fetch_add(1, Ordering::Relaxed);
                    return Ok(e.module.clone());
                }
            }
        }
    }
    MISSES.fetch_add(1, Ordering::Relaxed);
    let module = engine::compile(bytes)?;
    let size = estimate(&module, bytes.len());
    if size <= budget {
        let mut g = lock();
        let c = g.get_or_insert_with(|| Cache { map: HashMap::new(), bytes: 0, clock: 0 });
        c.clock += 1;
        let now = c.clock;
        let old = c.map.insert(
            *hash,
            Entry { module: module.clone(), wasm_len: bytes.len(), size, last_used: now },
        );
        if let Some(o) = old {
            c.bytes = c.bytes.saturating_sub(o.size);
        }
        c.bytes += size;
        c.evict_to(budget);
    }
    Ok(module)
}

/// (hits, misses) since the backend started.
#[cfg(any(test, feature = "pg_test"))]
pub fn stats() -> (u64, u64) {
    (HITS.load(Ordering::Relaxed), MISSES.load(Ordering::Relaxed))
}

/// (entries, estimated bytes) currently cached.
#[cfg(any(test, feature = "pg_test"))]
pub fn usage() -> (usize, usize) {
    lock().as_ref().map(|c| (c.map.len(), c.bytes)).unwrap_or((0, 0))
}

/// Whether a module with this hash is cached.
#[cfg(any(test, feature = "pg_test"))]
pub fn contains(hash: &[u8; 32]) -> bool {
    lock().as_ref().map(|c| c.map.contains_key(hash)).unwrap_or(false)
}
