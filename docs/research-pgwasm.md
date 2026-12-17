# Research: existing `pgwasm` Postgres extension (vs. our `pg_safeside`)

Date: 2026-12-17. Source read (not built/run) from a shallow clone in the scratchpad (`.../scratchpad/pgwasm`), HEAD `535b533`.
"Verified" = read in source; "docs-only" = stated in docs/README but not found in code; "unverified" = could not check.

## Which project
- **Right one: https://github.com/jnicholls/pgwasm** ("binds WASM Components to SQL as UDFs"). Rust, pgrx 0.18, Wasmtime 44, workspace version 0.1.0, BSD-3-Clause. Matches the Pigsty listing (https://ext.pigsty.io/e/pgwasm/, v0.1.0, PG14-18).
- Not it: https://github.com/wasmerio/wasmer-postgres (Wasmer, C-API-era, old), https://github.com/SubstructureOne/pgwasm (Python/Pyodide, 2022), https://github.com/pgxsinkit/pgwasm-postgres (Postgres compiled TO wasm), PgWasm by pranavJibhakate (empty stub).
- plrust / pg_extism: not studied (out of time budget); do not rely on any claim about them from this note.

## Maintenance / license
- License BSD-3-Clause (verified, LICENSE + GitHub metadata). Compatible with copying code.
- 83 commits, created 2026-03-10, last commit 2026-06-23 (merge of PR #41, an Abi::Core -> Abi::Module rename). ~6 months silent as of today. 3 stars, 1 fork, 3 open issues, single author. Treat as a young solo project, not a stable upstream.
- ~17.5k lines Rust across `pgwasm/src`; heaviest parts are WIT/component type mapping (`wit/`, `mapping/`), catalog/lifecycle (load/reload/unload), shmem registry.

## (1) How it embeds Wasmtime
- Wasmtime 44.0.0 (Cargo.lock), pgrx 0.18.0, edition 2024, `panic = "unwind"` in all profiles, pg13-pg18 features (default pg17).
- One process-global `static SHARED_ENGINE: OnceLock<Engine>` (`runtime/engine.rs`), built lazily per backend. Config: component_model, `epoch_interruption(true)`, `consume_fuel(true)` always (fuel disabled per call by seeding `u64::MAX`), no cache, `parallel_compilation(false)`.
- Compiled artifacts: precompiled `.cwasm` written under `$PGDATA/pgwasm/<module_id>/`, loaded with unsafe `Component::deserialize_file`-style path; a compat hash of `engine.precompile_compatibility_hash()` invalidates them (`artifacts.rs`).
- Stores: component path keeps a per-backend, per-module **pool of (Store, Instance)** (`runtime/pool.rs`, `instances_per_module` default 1, Mutex+Condvar, 2 s acquire wait). Store is reused across calls; limits/fuel/deadline re-armed each call (`configure_store_for_invocation`). On error the slot is dropped instead of released. Core-module path (`runtime/core.rs`) creates a fresh Store per call.
- Catalog + generation counter in shared memory (needs shared_preload_libraries; `shmem_request_hook`, fixed 256 module / 4096 export slots).

## (2) Limits
- **Fuel**: `Store::set_fuel` per invocation from GUC `pgwasm.fuel_enabled` + `fuel_per_invocation`; fuel consumed read back via `get_fuel` into stats. `Trap::OutOfFuel` -> SQLSTATE 54000. Verified (trampoline.rs, hooks.rs, core.rs). A `fuel_exhaustion` integration test exists.
- **Epoch / wall clock**: `epoch_deadline_trap()` + `set_epoch_deadline(deadline_ms / tick_ms)` per call; default tick 10 ms. A **dedicated OS thread** ("pgwasm-epoch-ticker", started in `_PG_init`) sleeps `tick` and calls `engine.increment_epoch()` via `EngineWeak`; joined in an `on_proc_exit` hook (`runtime/mod.rs`). `Trap::Interrupt` -> 57014.
  - Caveat: deadline is relative to the engine-global epoch counter, so effective deadline is accurate only to +/- one tick, and the first tick can fire early (they note test interference in lib.rs).
  - docs/architecture.md claims `pg_cancel_backend` sets a flag the ticker observes; I found **no** `InterruptPending`/`CHECK_FOR_INTERRUPTS` code in the ticker. Cancellation therefore only works via the deadline. Docs-only claim; treat as not implemented. (There is a `query_cancellation` integration test; I did not run it.)
- **Memory**: `StoreLimitsBuilder::memory_size(max_pages*65536).instances(1)` attached with `store.limiter(...)`. In the core path the limit is applied only if the module exports `memory`. No `table_elements`, `memories`, `tables`, `trap_on_grow_failure` settings (so grow failure returns -1 rather than trapping).
- **Stack**: no `max_wasm_stack` / `async_stack_size` set anywhere (Wasmtime default 512 KiB). Not tuned.
- No limit on instances_total beyond a GUC; no limit on host-side memory (e.g. result sets from SPI, log messages capped at 1 MiB).

## (3) Host functions / WASI
- Uses WASI p2 heavily: `wasmtime_wasi::p2::add_to_linker_sync` is **always** added to the component linker; `wasi:http` optionally. Policy narrows via `WasiCtxBuilder` (stdio, env, fs preopens only when `allow_wasi*` GUCs/policy allow). That means the WASI imports are linked even when "denied"; denial is by empty ctx, not by absence of the import. Opposite of our zero-ambient-authority goal.
- Own host interfaces (WIT `pgwasm:host/*`): `log` (maps to `ereport` INFO/NOTICE/WARNING) and `query` with a single `read(sql, params) -> result-set | string`. `query` is only linked when `allow_spi`, and uses a **string-prefix check** (SELECT/WITH/VALUES/TABLE) for "read-only" (`runtime/host.rs`). That check is bypassable in principle (e.g. `WITH ... INSERT`, data-modifying CTEs, `SELECT` calling a volatile function); no role switching (`SET LOCAL ROLE`) exists - the guest runs with the caller's privileges. Do not copy this.
- Policy model: GUC defaults, per-module JSON overrides that may only narrow (`policy::resolve`).

## (4) Errors, longjmp, panics
- UDF entry is a hand-written `#[pg_guard] extern "C-unwind"` trampoline (`pgwasm_udf_trampoline` + `pg_finfo_*`), not `#[pg_extern]`. All Rust-side errors are a `PgWasmError` enum mapped to SQLSTATEs and raised once at the boundary with `ErrorReport::report(ERROR)` (diverges via pgrx's panic/longjmp machinery). Good pattern: errors are values until the outermost frame.
- Wasmtime errors: `map_wasmtime_err` downcasts `Trap` (Interrupt/OutOfFuel/other) vs. everything else.
- Host-to-Postgres calls inside guest frames: `Spi::connect(...)` runs inside the host fn and returns `Result<_, String>` to the guest (pgrx SPI errors surface as Rust errors/panics). I found **no** `catch_unwind` or `PgTryBuilder` in the crate, i.e. a Postgres ERROR raised inside a host import (e.g. SPI error converted by pgrx to a panic) would unwind through Wasmtime frames and out through the pg_guard. Whether that leaves the pooled Store consistent was not verified; the pool drops slots on `Err` only, not on unwind (unverified, plausible leak/poison).
- Ticker thread is a real thread inside a backend (fork-model concern: threads created in `_PG_init` of the postmaster/backend; fine for per-backend preload but needs care with `fork`). Wasm host calls run on the backend thread (good - pgrx is not thread safe).

## (5) Fit vs. our requirements
| Need | pgwasm |
|---|---|
| Zero ambient authority, no WASI | No: WASI always linked |
| Single import `sys_sql(ptr,len)` | No: WIT components, `log` + `query.read` |
| `SET LOCAL ROLE <owner_role>` for SPI | Absent |
| Core modules (ptr/len ABI) | Partly (`runtime/core.rs`, i32 args only, no host imports) |
| Fuel, epoch, StoreLimits | Yes, sound baseline |
| Component model / WIT type mapping | Yes, ~60% of the code, which we do not need |

## Recommendation: build fresh, borrow patterns (do not fork)
Reasons: (a) our design is the inverse of theirs (no WASI, one raw-memory import, role-scoped SPI, core modules), so the 17k lines are mostly WIT/catalog/mapping we would delete; (b) solo, 3-star, 6-months-stale upstream, so no merge value; (c) their SPI gate is a prefix check and their guest runs with caller privileges, a design we must replace, not patch; (d) Wasmtime 44 / pgrx 0.18 pins are still worth matching (version ref). BSD-3 permits copying snippets with the notice kept.

## Techniques worth copying
1. Single `OnceLock<Engine>` per backend with `consume_fuel(true)` + `epoch_interruption(true)` always on; set fuel per call (`u64::MAX` when off) so toggling a GUC needs no engine rebuild.
2. Epoch ticker as a thread holding only an `EngineWeak`, `AtomicBool` shutdown, joined from an `on_proc_exit` callback; per-call `set_epoch_deadline(ms/tick)` + `epoch_deadline_trap()`.
3. `PgWasmError` enum -> SQLSTATE mapping (OutOfFuel 54000, Interrupt 57014, Trap 38000) with a single `report()` at the C boundary; `downcast_ref::<Trap>()` classification.
4. `StoreLimits` attached via `store.limiter()` re-armed per invocation; plus precompiled `.cwasm` with `precompile_compatibility_hash` guard (only if we cache).
5. Policy resolution that can only narrow GUC defaults per module; integration tests for fuel exhaustion, memory-pages cap, and cancel-to-57014 (`tests/src/{fuel_exhaustion,memory_pages,query_cancellation}.rs`).

## Gaps we must solve ourselves (pgwasm does not)
- Set `max_wasm_stack`, `trap_on_grow_failure(true)`, `StoreLimits` tables/memories/table_elements, and a fresh Store per call (do not reuse pooled Stores for untrusted guests).
- Wrap each `sys_sql` host call so a Postgres ERROR cannot unwind across wasm frames: use `PgTryBuilder`/subtransaction around SPI, convert to a guest return code, `SET LOCAL ROLE` inside it, and check `InterruptPending`/`CHECK_FOR_INTERRUPTS` (e.g. from the host import and from a deadline callback) so `statement_timeout` and `pg_cancel_backend` work.
- Validate guest `ptr/len` against memory bounds and cap SQL length/result size.
