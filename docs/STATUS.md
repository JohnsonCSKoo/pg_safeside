# pg_safeside status

Running log of decisions, test runs, confirmed security holes, and the Phase 1 verdict.

## Decisions

| # | Date | Decision | Why |
|---|---|---|---|
| D1 | 2026-12-17 | Build and test on Linux (WSL2 Ubuntu 24.04 on Windows hosts), not native Windows. | pgrx support for Windows/MSVC is immature; Linux matches deployment targets. |
| D2 | 2026-12-17 | Run Postgres as a dedicated non-root Linux user (`pgdev` in WSL) with `CARGO_TARGET_DIR` on the Linux filesystem. | Postgres refuses to run as root; builds on Windows mounts (`/mnt/...`) are slow. |
| D3 | 2026-12-17 | Work on branch `safeside` in small commits. | Keep `master` clean. |
| D4 | 2026-12-17 | Keep the working checkout in a dedicated repo directory outside the host tool's workspace. | Avoid touching the initial scaffold directory. |
| D5 | 2026-12-17 | Build `pg_safeside` fresh rather than forking `pgwasm 0.1.0`; reuse its engine/fuel/epoch-ticker/error-mapping patterns (BSD-3-Clause). | `pgwasm` always links WASI, gates SQL by prefix check, has no role switching, and lets Postgres errors unwind through Wasm frames. See [research-pgwasm.md](research-pgwasm.md). |
| D6 | 2026-12-17 | Pin `pgrx 0.20.1`, Postgres 17.12, `wasmtime 51.0.1`, `rustc 1.100.1`. | Latest stable at build time; PG 17.12 includes the RLS/plan-cache CVE fixes noted in [research-isolation-gaps.md](research-isolation-gaps.md). See [build.md](build.md). |
| D7 | 2026-12-17 | Architecture A1–A9 in [ARCHITECTURE.md](ARCHITECTURE.md): `SetUserIdAndSecContext` with `SECURITY_RESTRICTED_OPERATION` instead of `SET LOCAL ROLE` (A2); single-statement DML parse gate (A5); function denylist (A6); guest SQL errors re-raised with message only (A7); Postgres timeouts drive the Wasm epoch with no backend threads (A8). | `SET LOCAL ROLE` is undone by `RESET ROLE` or `set_config('role', ...)`; with a superuser caller that is a one-statement escape. |
| D8 | 2026-12-17 | A failed run raises `ERROR`; process and audit rows roll back with it, leaving only a server `LOG` line. | The audit row follows commit or rollback of the caller's transaction. |
| D9 | 2026-12-17 | Provisional name `pg_safeside` (renamed from `pg_wasmos`). Crate name (`EXT_NAME = env!("CARGO_PKG_NAME")`) drives the GUC prefix and message prefixes; roles `safeside_user`/`safeside_guest`; schema `os.*`; guest alloc export named `sys_alloc`. | Keeps future renames localized to `Cargo.toml`, control file, role names, and docs, and keeps the guest ABI name-neutral. |
| D10 | 2026-12-17 | Keep a denylist plus a reviewed-surface test (`rt_builtin_surface_reviewed` + `builtin_reviewed.txt`) rather than rewriting the hooks as a builtin allowlist. | Enforcement is identical; the test provides the allowlist's main guarantee (no unreviewed builtin passes silently on a Postgres upgrade) without rewriting the hooks. Revisit if another hole of this class appears outside `pg_catalog` functions (operators, casts, and type I/O are covered only because they resolve to functions the hook sees). |

## Phases

- [x] Research notes (`pgwasm`, pgrx/PG version, build env, isolation gaps)
- [x] Scaffold extension and schema
- [x] `wasm_run` and `sys_sql` (v0 + security fixes)
- [x] Red-team suite (64 `rt_` + 6 `known_gap_` tests; three independent security reviews)
- [x] Correctness, smoke, and optimization tests (101 `#[pg_test]` total; `scripts/ci.sh`)
- [x] Baseline benchmarks ([bench.md](bench.md))
- [x] Optimization (O1 module cache, O3 kept host plans, O4 catalog denylist lookups; [bench.md](bench.md))

## Proof of concept: MicroPython guest (2026-12-20)

[poc/micropython/](../poc/micropython/README.md) runs Python scripts as a guest: MicroPython v1.29.0 as a 134 KB module that imports only `env.sys_sql`. Experimental. `pg_safeside/src` is unchanged, and the demos are not part of the Rust test suite or CI. A `test.sh` run on the benchmark cluster gave the expected result for every demo.

- **Limit: every Python exception ends the run**, even inside `try/except`, because the build replaces `setjmp`/`longjmp` with an abort.
- **Limit: garbage collection is disabled**, so the 3 MiB heap is a plain arena.
- **Next step, not done:** the host rejects the WebAssembly exception-handling feature, which is the proper fix for the first limit. Enabling `Config::wasm_exceptions` changes which modules the sandbox accepts, so it needs its own change and security review.

## Test runs

### Run 1 (2026-12-17, after initial v0 implementation): 71 / 73 pass

- Failed: `rt_leaky_operator_division` (test bug: `1/0` in a `CASE` arm was constant-folded; V03 expected the wrong row count).
- Failed: `rt_wall_clock_infinite_sql` L01/L04 (stopped safely by `temp_file_limit` with `53400` before the `57014` deadline; test accepted only `57014`).
- **This pass rate overstated safety.** Independent security review 1 ([review-security-1.md](review-security-1.md)) found 14 tests that passed for the wrong reason or never exercised the intended layer (for example, `rt_fuel_exhaustion` compared a value with itself, and the role-escape tests never reached the A2 restricted-operation layer because the statement gate stopped them first).

### Run 2 (2026-12-17, branch `safeside` after merging `safeside-fixes`): 87 / 87 pass

`cargo pgrx test pg17` with `pg_safeside` preloaded. The first run of the merged code was 84 / 86 (2 failures), then fixed:

- `rt_h4_denylist_bypass_via_indirect_calls`: **real hole.** The "cached plpgsql plan taking a lock" case succeeded and the session advisory lock outlived the run. plpgsql retains a simple expression's `ExprState` for the entire transaction, so a function warmed earlier by the caller was never re-initialised inside the guest (neither the analyze walk nor `OAT_FUNCTION_EXECUTE` fired). Fixed by calling `ResetPlanCache()` at sandbox entry. Added `rt_h4_caller_warmed_plpgsql_state_is_rechecked` (a `set_config` wrapper warmed three times by the caller).
- `rt_h7_pg_side_memory_capped`: test bug, not an implementation bug. The `array_agg` case selected `count(*)` over a subquery whose aggregate output was unused, so the planner removed the aggregate; the first rewrite hit `temp_file_limit` via a `FROM` tuplestore. Rewritten as `array_length(array_agg(g), 1)` over a set-returning function in the select list, which allocates and fails with `53200`.
- `known_gap_pg_side_memory_unbounded` was replaced by `rt_pg_side_memory_default_cap` (100 MB still succeeds, 600 MB `repeat` fails with `53200` under the default 256 MB cap).

Worst-case compile time measured through `wasm_run` at the A12 caps (release): 1.65 s, 265 MB backend `VmHWM` (see [ARCHITECTURE.md](ARCHITECTURE.md)).

### Run 3 (2026-12-17, after security review 2): 88 / 88 pass

Independent security review 2 ([review-security-2.md](review-security-2.md), exploits run on a scratch cluster) found 11 of 12 fixes holding and **H7 broken** (logged as H13 below). New test `rt_h13_memory_cap_survives_exception_block` was confirmed to fail before the fix (a 500 MB allocation succeeded under a 64 MB cap for both a superuser and a member caller). With the fix: 88 / 88 pass via `scripts/ci.sh` (`fmt` and `clippy` are warning-only).

### Run 4 (2026-12-17, after optimization O1–O4): 97 / 97 pass

`scripts/ci.sh` (`cargo pgrx test pg17`, library preloaded), run after each step and at the end: step 1 (O1 module cache) 94 / 94, step 2 (O3 kept host plans) 96 / 96, step 3 (O4 denylist lookups) 97 / 97, final 97 / 97. All 88 prior tests remained unchanged and passed. `cargo fmt` and `cargo clippy` were not installed in the WSL toolchain (warnings only).

Added 9 tests in `pg_safeside/src/tests/optimization.rs`: `c_cache_second_run_is_a_hit`, `c_cache_hit_is_faster_than_compile`, `c_cache_distinct_hash_never_returns_other_module`, `c_cache_disabled_with_zero`, `c_cache_is_bounded_lru`, `rt_cache_respects_lowered_caps`, `c_host_rows_written_once_per_module_and_once_per_run`, `c_host_statements_survive_invalidation_and_hostile_search_path`, and `c_denylist_lookup_matches_old_scan`.

**Flaky failure observed once** on an intermediate full run: `rt_memory_grow_loop_traps` ended with the 5 s wall-clock fault (`57014`) instead of `53200` while the machine was under heavy load. The guest grows memory one 64 KiB page at a time up to 64 MB with `memory_reservation(0)`, so each `memory.grow` copies and takes seconds on a loaded VM. It passed alone and in the next three full runs and was not reproduced; it is a timing-sensitive test, not a regression.

Benchmarks before vs. after (same cluster and harness, re-run of old code in the same session; see [bench.md](bench.md)): warm trivial call 1.198 -> 0.406 ms, 100 KB module 49.72 -> 0.665 ms (75x), cold first trivial call 4.175 -> 3.088 ms, host SPI executor time -24% / -29%, `sys_sql` per-statement cost and loop speed unchanged. No security check was relaxed.

### Run 5 (2026-12-17, builtin surface audit and review 3): 101 / 101 pass

Because H1, H8, and H16 were all `PUBLIC` builtins nobody had reviewed, the denylist was audited against every non-immutable `pg_catalog` function `PUBLIC` may execute (564 names). A probe found H16; independent review 3 (exploits run on the bench cluster) found H17 and H18 in the allowed list and cleared the rest (internal privilege checks, nested-SQL functions, XML entities, `pg_export_snapshot`, rules).

Added 4 tests: `rt_h16_guest_cannot_read_caller_session_objects`, `rt_builtin_surface_reviewed` (checks against 546 names in `pg_safeside/src/tests/builtin_reviewed.txt`), `rt_h17_guest_cannot_read_caller_cursor_rows`, and `rt_h18_prng_and_xact_state`. The H17 and H18 tests were confirmed to fail with their denylist entries removed. Left allowed by decision: minor exposure of the caller's text-search config, client address, trigger depth, and subtransaction count (similar to the accepted side channels).

## Confirmed security holes

H1–H12 were found by independent review 1 ([review-security-1.md](review-security-1.md)), H13–H15 by independent review 2 ([review-security-2.md](review-security-2.md)), H16 by the builtin-surface probe, and H17–H18 by independent review 3. Nothing found is hidden or removed.

| # | Severity | Hole | Confirmed how | Status and residuals |
|---|---|---|---|---|
| H1 | **Critical** | Guest `UPDATE pg_settings SET setting = ...` reached `set_config` via a built-in rule (bypassing the A6 analyze hook), and `AtEOXact_GUC(true, ...)` persisted the change after a successful run. Guest set a superuser caller's `search_path` to an attacker schema; the caller's next unqualified call ran attacker code and granted superuser. Also persisted `work_mem` (~2 GB), `statement_timeout`, and `default_transaction_read_only`. | Exploit run | **Fixed** (A10, A11; `rt_h1_guest_cannot_change_caller_gucs`) |
| H2 | High | Module compilation sat outside all limits: a 3.9 MB module took 18 s and 1.5 GB per call, uncancellable. | Measured | **Mitigated** (A12; `rt_h2_compile_limits`). Residual: compilation remains uninterruptible; worst measured at default caps is 1.65 s and 265 MB `VmHWM` per first-seen module per backend. |
| H3 | High | Result JSON was built on the Rust heap and `max_result_bytes` checked only after escaping an entire value (up to 6x amplification); a near-1 GB value needed GBs, and Rust OOM aborts the backend (cluster restart). | 150 MB value -> 1.23 GB peak measured; abort plausible | **Fixed** (A13; `rt_h3_result_amplification_bounded`) |
| H4 | Medium | A6 denylist only saw the top-level analysed query: views, rules, column defaults, inlined SQL functions, and cached plpgsql plans bypassed it (wrapped `set_config` changed `app.tenant` to read another tenant's RLS rows; session advisory locks outlived the run). | Exploit run | **Fixed** (A11; `rt_h4_denylist_bypass_via_indirect_calls`, `rt_h4_caller_warmed_plpgsql_state_is_rechecked`, `rt_nested_run_via_cached_definer`). Enforced via `OAT_FUNCTION_EXECUTE` + `ResetPlanCache()` because builtins skip `needs_fmgr_hook`. |
| H5 | Medium | A1 did not reject `REPLICATION` roles; a guest with `REPLICATION` created a physical replication slot that pinned WAL and survived its own failed run. | Exploit run | **Fixed** (A15, A11; `rt_h5_replication_and_noinherit_guest_roles_refused`) |
| H6 | Medium | Failed runs left durable unaudited effects: sequence increments, replication slots, and session advisory locks (contradicting A3). | Exploit run | **Mitigated** (A16): replication slots (H5) and advisory locks (H4) closed; sequence increments remain a documented gap (`known_gap_sequence_nextval`). |
| H7 | Medium | Postgres-side memory per statement was uncapped (`repeat`, `array_agg`, raised `work_mem`/`hash_mem_multiplier`), risking the kernel OOM killer and cluster-wide restart. | Measured | **Mitigated**, **broken until H13 fix** (A14; `rt_h7_pg_side_memory_capped`, `rt_pg_side_memory_default_cap`). Residuals: Linux-only; a Rust allocation failure on the error path aborts the backend (see [ARCHITECTURE.md](ARCHITECTURE.md)). |
| H8 | Low-Med | Guest could read the caller's custom session GUCs (`current_setting('app.jwt_secret')` returned the secret) and write them via H4. | Exploit run | **Fixed** (A11; `rt_h8_guest_cannot_read_caller_gucs`). Side effect: RLS policies using `current_setting` fail under guests. |
| H9 | Low | Deadline cancel could stay pending (cancelling the caller's next statement) or swallow a real external cancel. | Plausible | **Fixed** (`rt_h9_stale_cancel_after_deadline`). Residual: an external cancel arriving after `DEADLINE` fired and before `finish_deadline()` clears `QueryCancelPending` is cleared with ours (the run still fails with `57014`). |
| H10 | Low | After a guest SQL error, SPI was not finished and Postgres work ran before rethrow without a subtransaction; safe only because every path ended in `ERROR`. | Code reading | **Fixed by construction** (`SPI_finish` on non-error exits; `PG_ERROR_CAUGHT` debug assertion in `host_scope` and runtime guard on success path). No dedicated test. |
| H11 | Low | Audit insert ran as extension owner under guest-controlled GUCs (safe only because names were qualified). | Code reading | **Fixed** (A10: `host_scope` GUC nest + `search_path = pg_catalog` + SRO on writes). Covered indirectly by `rt_success_writes_audit` and `rt_h1_*`; no dedicated test. |
| H12 | Low | Validation/use TOCTOU, unbounded `os.blob` growth, dead denylist entry (`pg_stat_statements_reset`), memory GUCs not all forced. | Plausible | **Mostly fixed** (A15 re-validation, forced memory GUCs, denylist fixed). **Open:** unbounded `os.blob` growth (needs quotas or GC). No dedicated test. |
| H13 | Medium | (Review 2) The A14 `RLIMIT_AS` cap was lifted by the subtransaction callback whenever guest SQL entered a plpgsql `EXCEPTION` block (`SECURITY INVOKER` was enough): 900 MB allocated under a 64 MB cap. | Exploit run (reviewer) + `rt_h13_memory_cap_survives_exception_block` failing before fix | **Fixed**: subtransaction callback restores only on `SUBXACT_EVENT_ABORT_SUB` when `subxid <= lowered_at`. |
| H14 | Low (latent) | (Review 2) Parallel workers would run guest SQL without `IN_GUEST`, denylist hooks, or `RLIMIT_AS`. Unreachable only because non-read-only SPI does not plan parallel today. | Plausible (0 workers observed) | **Fixed**: `max_parallel_workers_per_gather` and `max_parallel_maintenance_workers` forced to `0`. No test (guest cannot observe worker count because `EXPLAIN`, `SHOW`, and `current_setting` are denied). |
| H15 | Low | (Review 2) Result marshalling runs outside the A14 `RLIMIT_AS` cap, bounded only by the A13 raw-size budget. Latent: constant-folded immutable functions injected by rewrite would bypass both execution hooks (none denylisted is immutable today). | Code reading | **Open** (hardening). |
| H16 | Low-Med | (Run 5 probe) Guest could read the caller's session objects through allowed builtins: prepared statement text (`pg_prepared_statements`), open cursor text (`pg_cursors`), `LISTEN` channels (`pg_listening_channels`), and `current_query()`. Same class as H8. | Probe test failing before fix | **Fixed** (`rt_h16_guest_cannot_read_caller_session_objects`). |
| H17 | **High** | (Review 3) `cursor_to_xml` / `cursor_to_xmlschema` fetch from any open portal by name; the portal's plan was checked with the caller's privileges, so the guest read rows from a table revoked from it and advanced the caller's cursor. | Exploit run (reviewer) + `rt_h17_guest_cannot_read_caller_cursor_rows` failing before fix | **Fixed** (denylisted). Residual: a deployer plpgsql function that `FETCH`es a refcursor given as text would reopen this. |
| H18 | Low-Med | (Review 3) `setseed` mutates the backend PRNG, which ignores rollback, making the caller's later `random()` predictable; `pg_stat_get_xact_*` and `*_xact_id_if_assigned` exposed what the caller did earlier in the transaction. | Exploit run (reviewer) + `rt_h18_prng_and_xact_state` failing before fix | **Fixed** (denylisted). Residual: the guest's own `random()` calls still advance the caller's PRNG. |

## Verdict at end of Phase 1 (2026-12-17)

- **The core claim held only after repeated external review, not on the first build.**
  - The v0 build passed 71 of 73 of its own tests while containing a critical escape (H1: guest to superuser via `UPDATE pg_settings` and persisted `search_path`).
  - Our own red-team suite missed it; independent review 1 found it.
  - After Revision 1 and the H13 fix from review 2, all tests passed, and it was tempting to claim "no known escape". That claim after Run 4 was **premature**: the Run 5 builtin audit and review 3 still found a High-severity read of the caller's cursor rows (H17) and two smaller session-state leaks (H16, H18). Final verification: **101 / 101 pass**.
- **What "the syscall table is GRANT + RLS" required in practice.** Role switching alone was nowhere near sufficient. Closing the paths Postgres leaves open to a hostile tenant required all of:
  - restricted security context (`SECURITY_RESTRICTED_OPERATION`) instead of `SET ROLE`;
  - a single-statement DML parse gate;
  - an execution-time function denylist using `OAT_FUNCTION_EXECUTE` (because builtins skip `needs_fmgr_hook`) plus `needs_fmgr_hook`/`fmgr_hook` and a reviewed-builtin-surface test;
  - unconditional GUC rollback on exit and `host_scope` isolation for host SPI;
  - `ResetPlanCache()` at sandbox entry;
  - a Linux `RLIMIT_AS` address-space cap during SPI;
  - stricter role validation (`REPLICATION`, `MEMBER` including `INHERIT FALSE`, re-validation at entry);
  - parallel query disabled inside the sandbox.
- **Still open, or mitigated only:**
  - Uncancellable compilation (up to ~1.65 s and 265 MB `VmHWM` measured at default caps per first-seen module per backend).
  - Rust allocation failure on the A14 error path aborts the backend (Linux-only cap).
  - Non-transactional sequence increments (H6) and PRNG advancement via `random()` (H18 residual).
  - Unbounded growth of `os.blob`, `os.process`, and `os.audit` (H12).
  - Timing, catalog, size, unique-key existence, and `SECURITY DEFINER` gaps (`known_gap_*`).
  - Result marshalling outside `RLIMIT_AS` (H15).
- **Operational costs:**
  - `shared_preload_libraries = 'pg_safeside'` is required (`55000` otherwise).
  - `current_setting` is denied to guests, breaking `current_setting`-based RLS policies.
  - Callers' cached plans are invalidated and re-planned after every `wasm_run`.
- **Not built (deferred):** scheduler, file layer, and pipes.
