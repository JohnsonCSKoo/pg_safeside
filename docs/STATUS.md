# pg_safeside status

Running log of decisions, results and confirmed security holes. Newest entries go at the bottom of each section.

## Decisions

| # | Date | Decision | Why |
|---|------|----------|-----|
| D1 | 2026-12-17 | Build and test inside WSL2 `Ubuntu-24.04` (root available), not native Windows. | pgrx does not support Windows/MSVC builds well; WSL is present, Docker daemon is not running. |
| D2 | 2026-12-17 | Postgres runs as a dedicated non-root WSL user `pgdev`; cargo target dir lives on the Linux filesystem. | Postgres refuses to run as root; builds on `/mnt/c` are slow. |
| D3 | 2026-12-17 | Work on branch `safeside`, small commits. | Keep `master` clean. |
| D4 | 2026-12-17 | Project lives at `C:\projects\pg_safeside` (WSL: `/mnt/c/projects/pg_safeside`). | User request; the original T3 project folder is left untouched. |
| D5 | 2026-12-17 | Build `pg_safeside` fresh rather than forking jnicholls/pgwasm 0.1.0; copy its engine/fuel/epoch-ticker/error-mapping patterns (BSD-3, notice kept). | pgwasm always links WASI, gates SQL by prefix check, has no role switching, and lets PG errors unwind through wasm frames. See docs/research-pgwasm.md. |
| D6 | 2026-12-17 | pgrx 0.20.1, Postgres 17.12 (pgrx-managed), wasmtime 51.0.1, rustc 1.100.1. | Latest stable; PG 17.12 is past the RLS/plan-cache CVE fixes in research-isolation-gaps.md. See docs/build.md. |
| D7 | 2026-12-17 | Architecture A1-A9 in docs/ARCHITECTURE.md. Key: `SetUserIdAndSecContext` with SECURITY_RESTRICTED_OPERATION instead of `SET LOCAL ROLE` (A2); single-statement DML parse gate (A5); function denylist (A6); guest SQL errors re-raised with message only (A7); Postgres timeouts drive the wasm epoch, no backend threads (A8). | `SET LOCAL ROLE` is undone by `RESET ROLE` or `set_config('role',...)`; with a superuser caller that is a one-statement escape. |
| D8 | 2026-12-17 | A failed run raises ERROR; process and audit rows roll back with it, and only a server LOG line survives. | Spec: the audit row follows the commit or rollback of the same transaction. |
| D9 | 2026-12-17 | Project renamed `pg_wasmos` -> `pg_safeside` (provisional). The name lives in one place: the crate name (`EXT_NAME = env!("CARGO_PKG_NAME")`), from which GUC prefix and message prefixes derive. Roles `safeside_user`/`safeside_guest`; branch `safeside`; schema `os.*` kept. Guest alloc export renamed to the name-neutral `sys_alloc`. | User request; keeps future renames to Cargo.toml, control file, role names and docs, and keeps the guest ABI name-independent. |

## Phases

- [x] Research notes (pgwasm, pgrx/PG version, build env, isolation gaps)
- [x] Scaffold extension + schema
- [x] `wasm_run` + `sys_sql` (v0 + revision 1 fixes)
- [x] Red-team suite (61 rt_ + 7 known_gap_ tests; two security reviews)
- [x] Correctness tests / CI script (`scripts/ci.sh`)
- [x] Baseline benchmarks (docs/bench.md)
- [x] Optimization (revision 2: module cache, kept host statements, denylist lookups; docs/bench.md "After optimization")

## Test results

### Run 1 (2026-12-17, after first implementation): 71 / 73 pass

- Failed: `rt_leaky_operator_division` (test arithmetic bug: `1/0` in a CASE arm is constant-folded; V03 expects the wrong count).
- Failed: `rt_wall_clock_infinite_sql` L01/L04 (stopped safely by `temp_file_limit` with 53400 before the 57014 deadline; test expects only 57014).
- **This pass rate overstated safety.** Security review 1 (docs/review-security-1.md) found 14 tests that pass for the wrong reason or never exercise the attack (e.g. `rt_fuel_exhaustion` compared a value with itself; the role-escape tests never reach the A2 restricted-mode layer because the statement gate stops them first).

### Run 2 (2026-12-17, branch `safeside` after merging `safeside-fixes`): 87 / 87 pass

`cargo pgrx test pg17` with the library preloaded. First run of the merged code: 84 / 86 (2 failures), then fixed:

- `rt_h4_denylist_bypass_via_indirect_calls`: **real hole.** The case "cached plpgsql plan taking a lock" succeeded and the lock outlived the run. plpgsql keeps the ExprState of a simple expression for the whole transaction, so the function the caller had warmed earlier in the transaction was never re-initialised inside the guest (neither the analyze walk nor `OAT_FUNCTION_EXECUTE` sees it). Fixed by `ResetPlanCache()` at sandbox entry. New test `rt_h4_caller_warmed_plpgsql_state_is_rechecked` pins it (a `set_config` wrapper warmed three times by the caller).
- `rt_h7_pg_side_memory_capped`: test bug, not an implementation bug. The `array_agg` case selected `count(*)` over a subquery whose aggregate output was unused, so the planner removed the aggregate and nothing was allocated; the first rewrite also hit `temp_file_limit` (tuplestore from `generate_series` in FROM). Now `array_length(array_agg(g), 1)` over an SRF in a select list, which allocates and fails with 53200 as asserted.
- `known_gap_pg_side_memory_unbounded` became `rt_pg_side_memory_default_cap` (100 MB still works, 600 MB `repeat` fails 53200 under the default 256 MB).

Worst-case compile time through `wasm_run` at the A12 caps (release): 1.65 s, 265 MB backend peak (see ARCHITECTURE.md, Implementation notes).

### Run 3 (2026-12-17, after security review 2): 88 / 88 pass

Security review 2 (docs/review-security-2.md, independent, exploits run on a scratch cluster) found 11 of 12 fixes holding and **H7 broken** (new H13 below). New test `rt_h13_memory_cap_survives_exception_block` was run against the code before the fix and failed as expected: a 500 MB allocation succeeded under a 64 MB cap, for both a superuser and a member caller. With the fix: 88 / 88 pass (`scripts/ci.sh`; fmt and clippy are warnings only).

### Run 4 (2026-12-17, after optimization O1-O4): 97 / 97 pass

`scripts/ci.sh` (`cargo pgrx test pg17`, library preloaded), run after each step and once more at the end: step 1 (module cache) 94 / 94, step 2 (kept host statements) 96 / 96, step 3 (denylist lookups) 97 / 97, final 97 / 97. The 88 existing tests are unchanged and pass. `cargo fmt` and `cargo clippy` are not installed in the WSL toolchain (the script warns, as before).

New tests (9): `c_cache_second_run_is_a_hit` (hit counter), `c_cache_hit_is_faster_than_compile`, `c_cache_distinct_hash_never_returns_other_module`, `c_cache_disabled_with_zero`, `c_cache_is_bounded_lru`, **`rt_cache_respects_lowered_caps`** (module cached, then `max_function_body_bytes`, `max_functions`, `max_function_locals` and `max_module_bytes` lowered below it: refused with 54000 without touching the cache, runs again from the cache when the cap is restored), `c_host_rows_written_once_per_module_and_once_per_run`, `c_host_statements_survive_invalidation_and_hostile_search_path`, `c_denylist_lookup_matches_old_scan` (new lookups and the old SQL scan resolve identical OID sets, with look-alike functions in another schema).

One flaky failure seen once on an intermediate full run: `rt_memory_grow_loop_traps` ended with the 5 s wall-clock fault instead of 53200 while the machine was loaded. The guest grows memory one page at a time to 64 MB with `memory_reservation(0)`, so each `memory.grow` copies; it takes seconds on this VM. It passed alone and in the next three full runs, and does not touch anything changed here (it was not reproduced); it is a timing-sensitive test, not a regression.

Benchmarks, before and after (docs/bench.md, same cluster and harness; "before" is a re-run of the old code in the same session): warm trivial call 1.198 -> 0.406 ms, 100 KB module 49.7 -> 0.665 ms (75x), first call of a fresh connection 4.18 -> 3.09 ms (trivial), host SPI executor time -24% / -29%, `sys_sql` per-statement cost and loop speed unchanged. No security check was changed. Risks are listed in ARCHITECTURE.md "Optimization (revision 2)".

### Run 5 (2026-12-17, critical re-check of the denylist): 101 / 101 pass

Three of the holes so far (H1, H8, H16) were PUBLIC builtins nobody had reviewed, so the denylist was checked against the whole surface: every non-immutable `pg_catalog` function PUBLIC may execute (564 names). A probe found H16; review 3 (opus, independent, exploits run on the bench cluster) found H17 and H18 in the allowed list and cleared the rest (internal privilege checks, nested-SQL functions, XML entities, `pg_export_snapshot`, rules). New test **`rt_builtin_surface_reviewed`** fails whenever a non-immutable PUBLIC builtin is neither denylisted nor listed in `pg_safeside/src/tests/builtin_reviewed.txt` (546 names), so a Postgres upgrade cannot add an unreviewed function silently. The H17 and H18 tests were confirmed to fail with their denylist entries removed. Still allowed by decision: minor exposure of the caller's text-search config, client address, trigger depth and subtransaction count (close to the accepted side channels).

D10: keep a denylist plus the reviewed-surface test rather than switch to a builtin allowlist. Enforcement is the same either way; the test gives the allowlist's main property (no unreviewed builtin goes through) without rewriting the hooks. Revisit if another hole of this class appears outside `pg_catalog` functions (operators, casts, type I/O are covered only because they resolve to functions the hook sees).

## Confirmed security holes

Found by security review 1 (opus, independent read of the code, exploits run against PG 17.12). Status column is updated as fixes land; nothing here is hidden or removed.

| # | Severity | Hole | Confirmed how | Status |
|---|----------|------|---------------|--------|
| H1 | **Critical** | Guest `UPDATE pg_settings SET setting=...` reaches `set_config` via a built-in rule (not in the analysed tree, so A6 misses it), and `AtEOXact_GUC(true, ...)` keeps the change after a successful run. Guest set a superuser caller's `search_path` to an attacker schema; the caller's next unqualified call ran attacker code and made the attacker superuser. Also persisted `work_mem`~2GB, `statement_timeout`, `default_transaction_read_only`. | Exploit run | fixed (`rt_h1_guest_cannot_change_caller_gucs`) |
| H2 | High | Module compilation is outside every limit: a 3.9 MB module took 18 s and 1.5 GB per call; not cancellable. | Measured | mitigated (`rt_h2_compile_limits`; compile stays uninterruptible, worst case 1.65 s and 265 MB at the caps) |
| H3 | High | Result JSON is built in Rust heap and `max_result_bytes` is checked after escaping a whole value (6x amplification); a near-1 GB value would need GBs, and Rust allocation failure aborts the backend, restarting the cluster. | 150 MB value -> 1.23 GB peak measured; abort plausible | fixed (`rt_h3_result_amplification_bounded`) |
| H4 | Medium | A6 denylist only sees the top-level analysed query: views, rules, column defaults, inlined SQL functions and cached plpgsql plans bypass it (wrapped `set_config` changed `app.tenant` and read another tenant's RLS-protected row; session advisory locks outlived the run). | Exploit run | fixed (`rt_h4_denylist_bypass_via_indirect_calls`, `rt_h4_caller_warmed_plpgsql_state_is_rechecked`, `rt_nested_run_via_cached_definer`); the fmgr hook alone cannot see builtins, so `OAT_FUNCTION_EXECUTE` + `ResetPlanCache` carry it |
| H5 | Medium | A1 does not reject `REPLICATION` roles; such a guest created a physical replication slot that pins WAL and survived its own failed run. | Exploit run | fixed (`rt_h5_replication_and_noinherit_guest_roles_refused`) |
| H6 | Medium | Failed runs leave durable unaudited effects: sequence increments, replication slots, session advisory locks (A3 claim was false). | Exploit run | mitigated: slots (H5) and advisory locks (H4) closed; sequence increments remain a documented gap (`known_gap_sequence_nextval`) |
| H7 | Medium | Postgres-side memory per statement is uncapped (`repeat`, `array_agg`, raised `work_mem`/`hash_mem_multiplier`); likely outcome is the kernel OOM killer and a cluster-wide restart, not a per-run error. | Measured | mitigated, **was broken until H13 fix** (`rt_h7_pg_side_memory_capped`, `rt_pg_side_memory_default_cap`); residual: Rust allocation failure on the error path aborts the backend, see ARCHITECTURE.md |
| H8 | Low-Med | Guest can read the caller's custom session GUCs (`current_setting('app.jwt_secret')` returned the secret) and write them via H4. | Exploit run | fixed (`rt_h8_guest_cannot_read_caller_gucs`); side effect: RLS policies using `current_setting` fail under the guest |
| H9 | Low | Deadline cancel may be left pending (next caller statement cancelled) or may swallow a real cancel. | Plausible | fixed (`rt_h9_stale_cancel_after_deadline`); residual: an external cancel landing in the same window is cleared with ours |
| H10 | Low | After a guest SQL error, SPI is not finished and PG work happens before rethrow without a subtransaction; safe only because every path ends in ERROR. | Code reading | fixed by construction (SPI_finish, `PG_ERROR_CAUGHT` debug assertion); no dedicated test, the invariant is an assertion |
| H11 | Low | Audit insert runs as extension owner under guest-controlled GUCs (safe today only because all names are qualified). | Code reading | fixed (GUC nest + `search_path=pg_catalog` + SRO on host writes); covered indirectly by `rt_success_writes_audit` and `rt_h1_*`, no dedicated test |
| H12 | Low | Validation/use TOCTOU, unbounded `os.blob` growth, dead denylist entry, memory GUCs not all forced. | Plausible | mostly fixed (A15 re-validation, forced memory GUCs, denylist entry); open: unbounded `os.blob` growth. No dedicated test. |
| H13 | Medium | (Review 2) The A14 `RLIMIT_AS` cap was lifted by the subtransaction callback whenever guest SQL entered a plpgsql `EXCEPTION` block, so any function with an exception block (SECURITY INVOKER is enough) defeated H7: 900 MB allocated under a 64 MB cap. | Exploit run (reviewer) + `rt_h13_memory_cap_survives_exception_block` failing before the fix | fixed: the callback restores only on abort of the subtransaction the limit was lowered in, or an enclosing one |
| H14 | Low (latent) | (Review 2) Parallel workers would run guest SQL without `IN_GUEST`, the denylist hooks or `RLIMIT_AS`. Unreachable today only because SPI with `read_only=false` never plans parallel. | Plausible (0 workers observed) | fixed: `max_parallel_workers_per_gather` and `max_parallel_maintenance_workers` forced to 0. No test: the guest cannot observe its worker count (EXPLAIN, SHOW and `current_setting` are denied). |
| H15 | Low | (Review 2) Result marshalling runs outside the A14 cap, bounded only by the A13 raw-size budget. Latent: const-folded immutable functions injected by rewrite would bypass both denylist layers (no denylisted function is immutable today). | Code reading | open (hardening) |
| H16 | Low-Med | (Phase 1 re-check) Guest read the caller's session objects through allowed builtins: prepared statement text (`pg_prepared_statements`), open cursor text (`pg_cursors`), LISTEN channels and `current_query()`. Same class as H8. | Probe test failing before the fix | fixed: denied (`rt_h16_guest_cannot_read_caller_session_objects`) |
| H17 | **High** | (Review 3) `cursor_to_xml` / `cursor_to_xmlschema` fetch from any open portal by name; the portal's plan was checked as the caller, so the guest read rows of a table revoked from it, and advanced the caller's cursor. A deployer plpgsql function that FETCHes a refcursor given as text would reopen this. | Exploit run (reviewer) + `rt_h17_guest_cannot_read_caller_cursor_rows` failing before the fix | fixed: denied |
| H18 | Low-Med | (Review 3) `setseed` changes the backend PRNG, which ignores rollback, so the caller's later `random()` is predictable; `pg_stat_get_xact_*` and `*_xact_id_if_assigned` show what the caller did earlier in the transaction. Residual: the guest's own `random()` calls still advance the caller's PRNG. | Exploit run (reviewer) + `rt_h18_prng_and_xact_state` failing before the fix | fixed: denied |

## Verdict at end of phase 1 (2026-12-17)

- **The core claim held on the second attempt, not the first.**
  - The v0 build passed 71 of 73 of its own tests while containing a critical escape: H1, guest to superuser through the `pg_settings` rule and a GUC change that persisted into the caller's session.
  - Our own red-team suite did not catch it. An independent review did.
  - After revision 1 and the fix found by review 2 (H13), no red-team test escapes. A later re-check of the builtin surface (run 5) still found a High read of the caller's cursor rows (H17) and two smaller leaks (H16, H18), now fixed: the claim of "no known escape" after run 4 was premature. Final verification: 101 / 101.
- **What "the syscall table is GRANT + RLS" needed in practice.** The role switch alone was not enough. It took all of these:
  - restricted security context instead of `SET ROLE`;
  - a single-statement DML gate;
  - an execution-time function denylist (an object-access hook, because builtins skip `needs_fmgr_hook`);
  - GUC rollback;
  - plan-cache reset;
  - an address-space cap during SPI;
  - stricter role validation;
  - parallel query off.

  Each of these closes a path that plain Postgres permissions leave open to a hostile tenant.
- **Still open, or mitigated only:**
  - Uncancellable compile, up to about 1.65 s and 265 MB per first-seen module per backend.
  - A Rust allocation failure on the error path aborts the backend.
  - Non-transactional sequences.
  - Unbounded growth of `os.blob`.
  - Timing and catalog side channels (`known_gap_*` tests).
  - Marshalling outside the memory cap (H15).
- **Usage costs:**
  - The library must be preloaded.
  - `current_setting` is denied to guests.
  - Callers' cached plans are re-planned after every run.
- **Not yet done (deferred by the plan):** scheduler, file layer, pipes.
