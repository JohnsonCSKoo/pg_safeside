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
- [x] `wasm_run` + `sys_sql` (v0; security fixes pending)
- [ ] Red-team suite
- [ ] Correctness tests / CI script
- [ ] Benchmarks + optimization

## Test results

### Run 1 (2026-12-17, after first implementation): 71 / 73 pass

- Failed: `rt_leaky_operator_division` (test arithmetic bug: `1/0` in a CASE arm is constant-folded; V03 expects the wrong count).
- Failed: `rt_wall_clock_infinite_sql` L01/L04 (stopped safely by `temp_file_limit` with 53400 before the 57014 deadline; test expects only 57014).
- **This pass rate overstated safety.** Security review 1 (docs/review-security-1.md) found 14 tests that pass for the wrong reason or never exercise the attack (e.g. `rt_fuel_exhaustion` compared a value with itself; the role-escape tests never reach the A2 restricted-mode layer because the statement gate stops them first).

## Confirmed security holes

Found by security review 1 (opus, independent read of the code, exploits run against PG 17.12). Status column is updated as fixes land; nothing here is hidden or removed.

| # | Severity | Hole | Confirmed how | Status |
|---|----------|------|---------------|--------|
| H1 | **Critical** | Guest `UPDATE pg_settings SET setting=...` reaches `set_config` via a built-in rule (not in the analysed tree, so A6 misses it), and `AtEOXact_GUC(true, ...)` keeps the change after a successful run. Guest set a superuser caller's `search_path` to an attacker schema; the caller's next unqualified call ran attacker code and made the attacker superuser. Also persisted `work_mem`~2GB, `statement_timeout`, `default_transaction_read_only`. | Exploit run | fixed in `safeside-fixes` (not yet run against Postgres) |
| H2 | High | Module compilation is outside every limit: a 3.9 MB module took 18 s and 1.5 GB per call; not cancellable. | Measured | mitigated (caps; compile still uninterruptible, ~2 s worst case) (not yet run against Postgres) |
| H3 | High | Result JSON is built in Rust heap and `max_result_bytes` is checked after escaping a whole value (6x amplification); a near-1 GB value would need GBs, and Rust allocation failure aborts the backend, restarting the cluster. | 150 MB value -> 1.23 GB peak measured; abort plausible | fixed in `safeside-fixes` (not yet run against Postgres) |
| H4 | Medium | A6 denylist only sees the top-level analysed query: views, rules, column defaults, inlined SQL functions and cached plpgsql plans bypass it (wrapped `set_config` changed `app.tenant` and read another tenant's RLS-protected row; session advisory locks outlived the run). | Exploit run | fixed via object_access_hook, see ARCHITECTURE Implementation notes (revision 1) for the residual (not yet run against Postgres) |
| H5 | Medium | A1 does not reject `REPLICATION` roles; such a guest created a physical replication slot that pins WAL and survived its own failed run. | Exploit run | fixed in `safeside-fixes` (not yet run against Postgres) |
| H6 | Medium | Failed runs leave durable unaudited effects: sequence increments, replication slots, session advisory locks (A3 claim was false). | Exploit run | partly fixed (slots and locks closed; sequences remain a documented gap) (not yet run against Postgres) |
| H7 | Medium | Postgres-side memory per statement is uncapped (`repeat`, `array_agg`, raised `work_mem`/`hash_mem_multiplier`); likely outcome is the kernel OOM killer and a cluster-wide restart, not a per-run error. | Measured | mitigated (RLIMIT_AS around SPI, residual in notes) (not yet run against Postgres) |
| H8 | Low-Med | Guest can read the caller's custom session GUCs (`current_setting('app.jwt_secret')` returned the secret) and write them via H4. | Exploit run | fixed in `safeside-fixes` (not yet run against Postgres) |
| H9 | Low | Deadline cancel may be left pending (next caller statement cancelled) or may swallow a real cancel. | Plausible | fixed in `safeside-fixes` (not yet run against Postgres) |
| H10 | Low | After a guest SQL error, SPI is not finished and PG work happens before rethrow without a subtransaction; safe only because every path ends in ERROR. | Code reading | fixed in `safeside-fixes` (not yet run against Postgres) |
| H11 | Low | Audit insert runs as extension owner under guest-controlled GUCs (safe today only because all names are qualified). | Code reading | fixed in `safeside-fixes` (not yet run against Postgres) |
| H12 | Low | Validation/use TOCTOU, unbounded `os.blob` growth, dead denylist entry, memory GUCs not all forced. | Plausible | fixed in `safeside-fixes` (not yet run against Postgres) |
