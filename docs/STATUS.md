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
- [ ] Scaffold extension + schema
- [ ] `wasm_run` + `sys_sql`
- [ ] Red-team suite
- [ ] Correctness tests / CI script
- [ ] Benchmarks + optimization

## Test results

_None yet._

## Confirmed security holes

_None yet._
