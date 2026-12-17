# pg_wasmos status

Running log of decisions, results and confirmed security holes. Newest entries go at the bottom of each section.

## Decisions

| # | Date | Decision | Why |
|---|------|----------|-----|
| D1 | 2026-12-17 | Build and test inside WSL2 `Ubuntu-24.04` (root available), not native Windows. | pgrx does not support Windows/MSVC builds well; WSL is present, Docker daemon is not running. |
| D2 | 2026-12-17 | Postgres runs as a dedicated non-root WSL user `pgdev`; cargo target dir lives on the Linux filesystem. | Postgres refuses to run as root; builds on `/mnt/c` are slow. |
| D3 | 2026-12-17 | Work on branch `wasmos`, small commits. | Keep `master` clean. |
| D4 | 2026-12-17 | Project lives at `C:\projects\pg_safeside` (WSL: `/mnt/c/projects/pg_safeside`). | User request; the original T3 project folder is left untouched. |
| D5 | 2026-12-17 | Build `pg_wasmos` fresh rather than forking jnicholls/pgwasm 0.1.0; copy its engine/fuel/epoch-ticker/error-mapping patterns (BSD-3, notice kept). | pgwasm always links WASI, gates SQL by prefix check, has no role switching, and lets PG errors unwind through wasm frames. See docs/research-pgwasm.md. |

## Phases

- [ ] Research notes (pgwasm, pgrx/PG version, build env, isolation gaps)
- [ ] Scaffold extension + schema
- [ ] `wasm_run` + `sys_sql`
- [ ] Red-team suite
- [ ] Correctness tests / CI script
- [ ] Benchmarks + optimization

## Test results

_None yet._

## Confirmed security holes

_None yet._
