# Security review 2: pg_safeside v0 (`wasm_run`), Revision 1

Scope: every line of `pg_safeside/src/{lib,sandbox,engine,syscall,gate,memlimit}.rs`, the
tests in `pg_safeside/src/tests/{mod,redteam,correctness,smoke}.rs`, and the Revision 1 claims
in `docs/ARCHITECTURE.md` / `docs/STATUS.md`. Branch `safeside`, PG 17.12, pgrx 0.20.1,
wasmtime 51.0.1.

Method: read the code, then ran exploits against a dedicated scratch PG17 cluster in WSL
(pgrx-managed install, `shared_preload_libraries = 'pg_safeside'`, debug build, port 55499,
socket `/tmp/rv2`), separate from the benchmark agent's cluster on 55417. Guests were built with
`wat2wasm` from `scratchpad/review2/mk.py` and invoked through `wasm_run` as a superuser caller
and as a non-superuser caller. The pgrx install was left as a debug build and the scratch cluster
stopped, so `cargo pgrx test pg17` still works. No repository code was changed.

Each finding is **CONFIRMED** (reproduced, output shown) or **PLAUSIBLE** (follows from the code).

> Note on GUC prefix: the extension's GUC prefix is the crate name, `pg_safeside.*`
> (`MarkGUCPrefixReserved("pg_safeside")`). `SET safeside.foo` silently creates an unrelated
> custom placeholder and does nothing — easy to trip over when reproducing.

---

## Verdict on H1–H12 (claimed fixed in Revision 1)

| # | Claim | Verdict | Basis |
|---|-------|---------|-------|
| H1 | Guest SETs cannot persist into the caller's session | **holds** | `AtEOXact_GUC(false, ..)` in `Sandbox::leave` and `host_scope`; `set_config`/`pg_show_all_settings` denied. `UPDATE pg_settings` reproduced → denied, caller GUCs unchanged. |
| H2 | Compile DoS bounded by A12 caps | **holds (by design)** | `engine::precheck` enforces the caps before `Module::new`. Residual: compile still uncancellable, ~1.7 s / 265 MB at the caps (documented). |
| H3 | Result-JSON amplification bounded | **holds** | `toast_raw_datum_size` pre-check + `try_reserve_exact` + per-piece escaping in `JsonOut`. 20 MB `chr(1)` → 54000 without blow-up. (Minor note #3 below.) |
| H4 | Denylist enforced for indirect calls | **holds** | `object_access_hook` (OAT_FUNCTION_EXECUTE) + `ResetPlanCache`. View/inlined-SQL/advisory/`set_config` all reproduced → denied. |
| H5 | REPLICATION / INHERIT-FALSE roles refused | **holds** | `validate_role` checks `rolreplication` and uses `pg_has_role(..,'MEMBER')`. `rv_repl` reproduced → refused. |
| H6 | Durable effects of a failed run | **holds (mitigated)** | Slots (H5) and advisory locks (H4) closed; sequence gap documented (`known_gap_sequence_nextval`). |
| H7 | Postgres-side memory capped per statement (A14) | **BROKEN (partial)** | The RLIMIT_AS cap is **defeated by a plpgsql `EXCEPTION` block** — see Finding 1 (CONFIRMED). Also Linux-only; Rust-abort residual as documented. |
| H8 | Caller's session GUCs not readable | **holds** | `current_setting` / `pg_show_all_settings` denied; reproduced. |
| H9 | No stale/swallowed query cancel around the deadline | **holds (plausible residual)** | `finish_deadline` clears only `OUR_CANCEL` when no stmt-timeout / shutdown; logic matches the claim. Documented residual (external cancel in the same window) remains. |
| H10 | Catch-without-subtransaction hygiene | **holds (by construction)** | `SPI_finish` on every non-error exit; `PG_ERROR_CAUGHT` + `host_scope` debug asserts; every caught-error path ends in ERROR. |
| H11 | Host audit insert not under guest GUCs | **holds** | `host_scope` (own GUC nest, `search_path=pg_catalog`, rolled back) + `SECURITY_RESTRICTED_OPERATION` on `as_extension_owner`. |
| H12 | TOCTOU / os.blob / dead denylist entry / memory GUCs | **mostly holds** | A15 re-validation in `Sandbox::enter`; memory GUCs forced; `pg_stat_statements_reset` now matched anywhere. Open: unbounded `os.blob` growth (documented). |

One-line summary: **11 of 12 hold; H7 is broken** (its A14 mechanism is bypassable).

---

## Ranked findings

### 1. Medium — A14/H7 memory cap is lifted mid-statement by any plpgsql `EXCEPTION` block — CONFIRMED

**Where:** `lib.rs:198-205` (`subxact_callback`) → `memlimit::restore()`; interaction with
`syscall.rs:185-190` (the `_cap` guard around `SPI_execute`) and `memlimit.rs:283-294`.

**Mechanism.** A14 lowers `RLIMIT_AS` to `VmSize + max_sql_memory_mb` for the duration of one
guest `SPI_execute`. As a backstop, `_PG_init` registers `subxact_callback`, which calls
`memlimit::restore()` on **every** subtransaction event. PL/pgSQL opens an internal
subtransaction for every `BEGIN … EXCEPTION … END` block (`BeginInternalSubTransaction`), which
fires the registered subxact callbacks. The `SUBXACT_EVENT_START_SUB` delivered when the guest's
statement enters such a block therefore runs `restore()` — `ACTIVE.swap(false)` +
`setrlimit(OLD)` — **lifting the cap while the guest statement is still running**. Everything
allocated inside the block then runs unbounded. (`restore()` is unconditional; it does not check
the event type.)

**Exploit.** Any function with an `EXCEPTION` block that allocates, reachable by the guest. Such
functions are ubiquitous, and any DB user with `CREATE` on a schema the guest may `USE` can plant
a SECURITY INVOKER one (it runs as the guest role, so no privilege is needed):

```sql
CREATE FUNCTION pub.boom_sub(n int) RETURNS bigint LANGUAGE plpgsql AS $$
DECLARE r bigint;
BEGIN
  BEGIN r := length(repeat('x', n)); RETURN r;
  EXCEPTION WHEN others THEN RETURN -42; END;
END $$;
```

Reproduced (guest role `tenant_a`, default `max_sql_memory_mb = 256`):

```
-- direct allocation is capped:
SELECT length(repeat('x',500000000))  -> ERROR: out of memory      (cap works)
-- same allocation inside the EXCEPTION block:
SELECT pub.boom_sub(500000000)         -> [{"n":"500000000"}]       (succeeds; cap lifted)
```

With `max_sql_memory_mb = 64`, `pub.boom_sub(900000000)` returned `n = 900000000` (900 MB
allocated under a 64 MB cap) in 2.8 s, while the direct `repeat` and a sibling function without an
`EXCEPTION` block both failed with `out of memory`.

**Impact.** This is a direct regression of H7, which A14 was built to close. The guest can drive
Postgres-side memory without bound, so the realistic outcome is again the kernel OOM killer and a
cluster-wide restart (and, on the Rust error path, the documented abort). The test
`rt_h7_pg_side_memory_capped` passes only because its payloads are plain top-level statements with
no subtransaction; it never exercises a cap lifted mid-statement.

**Fix.**
- In `subxact_callback`, restore only on abort-type events and only when actually unwinding —
  e.g. act on `SUBXACT_EVENT_ABORT_SUB` and ignore `START_SUB`/`PRE_COMMIT_SUB`/`COMMIT_SUB`;
  likewise narrow `xact_callback` to abort/commit. Better, re-assert (re-lower to the saved
  target) after a subxact event instead of dropping the limit, or reference-count so a nested
  subxact cannot clear a limit the live `_cap` guard still owns.
- Add a red-team test: the exploit above under the default cap, asserting 53200 (or that the
  allocation is bounded), plus a multi-statement guest that opens an `EXCEPTION` block.

### 2. Low (latent) — parallel workers are never limited; only SPI's `read_only=false` currently prevents them — PLAUSIBLE

**Where:** `sandbox.rs:122-134` (forced GUCs — `max_parallel_workers_per_gather` is **not**
forced to 0); `syscall.rs:189` (`SPI_execute(sql, false, …)`).

**Finding.** The brief's strongest lead — parallel workers running guest SQL without the
sandbox's protections — does **not** currently reproduce, but for a fragile reason. Parallel
workers are separate postmaster children: `IN_GUEST` is a per-process `AtomicBool` that is
**false** in a worker, so the `object_access_hook` and `fmgr_hook` denylists (both gated on
`IN_GUEST`) would **not** fire there; and `RLIMIT_AS` (A14) is set only in the leader, so workers
run uncapped. The user id + SRO and the forced GUCs *do* propagate (serialized to the worker), and
the deadline propagates via `QueryCancelPending`.

The only thing preventing exposure today is that `wasm_run` runs guest SQL with
`SPI_execute(..., read_only = false, …)`, which does not request a parallel-capable plan, so the
planner never emits a Gather for guest statements. Confirmed empirically:

```
-- identical query, top-level session: Gather, Workers Planned: 4
-- via wasm_run (guest): 0 parallel workers observed across the whole 8.6 s run
```

(poll of `pg_stat_activity` returned `parallel worker = 0` for 50 consecutive samples).

**Impact.** None today, but the defense is incidental, not deliberate. If a future change ever
runs a guest SELECT read-only (a natural optimization, e.g. to *allow* parallelism, or a
compiled-plan/portal path), the denylist hooks, the A14 cap, and the fuel/epoch limits all stop
applying in the workers in one step.

**Fix.** Force `max_parallel_workers_per_gather = 0` among the sandbox GUCs (defense in depth,
cheap, and makes the property explicit rather than a side effect of the SPI flag). If parallelism
is ever wanted, the denylist must stop keying on a per-process `IN_GUEST` flag.

### 3. Low (hardening) — result marshalling runs outside the A14 cap — PLAUSIBLE

**Where:** `syscall.rs:185-190` vs `:205-209`. The `memlimit::lower` guard (`_cap`) is dropped at
the end of the block around `SPI_execute`; `build_json` (which calls `SPI_getvalue` → the type
output function, detoasting and formatting) then runs **without** the RLIMIT_AS cap.

**Impact.** Low. A13's `toast_raw_datum_size` pre-check bounds the payload of varlena columns to
the remaining budget (≤ `max_result_bytes`, default 1 MB) before the output function runs, so the
per-value allocation is bounded to roughly `budget × expansion` (a few MB worst case). But the
bound comes entirely from A13, not A14, and `toast_raw_datum_size` is only consulted for
`attlen == -1` columns; a type whose output function expands a small fixed-length datum into a
large string would not be pre-checked (none of the built-in types do this materially).

**Fix.** Keep the A14 guard alive across `build_json` as well (cheap), so marshalling allocations
are also capped, rather than relying solely on the A13 budget.

### 4. Informational — latent gap: const-folded immutable functions bypass both the analyze walk and OAT — PLAUSIBLE, not exploitable today

The analyze hook sees the pre-rewrite tree; the `object_access_hook` fires from `init_fcache`
(executor init). An **immutable** function with constant arguments injected via a view/rule/default
(so the analyze walk never sees it) is evaluated by the planner during constant folding
(`evaluate_expr` → `OidFunctionCall`), which does **not** call `InvokeFunctionExecuteHook`. Such a
call would reach neither check. This is not exploitable today because no denylisted function is
immutable (`set_config`/advisory = volatile, `current_setting`/`pg_read_file` = stable). Worth a
note so no future denylist entry is immutable, or add an `ExecutorStart_hook`/planner-level walk.

---

## Items verified sound (beyond the H-table)

- **Bounds / pointer arithmetic in `sys_sql`** (`syscall.rs:64-115`): `len` capped before touching
  memory; `checked_add` as u32; memory re-fetched after `sys_alloc`; JSON length ≤ `max_result_bytes`.
- **`IN_GUEST` lifecycle:** set last in `enter`, cleared in `drop_privileges_state` on success,
  failure and `Drop`. `sys_sql` refuses when clear; instantiation (start functions) happens inside
  the sandbox. Result marshalling runs while `IN_GUEST` is true and under SRO (so output functions
  invoked after `SPI_execute` are still in guest context — the brief's question: yes, they are).
- **H1 rollback:** `AtEOXact_GUC(false, …)` reproduced to discard `UPDATE pg_settings` effects.
- **Role validation (A1/A15):** runs twice (`host_scope` pre-compile and again in `Sandbox::enter`
  with an identity re-check `again != owner`), both under `search_path=pg_catalog`, all names
  qualified; superuser/BYPASSRLS/REPLICATION/`pg_*`/db-owner refused.
- **Denylist refresh:** syscache `PROCOID` callback marks dirty; `refresh_denylist` runs outside
  the guest, fails closed (re-sets dirty + ERROR) on SPI error; `is_denied_oid` fails closed on
  lock contention.
- **Preload requirement:** `wasm_run` raises 55000 unless `PRELOADED` (set from
  `process_shared_preload_libraries_in_progress` in `_PG_init`). Correct, though not unit-testable
  from inside a backend.
- **Deadline/cancel hygiene (H9):** `finish_deadline` reads the flag after disarming and clears
  only the cancel it raised, gated on no statement-timeout and no `ProcDiePending`.

---

## Tests that pass for the wrong reason / do not exercise the attack

| Test | Problem |
|------|---------|
| `rt_h7_pg_side_memory_capped` (redteam.rs:1726) | All payloads are plain top-level statements. It never opens a subtransaction, so it cannot see Finding 1 (the cap lifted mid-statement by a plpgsql `EXCEPTION` block). Passing here overstates A14. |
| `rt_pg_side_memory_default_cap` (redteam.rs:1274) | Same blind spot: `repeat(…)` with no subtransaction. |
| `rt_guest_sandbox_gucs_forced` / `rt_session_state_does_not_leak` (redteam.rs:297, 335) | Thorough on the GUCs they enumerate, but neither asserts `max_parallel_workers_per_gather` is constrained (Finding 2); nothing in the suite exercises a parallel plan. |
| `rt_nested_run_refused` (redteam.rs:1205) | With `search_path='"$user"'`, an unqualified `wasm_run` fails name resolution ("function wasm_run(…) does not exist"), not the `IN_GUEST`/denylist guard; the qualified cases in `rt_nested_run_via_cached_definer` are the ones that actually test the guard. |
| `rt_h9_stale_cancel_after_deadline` (redteam.rs:1785) | Relies on `lpad()` being planner-folded and on a specific CFI-free window; it asserts the safe outcome but is timing-dependent, so a green result does not strongly prove the window is closed. |

---

## Reproduction

Scripts (not committed) in the reviewer scratchpad `scratchpad/review2/`: `initdb.sh` (scratch
cluster), `fixtures.sql` / `funcs.sql` / `boom.sql` (roles, `safeside_test.*`, helper functions),
`mk.py` (builds a count/echo guest from one SQL string via `wat2wasm`), `run.sh` (invokes
`wasm_run` and reads `safeside_test.sink`), `poll.sh` (samples `pg_stat_activity`). The Finding 1
exploit needs only a plpgsql function with a `BEGIN … EXCEPTION … END` block that allocates, called
from a one-statement guest, with `pg_safeside.max_sql_memory_mb` smaller than the allocation.
