# MicroPython guest for pg_safeside (proof of concept)

MicroPython v1.29.0 compiled to a freestanding wasm32 module that satisfies the `wasm_run` contract:
one import (`env.sys_sql`), exports `memory`, `run` (`() -> i64`) and `sys_alloc`. A Python script is
baked into the module at build time; `sql("...")` calls `sys_sql`, parses the JSON result and returns a
list of dicts (all values are strings or `None`, like the host's JSON).

Status: works end to end on the bench cluster, with two significant limits (below).

## Layout

| File | Purpose |
|---|---|
| `build.sh` | `build.sh <script.py> <out.wasm>`; `--setup` downloads wasi-sdk 35 and MicroPython into `~/wasmlab/mpy`; `--clean` |
| `bake.py`, `prelude.py` | embed the user script (and the `sql()` wrapper) as byte arrays in `script_data.c`; only that object is rebuilt when the script changes |
| `port/` | the port: `Makefile`, `mpconfigport.h`, `main.c` (host glue), `shim_abort/setjmp.h` |
| `scripts/*.py` | the demo scripts |
| `test.sh`, `test.sql`, `timing.sql` | build all demo scripts and run them against the bench cluster |

## Rebuild and run

On Linux or WSL, from this directory. `test.sh` also needs the benchmark cluster
(see [bench/README.md](../../bench/README.md)), run as its owner. It drops and recreates schema `x` and truncates
`os.audit` there, so never point it at a database you care about.

    ./build.sh --setup             # once: downloads wasi-sdk and MicroPython to ~/wasmlab/mpy
    ./build.sh my.py /tmp/my.wasm
    ./test.sh                      # build and run all demos

Then, as a superuser (`pg_read_binary_file` needs it), with the server able to read the file:
`SELECT wasm_run(pg_read_binary_file('/tmp/my.wasm'), 'run', 1000000000);`
The script sets the integer global `result`; it is returned as `"result"` in the jsonb.

Tuning (environment): `HEAP_BYTES` (default 3 MiB static GC heap in `.bss`, costs no module bytes but
counts towards the initial linear memory), `STACK_BYTES` (shadow stack, 128 KiB), `NLR=abort|sjlj`.
Host: wasi-sdk's clang 23 (compiler and `wasm-ld`; no libc is linked, only headers), `wasm-opt -Oz` (binaryen 108).

## Design

- Freestanding: compiled with `--target=wasm32-wasip1` only to get the headers, linked with `wasm-ld --no-entry`
  and no crt/libc. mem*/str* come from `shared/libc/string0.c`, printf from `shared/libc/printf.c`.
- Modules: `json` (needs `io.StringIO`), `io`, builtins. No `os`, `sys`, `time`, no file system; `open()` exists and always raises `OSError`.
- No float. Longints are enabled (mpz).
- `sys_alloc` allocates from the MicroPython heap with `gc_alloc` (never raises); `_sql()` copies the JSON into a `str` and frees the block.
- An uncaught Python exception makes `run` call `sys_sql` once more with `SELECT ('PyErr: <text>')::int`, so the
  exception text shows up in the Postgres error (SQLSTATE 22P02) and the whole run rolls back. This is a PoC
  side channel for diagnostics, not a stable interface.

## Limits you must know about

1. **Every raised Python exception is fatal, even if the script catches it.** MicroPython's NLR needs setjmp/longjmp.
   - `NLR=sjlj` (wasi-sdk `-mexception-handling -mllvm -wasm-enable-sjlj` + `libsetjmp.a`) builds a module with exactly one import (the
     `__c_longjmp` tag is defined, not imported) but it uses the exceptions proposal, and the host's Wasmtime config rejects it:
     `pg_safeside: invalid module: failed to parse WebAssembly module: exceptions proposal not enabled`.
   - The default `NLR=abort` replaces `setjmp` by a constant 0 and `longjmp` by "print the exception, error out". Normal code
     works (every function call does `nlr_push`); `try/except` never catches. Real semantics would need either the host to enable
     wasm exceptions (`Config::wasm_exceptions(true)`, a separate change that needs its own security review) or an Asyncify based setjmp/longjmp (binaryen has `--asyncify`; not attempted).
2. **No garbage collection.** C locals that live in wasm locals are invisible to a conservative stack scan, so
   `gc_collect()` is a no-op. The 3 MiB heap is therefore an arena: a script that allocates more than 3 MiB in total gets
   `MemoryError`, even if most of it is garbage.

## Results

One `test.sh` run on the benchmark cluster (2026-12-20, PostgreSQL 17.12). Module size: about 134 KB after `wasm-opt -Oz`.

| Demo | Outcome |
|---|---|
| Insert and select; 100 inserts and a multi-row result | Committed, audit row written |
| `1 // 0`, also inside `try/except` | `22P02` with `PyErr: ZeroDivisionError`, 0 rows left |
| Insert into a missing table | `42P01`, 0 rows left |
| `open('/etc/passwd')` | `22P02` with `PyErr: OSError`, 0 rows left |
| `import os`, `import sys` | `22P02` with `PyErr: ImportError`, 0 rows left |
| Infinite loop | `54000` (fuel), or `57014` when `max_runtime_ms` is lowered to 500 |
| 200 MB allocation, or filling the heap in a loop | `22P02` with `PyErr: MemoryError` |
| Module with an 80 MB initial heap | `53200` (over `max_memory_mb`) |
| Unbounded recursion | `22P02` with `PyErr: RuntimeError` |
| Read a table the guest role has no grant on | `42501`, 0 rows left |

Timing in a fresh connection: first call 334 ms (compiles the module), next four calls 1.0 to 1.2 ms.
