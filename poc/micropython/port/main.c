// pg_safeside guest: MicroPython running a baked-in script.
//
// ABI (see docs/ARCHITECTURE.md section 4):
//   import  env.sys_sql(ptr, len) -> i64   the only import
//   export  memory, run() -> i64, sys_alloc(n) -> i32
// The Python builtin `_sql(str) -> str` calls sys_sql and returns the JSON text the host copied
// in through sys_alloc. The prelude in script_data.c wraps it as sql(str) -> list of dict (json).
#include <stdint.h>
#include <string.h>

#include "py/builtin.h"
#include "py/compile.h"
#include "py/runtime.h"
#include "py/gc.h"
#include "py/stackctrl.h"
#include "py/mperrno.h"

__attribute__((import_module("env"), import_name("sys_sql")))
extern int64_t sys_sql(const char *ptr, uint32_t len);

extern const char poc_prelude[];
extern const char poc_script[];

// ---- memory -----------------------------------------------------------------------------------
static char heap[POC_HEAP_BYTES] __attribute__((aligned(16)));

// The C stack of a wasm module lives in linear memory, but values held in wasm locals/operand stack
// are invisible to a conservative scan. A collection could therefore free live objects. Until the
// heap can be scanned safely (e.g. GC only at a known point), collection is disabled: the heap is a
// bump-like arena that raises MemoryError when it is exhausted.
void gc_collect(void) {
}

// Host -> guest result buffer. Called by the host from inside sys_sql, so it must never raise a
// Python exception (that would longjmp across host frames): gc_alloc returns NULL on failure.
__attribute__((export_name("sys_alloc")))
void *sys_alloc(uint32_t n) {
    return gc_alloc(n ? n : 1, 0);
}

// ---- builtin _sql(str) -> str --------------------------------------------------------------------
static mp_obj_t poc_sql_raw(mp_obj_t q) {
    size_t n;
    const char *s = mp_obj_str_get_data(q, &n);
    int64_t r = sys_sql(s, (uint32_t)n);
    uint32_t ptr = (uint32_t)((uint64_t)r >> 32);
    uint32_t len = (uint32_t)r;
    mp_obj_t out = mp_obj_new_str((const char *)(uintptr_t)ptr, len);
    gc_free((void *)(uintptr_t)ptr);
    return out;
}
MP_DEFINE_CONST_FUN_OBJ_1(poc_sql_raw_obj, poc_sql_raw);

// ---- running the script -------------------------------------------------------------------------
// An uncaught Python exception aborts the whole run: ask the host to run a statement that errors
// with the exception text (SQLSTATE 22P02, "PyErr: ..."), which rolls the transaction back. If
// that somehow returns, trap.
static void fail_with(const char *msg, size_t len) {
    static char sql[300];
    const char *pre = "SELECT ('PyErr: ";
    size_t n = strlen(pre);
    memcpy(sql, pre, n);
    size_t m = len < 200 ? len : 200;
    for (size_t i = 0; i < m; i++) {
        char c = msg[i];
        sql[n++] = (c == 0x27 || c == 0x5c || (unsigned char)c < 32 || (unsigned char)c > 126) ? ' ' : c;
    }
    const char *post = "')::int";
    memcpy(sql + n, post, 7);
    n += 7;
    (void)sys_sql(sql, (uint32_t)n);
    __builtin_trap();
}

static bool aborting;

static void abort_with_exception(mp_obj_t exc) {
    if (aborting) {
        __builtin_trap();  // exception while reporting an exception
    }
    aborting = true;
    mp_stack_set_limit(POC_STACK_BYTES - 6144);  // headroom to print the exception even after a stack overflow
    vstr_t err;
    vstr_init(&err, 128);
    mp_print_t pr = {&err, (mp_print_strn_t)vstr_add_strn};
    mp_obj_print_exception(&pr, exc);
    fail_with(err.buf, err.len);
}

#ifndef POC_NLR_SJLJ
// See port/shim_abort/setjmp.h: nlr_jump lands here with the jmp_buf of the innermost handler.
#include <stddef.h>
_Noreturn void longjmp(int *b, int v) {
    (void)v;
    nlr_buf_t *top = (nlr_buf_t *)((char *)b - offsetof(nlr_buf_t, jmpbuf));
    abort_with_exception(MP_OBJ_FROM_PTR(top->ret_val));
    __builtin_trap();
}
#endif

static void exec_src(const char *src, vstr_t *err, bool *ok) {
    nlr_buf_t nlr;
    if (nlr_push(&nlr) == 0) {
        mp_lexer_t *lex = mp_lexer_new_from_str_len(MP_QSTR__lt_stdin_gt_, src, strlen(src), 0);
        qstr source_name = lex->source_name;
        mp_parse_tree_t pt = mp_parse(lex, MP_PARSE_FILE_INPUT);
        mp_obj_t fn = mp_compile(&pt, source_name, false);
        mp_call_function_0(fn);
        nlr_pop();
        *ok = true;
    } else {
        (void)err;
        abort_with_exception(MP_OBJ_FROM_PTR(nlr.ret_val));
        *ok = false;
    }
}

__attribute__((export_name("run")))
int64_t run(void) {
    mp_stack_ctrl_init();
    mp_stack_set_limit(POC_STACK_LIMIT);
    gc_init(heap, heap + sizeof(heap));
    mp_init();

    // vstr data must outlive nothing after we trap; keep it in the heap.
    vstr_t err;
    vstr_init(&err, 128);
    bool ok;
    exec_src(poc_prelude, &err, &ok);
    if (ok) {
        exec_src(poc_script, &err, &ok);
    }
    if (!ok) {
        __builtin_trap();
    }

    int64_t ret = 0;
    nlr_buf_t nlr;
    if (nlr_push(&nlr) == 0) {
        mp_obj_t v = mp_load_global(MP_QSTR_result);
        if (mp_obj_is_int(v)) {
            ret = mp_obj_get_int(v);
        }
        nlr_pop();
    }
    return ret;
}

// ---- porting layer ------------------------------------------------------------------------------
mp_lexer_t *mp_lexer_new_from_file(qstr filename) {
    mp_raise_OSError(MP_ENOENT);
}

mp_import_stat_t mp_import_stat(const char *path) {
    return MP_IMPORT_STAT_NO_EXIST;
}

mp_uint_t mp_hal_stdout_tx_strn(const char *str, mp_uint_t len) {
    (void)str;
    return len;  // print() output is discarded
}

void nlr_jump_fail(void *val) {
    abort_with_exception(MP_OBJ_FROM_PTR(val));
    __builtin_trap();
}

void MP_NORETURN __fatal_error(const char *msg) {
    __builtin_trap();
}

#ifndef NDEBUG
void MP_WEAK __assert_func(const char *file, int line, const char *func, const char *expr) {
    __builtin_trap();
}
#endif

// open() exists (io needs the symbol) but there is no file system in the guest.
static mp_obj_t poc_open(size_t n_args, const mp_obj_t *args, mp_map_t *kwargs) {
    (void)n_args; (void)args; (void)kwargs;
    mp_raise_OSError(MP_EPERM);
}
MP_DEFINE_CONST_FUN_OBJ_KW(mp_builtin_open_obj, 1, poc_open);
