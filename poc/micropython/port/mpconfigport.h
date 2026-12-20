// pg_safeside guest port: freestanding wasm32, no OS, no stdio, no float.
#include <stdint.h>

#define MICROPY_CONFIG_ROM_LEVEL            (MICROPY_CONFIG_ROM_LEVEL_CORE_FEATURES)
#define MICROPY_ENABLE_COMPILER             (1)
#define MICROPY_ENABLE_GC                   (1)
#define MICROPY_ENABLE_EXTERNAL_IMPORT      (0)
#define MICROPY_HELPER_REPL                 (0)
#define MICROPY_REPL_EVENT_DRIVEN           (0)
#define MICROPY_MODULE_FROZEN_MPY           (0)
#define MICROPY_ALLOC_PATH_MAX              (64)
#define MICROPY_ALLOC_PARSE_CHUNK_INIT      (64)
#define MICROPY_ERROR_REPORTING             (MICROPY_ERROR_REPORTING_NORMAL)
#define MICROPY_STACK_CHECK                 (1)
#define MICROPY_LONGINT_IMPL                (MICROPY_LONGINT_IMPL_MPZ)
#define MICROPY_FLOAT_IMPL                  (MICROPY_FLOAT_IMPL_NONE)
#define MICROPY_PY_BUILTINS_FLOAT           (0)
#define MICROPY_PY_BUILTINS_COMPLEX         (0)

// Optional modules: only json (to decode sys_sql results), collections, no os/sys/io/time.
#define MICROPY_PY_SYS                      (0)
#define MICROPY_PY_JSON                     (1)
#define MICROPY_PY_JSON_SEPARATORS          (0)
#define MICROPY_PY_IO                       (1)
#define MICROPY_PY_IO_IOBASE                (0)
#define MICROPY_PY_IO_FILEIO                (0)
#define MICROPY_PY_IO_BYTESIO               (1)
#define MICROPY_PY_BUILTINS_INPUT           (0)
#define MICROPY_PY_BUILTINS_HELP            (0)
#define MICROPY_PY_BUILTINS_EXECEXEC        (0)
#define MICROPY_PY_SELECT                   (0)
#define MICROPY_USE_INTERNAL_PRINTF         (1)

// sql_raw(str) -> str, a builtin backed by the sys_sql import (see main.c).
extern const struct _mp_obj_fun_builtin_fixed_t poc_sql_raw_obj;
#define MICROPY_PORT_BUILTINS \
    { MP_ROM_QSTR(MP_QSTR__sql), MP_ROM_PTR(&poc_sql_raw_obj) },

typedef long mp_off_t;
#include <alloca.h>

#define MICROPY_HW_BOARD_NAME "pg_safeside"
#define MICROPY_HW_MCU_NAME "wasm32"

#define MP_STATE_PORT MP_STATE_VM
