# Freestanding wasm32 port of MicroPython for the pg_safeside guest ABI.
# Driven by ../build.sh; expects TOP (MicroPython checkout), WASI_SDK and BUILD in the environment.
include $(TOP)/py/mkenv.mk

QSTR_DEFS = qstrdefsport.h
MICROPY_ROM_TEXT_COMPRESSION ?= 1

include $(TOP)/py/py.mk
include $(TOP)/extmod/extmod.mk

CC  = $(WASI_SDK)/bin/clang --target=wasm32-wasip1
CPP = $(CC) -E
LD  = $(WASI_SDK)/bin/wasm-ld
SIZE = $(WASI_SDK)/bin/llvm-size
SYSROOT = $(WASI_SDK)/share/wasi-sysroot

INC += -I. -I$(TOP) -I$(BUILD)

# -mexception-handling + -wasm-enable-sjlj lowers setjmp/longjmp (used by MICROPY_NLR_SETJMP) to
# wasm exceptions; the runtime (libsetjmp.a: __wasm_setjmp, __wasm_longjmp, tag __c_longjmp) is self contained.
# NLR=abort (default): every raised exception ends the run (no unwinding; works with the host).
# NLR=sjlj: wasi-sdk setjmp/longjmp via the wasm exceptions proposal. The host (Wasmtime config
# without exceptions) rejects that module, kept only to document the experiment.
NLR ?= abort
ifeq ($(NLR),sjlj)
WASMFLAGS = -mexception-handling -mllvm -wasm-enable-sjlj -mbulk-memory
LIBS = $(SYSROOT)/lib/wasm32-wasip1/libsetjmp.a
CFLAGS += -DPOC_NLR_SJLJ
else
WASMFLAGS = -mbulk-memory
INC += -I$(CURDIR)/shim_abort
LIBS =
endif
CFLAGS += $(INC) -Wall -Wno-unused-function -std=c99 $(WASMFLAGS) -Os -DNDEBUG -fno-builtin-printf
CFLAGS += -fdata-sections -ffunction-sections
CFLAGS += -DPOC_HEAP_BYTES=$(HEAP_BYTES) -DPOC_STACK_LIMIT=$(STACK_LIMIT) -DPOC_STACK_BYTES=$(STACK_BYTES)

LDFLAGS += --no-entry --gc-sections --export=run --export=sys_alloc --export-memory \
           -z stack-size=$(STACK_BYTES) --stack-first

SRC_C = \
	main.c \
	shared/libc/printf.c \
	shared/runtime/stdout_helpers.c \

SRC_QSTR += main.c

# string0.c provides mem*/str*; -fno-builtin keeps clang from turning its loops back into memcpy calls.
$(BUILD)/shared/libc/string0.o: CFLAGS += -fno-builtin
SRC_C += shared/libc/string0.c

OBJ += $(PY_O)
OBJ += $(addprefix $(BUILD)/, $(SRC_C:.c=.o))
# The baked-in script lives in its own translation unit and is NOT part of SRC_QSTR, so changing
# the script never regenerates the qstr tables or recompiles the interpreter.
OBJ += $(BUILD)/script_data.o

all: $(BUILD)/guest.wasm

$(BUILD)/guest.wasm: $(OBJ)
	$(ECHO) "LINK $@"
	$(Q)$(LD) $(LDFLAGS) -o $@ $^ $(LIBS)

include $(TOP)/py/mkrules.mk

$(BUILD)/script_data.o: $(BUILD)/script_data.c
	$(ECHO) "CC script_data.c"
	$(Q)$(CC) $(CFLAGS) -c -o $@ $<
