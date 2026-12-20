#!/bin/bash
# build.sh <script.py> <out.wasm>
# Bakes a Python script into the MicroPython guest module for pg_safeside.
# Environment (defaults match the PoC machine): MPY_WORK (checkout + wasi-sdk), HEAP_BYTES, STACK_BYTES.
# Only the baked-in script object is rebuilt when just the script changes; run `build.sh --setup` once
# to download wasi-sdk and MicroPython. `build.sh --clean` removes the build directory.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
MPY_WORK="${MPY_WORK:-$HOME/wasmlab/mpy}"
WASI_SDK="${WASI_SDK:-$MPY_WORK/wasi-sdk-35.0-x86_64-linux}"
TOP="${TOP:-$MPY_WORK/mp}"
BUILD="${BUILD:-$MPY_WORK/build}"
HEAP_BYTES="${HEAP_BYTES:-3145728}"       # 3 MiB static GC heap (in .bss, costs no module bytes)
STACK_BYTES="${STACK_BYTES:-131072}"      # shadow stack
STACK_LIMIT="${STACK_LIMIT:-98304}"       # MicroPython recursion limit (bytes of C stack)

if [ "${1:-}" = "--setup" ]; then
  mkdir -p "$MPY_WORK"; cd "$MPY_WORK"
  [ -d "$WASI_SDK" ] || { curl -sL -o wasi-sdk.tgz https://github.com/WebAssembly/wasi-sdk/releases/download/wasi-sdk-35/wasi-sdk-35.0-x86_64-linux.tar.gz; tar xzf wasi-sdk.tgz; }
  [ -d "$TOP" ] || git clone -q --depth 1 --branch v1.29.0 https://github.com/micropython/micropython.git "$TOP"
  exit 0
fi
if [ "${1:-}" = "--clean" ]; then rm -rf "$BUILD"; exit 0; fi

SCRIPT="${1:?usage: build.sh <script.py> <out.wasm>}"
OUT="${2:?usage: build.sh <script.py> <out.wasm>}"
[ -d "$WASI_SDK" ] && [ -d "$TOP" ] || { echo "run build.sh --setup first"; exit 1; }

mkdir -p "$BUILD"
python3 "$HERE/bake.py" "$SCRIPT" "$BUILD/script_data.c"
make -C "$HERE/port" -j"$(nproc)" TOP="$TOP" BUILD="$BUILD" WASI_SDK="$WASI_SDK" \
     NLR="${NLR:-abort}" HEAP_BYTES="$HEAP_BYTES" STACK_BYTES="$STACK_BYTES" STACK_LIMIT="$STACK_LIMIT" "$BUILD/guest.wasm"

cp "$BUILD/guest.wasm" "$OUT.raw"
if command -v wasm-opt >/dev/null && [ "${NO_OPT:-0}" != 1 ]; then
  # wasm-opt 108 predates exnref; it is only run if it understands the module (see README).
  wasm-opt -Oz --enable-bulk-memory "$OUT.raw" -o "$OUT" 2>/dev/null || cp "$OUT.raw" "$OUT"
else
  cp "$OUT.raw" "$OUT"
fi
ls -l "$OUT.raw" "$OUT" | awk '{print $5, $9}'
