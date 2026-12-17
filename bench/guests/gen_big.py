#!/usr/bin/env python3
"""Generate big.wat: many medium-size functions, ~100 KB once assembled. run() returns 42.
usage: gen_big.py <n_funcs> <ops_per_func> > big.wat"""
import sys
nf = int(sys.argv[1]); ops = int(sys.argv[2])
out = ['(module', '  (memory 1)']
for f in range(nf):
    out.append(f'  (func $f{f} (param i64) (result i64) (local i64 i64)')
    out.append('    (local.set 1 (local.get 0))')
    for k in range(ops):
        c = (f * 7919 + k * 104729) % 100003 + 1
        m = k % 5
        if m == 0:
            out.append(f'    (local.set 2 (i64.add (local.get 1) (i64.const {c})))')
        elif m == 1:
            out.append(f'    (local.set 1 (i64.xor (local.get 2) (i64.mul (local.get 1) (i64.const {c}))))')
        elif m == 2:
            out.append(f'    (i64.store offset={(c % 1000) * 8} (i32.const 0) (local.get 2))')
        elif m == 3:
            out.append(f'    (local.set 2 (i64.add (local.get 2) (i64.load offset={(c % 1000) * 8} (i32.const 0))))')
        else:
            out.append(f'    (if (i64.gt_u (local.get 1) (i64.const {c})) (then (local.set 1 (i64.rotl (local.get 1) (i64.const {c % 63})))))')
    out.append('    (i64.add (local.get 1) (local.get 2)))')
out.append('  (func (export "run") (result i64)')
out.append('    (local $a i64)')
for f in range(0, nf, 16):
    out.append(f'    (local.set $a (call $f{f} (local.get $a)))' if False else f'    (drop (call $f{f} (i64.const {f})))')
out.append('    (i64.const 42)))')
print('\n'.join(out))
