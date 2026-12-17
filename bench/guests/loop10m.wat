;; CPU loop, 10,000,000 iterations, no SQL. Returns the iteration count.
(module
  (func (export "run") (result i64)
    (local $i i64)
    (local $acc i64)
    (loop $l
      (local.set $acc (i64.add (local.get $acc) (i64.xor (local.get $i) (i64.const 0x9e3779b9))))
      (local.set $i (i64.add (local.get $i) (i64.const 1)))
      (br_if $l (i64.lt_u (local.get $i) (i64.const 10000000))))
    (local.get $i)))
