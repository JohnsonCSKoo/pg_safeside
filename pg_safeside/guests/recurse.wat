;; Unbounded recursion: must trap with stack overflow.
(module
  (func $f (param i32) (result i32)
    (i32.add (call $f (i32.add (local.get 0) (i32.const 1))) (i32.const 1)))
  (func (export "run") (result i64)
    (i64.extend_i32_u (call $f (i32.const 0)))))
