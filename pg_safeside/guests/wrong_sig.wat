;; Entry points with unsupported signatures, plus non-function exports.
(module
  (memory (export "memory") 1)
  (global (export "g") i32 (i32.const 5))
  (func (export "run_param") (param i32) (result i64) (i64.const 1))
  (func (export "run_f32") (result f32) (f32.const 1))
  (func (export "run_two") (result i64 i64) (i64.const 1) (i64.const 2)))
