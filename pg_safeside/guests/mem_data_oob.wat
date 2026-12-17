;; Data segment placed far beyond the 1-page memory: instantiation must fail.
(module
  (memory (export "memory") 1)
  (data (i32.const 100000000) "boom")
  (func (export "run") (result i64) (i64.const 1)))
