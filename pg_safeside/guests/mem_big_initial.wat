;; Initial memory of 2000 pages (125MB) exceeds the default 64MB limit: instantiation must fail.
(module
  (memory (export "memory") 2000)
  (func (export "run") (result i64) (i64.const 1)))
