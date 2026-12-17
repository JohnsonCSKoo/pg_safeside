;; Trivial guest: run() returns 42.
(module
  (func (export "run") (result i64) (i64.const 42)))
