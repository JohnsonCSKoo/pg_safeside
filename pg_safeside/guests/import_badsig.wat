;; sys_sql imported with the wrong signature.
(module
  (import "env" "sys_sql" (func $sql (param i32) (result i32)))
  (memory (export "memory") 1)
  (func (export "run") (result i64) (i64.const 1)))
