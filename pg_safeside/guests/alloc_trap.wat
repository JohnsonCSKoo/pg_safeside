;; sys_alloc traps.
(module
  (import "env" "sys_sql" (func $sql (param i32 i32) (result i64)))
  (memory (export "memory") 1)
  (data (i32.const 1024) "SELECT 1")
  (func (export "@ALLOC@") (param i32) (result i32) unreachable)
  (func (export "run") (result i64)
    (call $sql (i32.const 1024) (i32.const 8))))
