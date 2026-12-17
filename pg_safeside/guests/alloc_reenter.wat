;; sys_alloc re-enters sys_sql while the host is in the middle of the outer sys_sql call.
(module
  (import "env" "sys_sql" (func $sql (param i32 i32) (result i64)))
  (memory (export "memory") 1)
  (data (i32.const 1024) "SELECT 1")
  (func (export "@ALLOC@") (param i32) (result i32)
    (drop (call $sql (i32.const 1024) (i32.const 8)))
    (i32.const 16384))
  (func (export "run") (result i64)
    (call $sql (i32.const 1024) (i32.const 8))))
