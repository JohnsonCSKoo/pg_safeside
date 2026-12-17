;; Runs SQL (typically an INSERT), then traps. Everything must roll back.
(module
  (import "env" "sys_sql" (func $sql (param i32 i32) (result i64)))
  (memory (export "memory") 4)
  (data (i32.const 1024) "@SQL@")
  (func (export "run") (result i64)
    (drop (call $sql (i32.const 1024) (i32.const @LEN@)))
    unreachable))
