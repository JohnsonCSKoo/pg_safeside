(module
  (import "env" "sys_sql" (func $sql (param i32 i32) (result i64)))
  (import "env" "other" (func $other))
  (memory (export "memory") 1)
  (func (export "run") (result i64) (call $other) (i64.const 1)))
