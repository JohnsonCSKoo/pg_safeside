;; Calls sys_sql but does not export its memory: the host cannot read the SQL.
(module
  (import "env" "sys_sql" (func $sql (param i32 i32) (result i64)))
  (memory 1)
  (data (i32.const 1024) "SELECT 1")
  (func (export "run") (result i64)
    (call $sql (i32.const 1024) (i32.const 8))))
