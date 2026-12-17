;; sys_alloc returns a hostile constant @RET@ (e.g. out-of-bounds pointer).
(module
  (import "env" "sys_sql" (func $sql (param i32 i32) (result i64)))
  (memory (export "memory") 1)
  (data (i32.const 1024) "SELECT 1 AS a, 2 AS b, 3 AS c")
  (func (export "@ALLOC@") (param i32) (result i32) (i32.const @RET@))
  (func (export "run") (result i64)
    (call $sql (i32.const 1024) (i32.const 29))))
