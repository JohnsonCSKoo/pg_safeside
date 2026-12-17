;; Calls sys_sql with attacker-chosen ptr/len (substituted as i32 literals). "SELECT 1" lives at 1024.
(module
  (import "env" "sys_sql" (func $sql (param i32 i32) (result i64)))
  (memory (export "memory") 1)
  (data (i32.const 1024) "SELECT 1")
  (func (export "run") (result i64)
    (call $sql (i32.const @PTR@) (i32.const @LEN@))))
