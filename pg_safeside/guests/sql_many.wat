;; Calls sys_sql @N@ times with the same statement; returns the call count.
(module
  (import "env" "sys_sql" (func $sql (param i32 i32) (result i64)))
  (memory (export "memory") 1)
  (data (i32.const 1024) "@SQL@")
  (func (export "run") (result i64)
    (local $i i32)
    (loop $l
      (drop (call $sql (i32.const 1024) (i32.const @LEN@)))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $l (i32.lt_u (local.get $i) (i32.const @N@))))
    (i64.extend_i32_u (local.get $i))))
