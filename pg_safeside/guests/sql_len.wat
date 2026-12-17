;; Runs one SQL statement; exports sys_alloc (bump allocator) so the host writes the JSON result.
;; Returns (ptr<<32)|len as given by the host.
(module
  (import "env" "sys_sql" (func $sql (param i32 i32) (result i64)))
  (memory (export "memory") 4)
  (global $bump (mut i32) (i32.const 20000))
  (data (i32.const 1024) "@SQL@")
  (func (export "@ALLOC@") (param $n i32) (result i32)
    (local $p i32)
    (local.set $p (global.get $bump))
    (global.set $bump (i32.add (local.get $p) (local.get $n)))
    (local.get $p))
  (func (export "run") (result i64)
    (call $sql (i32.const 1024) (i32.const @LEN@))))
