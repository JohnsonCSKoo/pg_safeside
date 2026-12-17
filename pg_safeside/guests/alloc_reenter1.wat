;; sys_alloc re-enters sys_sql exactly once (guarded by $busy), while the host is inside the outer
;; sys_sql call. Then, like sql_echo.wat, inserts the JSON it received for the outer statement into
;; @T@.sink(j) so the test can check that the outer result was written intact.
;; @PREFIX@ = "INSERT INTO @T@.sink(j) VALUES ('" (length @PL@). The JSON must not contain a quote.
(module
  (import "env" "sys_sql" (func $sql (param i32 i32) (result i64)))
  (memory (export "memory") 4)
  (global $bump (mut i32) (i32.const 20000))
  (global $busy (mut i32) (i32.const 0))
  (data (i32.const 1024) "@SQL@")
  (data (i32.const 15500) "@PREFIX@")
  (data (i32.const 15700) "')")
  (func (export "@ALLOC@") (param $n i32) (result i32)
    (local $p i32)
    (if (i32.eqz (global.get $busy))
      (then
        (global.set $busy (i32.const 1))
        (drop (call $sql (i32.const 1024) (i32.const @LEN@)))))
    (local.set $p (global.get $bump))
    (global.set $bump (i32.add (local.get $p) (local.get $n)))
    (local.get $p))
  (func (export "run") (result i64)
    (local $r i64) (local $ptr i32) (local $len i32)
    (local.set $r (call $sql (i32.const 1024) (i32.const @LEN@)))
    (local.set $ptr (i32.wrap_i64 (i64.shr_u (local.get $r) (i64.const 32))))
    (local.set $len (i32.wrap_i64 (local.get $r)))
    (memory.copy (i32.const 150000) (i32.const 15500) (i32.const @PL@))
    (memory.copy (i32.add (i32.const 150000) (i32.const @PL@)) (local.get $ptr) (local.get $len))
    (memory.copy (i32.add (i32.add (i32.const 150000) (i32.const @PL@)) (local.get $len))
                 (i32.const 15700) (i32.const 2))
    (call $sql (i32.const 150000)
      (i32.add (i32.add (i32.const @PL@) (local.get $len)) (i32.const 2)))))
