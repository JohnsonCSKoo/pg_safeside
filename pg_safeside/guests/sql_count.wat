;; Runs one SQL statement (substituted into @SQL@, length @LEN@) and returns the sys_sql result.
;; No sys_alloc export: the host returns the row count (SPI_processed).
(module
  (import "env" "sys_sql" (func $sql (param i32 i32) (result i64)))
  (memory (export "memory") 4)
  (data (i32.const 1024) "@SQL@")
  (func (export "run") (result i64)
    (call $sql (i32.const 1024) (i32.const @LEN@))))
