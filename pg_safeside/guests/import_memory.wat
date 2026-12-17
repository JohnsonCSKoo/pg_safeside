;; Imports a memory from the host: no such import exists.
(module
  (import "env" "memory" (memory 1))
  (func (export "run") (result i64) (i64.const 1)))
