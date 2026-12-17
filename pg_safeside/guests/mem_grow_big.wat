;; One huge memory.grow (about 4GB).
(module
  (memory (export "memory") 1)
  (func (export "run") (result i64)
    (drop (memory.grow (i32.const 65000)))
    (i64.extend_i32_u (memory.size))))
