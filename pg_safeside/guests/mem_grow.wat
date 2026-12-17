;; Grows memory one page at a time until growth fails. Must trap (53200), not return.
(module
  (memory (export "memory") 1)
  (func (export "run") (result i64)
    (loop $l
      (br_if $l (i32.ne (memory.grow (i32.const 1)) (i32.const -1))))
    (i64.extend_i32_u (memory.size))))
