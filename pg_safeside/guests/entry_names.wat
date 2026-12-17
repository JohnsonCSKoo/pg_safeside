;; Exports with names that the entry-name validation must refuse (only "run" is valid).
(module
  (func (export "run") (result i64) (i64.const 1))
  (func (export "bad name") (result i64) (i64.const 2))
  (func (export "a;b") (result i64) (i64.const 3))
  (func (export "1abc") (result i64) (i64.const 4))
  (func (export "ru-n") (result i64) (i64.const 5))
  (func (export "ru'n") (result i64) (i64.const 6))
  (func (export "run\n") (result i64) (i64.const 7)))
