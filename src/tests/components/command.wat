(component
  (core module (func (export "run") (result i32) i32.const 0))
  (core instance (instantiate 0))
  (alias core export 0 "run" (core func))
  (func (result (result)) (canon lift (core func 0)))
  (component
    (type (result))
    (type (func (result 0)))
    (import "import-func-run" (func (type 1)))
    (type (result))
    (type (func (result 2)))
    (export "run" (func 0) (func (type 3))))
  (instance (instantiate 0 (with "import-func-run" (func 0))))
  (export "wasi:cli/run@0.2.0" (instance 0)))
