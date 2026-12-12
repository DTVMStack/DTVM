;; The zero-page memory traps until memory.grow exposes a page.

(module
  (memory 0 1)
  (func (export "read") (result i32)
    i32.const 0
    i32.load8_u)
  (func (export "grow") (result i32)
    i32.const 1
    memory.grow))
(assert_trap (invoke "read") "error_code: 90007\nerror_msg: OutOfBoundsMemory")
(assert_return (invoke "grow") (i32.const 0))
(assert_return (invoke "read") (i32.const 0))
(assert_return (invoke "grow") (i32.const -1))

(module
  (memory 0 0)
  (func (export "grow") (result i32)
    i32.const 1
    memory.grow)
  (func (export "size") (result i32)
    memory.size))
(assert_return (invoke "grow") (i32.const -1))
(assert_return (invoke "size") (i32.const 0))
