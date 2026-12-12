;; Check bounds, gas, and memory contents before and after growth on one instance.
;; The runtime caps this memory at 256 pages.

(module
  (memory 1)
  (data (i32.const 5) "*")
  (func $gas (export "__instrumented_use_gas") (param i64))
  (func (export "load") (param i32) (result i32)
    (call $gas (i64.const 17))
    local.get 0
    i32.load8_u)
  (func (export "store") (param i32) (param i32)
    (call $gas (i64.const 19))
    local.get 0
    local.get 1
    i32.store)
  (func (export "grow") (param i32) (result i32)
    (call $gas (i64.const 23))
    local.get 0
    memory.grow)
  (func (export "grow$gas") (param i32) (result i64) (i64.const 0))
  (func (export "size") (result i32)
    memory.size)
  (func (export "load$gas") (param i32) (result i64) (i64.const 0))
  (func (export "store$gas") (param i32 i32) (result i64) (i64.const 0)))
(assert_return (invoke "load" (i32.const 5)) (i32.const 42))
(assert_return (invoke "size") (i32.const 1))
(assert_trap (invoke "load" (i32.const 65536)) "error_code: 90007\nerror_msg: OutOfBoundsMemory")
(assert_trap (invoke "load$gas" (i32.const 65536)) "9983")
(assert_trap (invoke "store" (i32.const 65535) (i32.const 42)) "error_code: 90007\nerror_msg: OutOfBoundsMemory")
(assert_trap (invoke "store$gas" (i32.const 65535) (i32.const 42)) "9981")
(assert_return (invoke "load" (i32.const 65535)) (i32.const 0))
(assert_return (invoke "grow" (i32.const 1)) (i32.const 1))
(assert_return (invoke "load" (i32.const 65536)) (i32.const 0))
(assert_return (invoke "store" (i32.const 65535) (i32.const 107)))
(assert_return (invoke "load" (i32.const 65535)) (i32.const 107))
(assert_return (invoke "load" (i32.const 5)) (i32.const 42))
(assert_return (invoke "grow" (i32.const 254)) (i32.const 2))
(assert_return (invoke "size") (i32.const 256))
(assert_return (invoke "grow" (i32.const 1)) (i32.const -1))
(assert_return (invoke "size") (i32.const 256))
;; Growth by zero still succeeds at the cap. Neither overflow nor rejection
;; changes the page count or the existing bytes. Both consume the charge.
(assert_return (invoke "grow" (i32.const 0)) (i32.const 256))
(assert_return (invoke "grow$gas" (i32.const 0)) (i64.const 9977))
(assert_return (invoke "grow" (i32.const -1)) (i32.const -1))
(assert_return (invoke "grow$gas" (i32.const -1)) (i64.const 9977))
(assert_return (invoke "grow$gas" (i32.const 1)) (i64.const 9977))
(assert_return (invoke "size") (i32.const 256))
(assert_return (invoke "load" (i32.const 65535)) (i32.const 107))
(assert_return (invoke "load" (i32.const 16777215)) (i32.const 0))
(assert_trap (invoke "load" (i32.const 16777216)) "error_code: 90007\nerror_msg: OutOfBoundsMemory")
(assert_trap (invoke "load$gas" (i32.const 16777216)) "9983")
