;; The first failing operation decides the trap and the balance.
;; Spending the exact budget permits the next store to execute.
(module
  (memory 1 1)
  (data (i32.const 65535) "\2a")
  (func $charge (export "__instrumented_use_gas") (param i64))
  (func (export "write") (param i64 i32)
    (call $charge (local.get 0))
    (i32.store16 (local.get 1) (i32.const 0x1234))
    (call $charge (i64.const 1)))
  (func (export "write$gas") (param i64 i32) (result i64) (i64.const 0))
  (func (export "last") (result i32) (i32.load8_u (i32.const 65535))))

(assert_trap (invoke "write" (i64.const 10001) (i32.const 65535)) "error_code: 90099\nerror_msg: OutOfGas")
(assert_trap (invoke "write$gas" (i64.const 10001) (i32.const 65535)) "0")
(assert_trap (invoke "write" (i64.const 10000) (i32.const 65535)) "error_code: 90007\nerror_msg: OutOfBoundsMemory")
(assert_trap (invoke "write$gas" (i64.const 10000) (i32.const 65535)) "0")
(assert_trap (invoke "write" (i64.const 1) (i32.const 65535)) "error_code: 90007\nerror_msg: OutOfBoundsMemory")
(assert_trap (invoke "write$gas" (i64.const 1) (i32.const 65535)) "9999")
(assert_return (invoke "last") (i32.const 42))
;; A completed store remains visible when the following charge fails.
(assert_trap (invoke "write" (i64.const 10000) (i32.const 65534)) "error_code: 90099\nerror_msg: OutOfGas")
(assert_return (invoke "last") (i32.const 18))
