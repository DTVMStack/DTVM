;; The harness gives each invocation 10000 gas. A failed charge prevents the
;; next guest instruction and leaves zero gas behind.

(module
  (global $state (mut i32) (i32.const 0))
  (func $gas (export "__instrumented_use_gas") (param i64))
  (func (export "test")
    (call $gas (i64.const 17))
    (call $gas (i64.const 9984))
    (global.set $state (i32.const 1)))
  (func (export "test$gas") (result i64) (i64.const 0))
  (func (export "state") (result i32)
    global.get $state))

(assert_trap (invoke "test") "error_code: 90099\nerror_msg: OutOfGas")
(assert_trap (invoke "test$gas") "0")
(assert_return (invoke "state") (i32.const 0))
