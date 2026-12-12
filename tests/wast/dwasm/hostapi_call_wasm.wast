;; Host APIs must reject re-entry through either a direct or an indirect call.
;; The caller must stop at the error, and the instance must remain callable.

(module
  (type $target (func (param i32)))
  (func $call_wasm (import "spectest" "call_wasm") (type $target))
  (table 2 funcref)
  (elem (i32.const 0) $call_wasm $local_target)
  (global $state (mut i32) (i32.const 0))
  (func $local_target (type $target)
    local.get 0
    global.set $state)
  (func $direct
    i32.const 1
    call $call_wasm)
  (func (export "test")
    call $direct
    i32.const 99
    global.set $state)
  (func (export "test_indirect")
    i32.const 1
    i32.const 0
    call_indirect (type $target)
    i32.const 99
    global.set $state)
  (func (export "guest_indirect")
    i32.const 42
    i32.const 1
    call_indirect (type $target))
  (func (export "state") (result i32)
    global.get $state))

(assert_trap (invoke "test") "error_code: 90100\nerror_msg: InvalidHostApiCallWasm")
(assert_return (invoke "state") (i32.const 0))
(assert_trap (invoke "test_indirect") "error_code: 90100\nerror_msg: InvalidHostApiCallWasm")
(assert_return (invoke "state") (i32.const 0))
(assert_return (invoke "guest_indirect"))
(assert_return (invoke "state") (i32.const 42))
