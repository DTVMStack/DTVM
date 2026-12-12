;; Verify that X86CgLoopOpt (wide-constant and pure-extension hoisting plus loop
;; alignment) preserves exact dWasm gas accounting, trap order, surviving state,
;; and post-trap recovery.
(module
  (global $state (mut i64) (i64.const 0))
  (func $gas (export "__instrumented_use_gas") (param i64))

  ;; Loop with gas charge, wide 64-bit constant, loop-invariant i64.extend_i32_u,
  ;; and a trapping division inside the body.
  (func (export "loop_div_gas") (param $n i32) (param $d i32) (result i64)
    (local $i i64)
    (local $acc i64)
    (block $done
      (loop $L
        (call $gas (i64.const 13))
        (br_if $done (i64.ge_u (local.get $i) (i64.extend_i32_u (local.get $n))))
        (local.set $acc
          (i64.add
            (local.get $acc)
            (i64.mul
              (i64.extend_i32_s (i32.div_s (i32.const 100) (local.get $d)))
              (i64.const -7046029254386353131))))
        (global.set $state (local.get $acc))
        (local.set $i (i64.add (local.get $i) (i64.const 1)))
        (br $L)))
    (local.get $acc))
  (func (export "loop_div_gas$gas") (param i32) (param i32) (result i64) (i64.const 0))

  ;; Loop that runs out of gas on iteration 4 while using wide constants and
  ;; loop-invariant extensions.
  (func (export "loop_oog") (param $n i32) (result i64)
    (local $i i64)
    (local $acc i64)
    (block $done
      (loop $L
        (call $gas (i64.const 3000))
        (br_if $done (i64.ge_u (local.get $i) (i64.extend_i32_u (local.get $n))))
        (local.set $acc (i64.add (local.get $acc) (i64.const 0x123456789abcdef1)))
        (global.set $state (local.get $acc))
        (local.set $i (i64.add (local.get $i) (i64.const 1)))
        (br $L)))
    (local.get $acc))
  (func (export "loop_oog$gas") (param i32) (result i64) (i64.const 0))

  (func (export "state") (result i64)
    (global.get $state))
)

;; 0-trip loop charges gas once (10000 - 13 = 9987) and must NOT trap on d=0.
(assert_return (invoke "loop_div_gas" (i32.const 0) (i32.const 0)) (i64.const 0))
(assert_return (invoke "loop_div_gas$gas" (i32.const 0) (i32.const 0)) (i64.const 9987))
(assert_return (invoke "state") (i64.const 0))

;; 1-trip loop with d=0 charges gas once (9987) and traps on divide by zero.
(assert_trap (invoke "loop_div_gas" (i32.const 1) (i32.const 0)) "error_code: 90003\nerror_msg: integer divide by zero")
(assert_trap (invoke "loop_div_gas$gas" (i32.const 1) (i32.const 0)) "9987")
(assert_return (invoke "state") (i64.const 0))

;; Out-of-gas after 3 completed iterations (3*3000=9000 charged, 4th 3000 traps
;; leaving 0 gas and preserving the 3 completed global writes).
(assert_trap (invoke "loop_oog" (i32.const 10)) "error_code: 90099\nerror_msg: OutOfGas")
(assert_return (invoke "state") (i64.const 3935305402391370963))
(assert_trap (invoke "loop_oog$gas" (i32.const 10)) "0")

;; Recovery: subsequent normal invocation succeeds with exact gas accounting.
;; 2 iterations + 1 exit check = 3 * 13 = 39 gas -> 9961 left.
(assert_return (invoke "loop_div_gas" (i32.const 2) (i32.const 5)) (i64.const -5140009069810851000))
(assert_return (invoke "loop_div_gas$gas" (i32.const 2) (i32.const 5)) (i64.const 9961))
