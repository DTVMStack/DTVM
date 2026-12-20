;; Exercises Loop OSR under dWasm (gas metering, StackCost accounting,
;; memory bounds, and post-trap recovery). Spec harness initializes gas=10000.

(module
  (memory 1 2)
  (func $gas (export "__instrumented_use_gas") (param i64))

  ;; Private helper with counted loop + gas charge (cost 1/iter)
  (func $priv_gas_sum (param $n i32) (result i32)
    (local $i i32)
    (local $acc i32)
    (block $done
      (loop $L
        (call $gas (i64.const 1))
        (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
        (local.set $acc (i32.add (local.get $acc) (local.get $i)))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $L)))
    (local.get $acc))

  (func (export "gas_sum") (param $n i32) (result i32)
    (call $priv_gas_sum (local.get $n)))
  (func (export "gas_sum$gas") (param $n i32) (result i64) (i64.const 0))

  ;; Private helper with forward memory fill + gas charge (cost 1/iter)
  (func $priv_gas_fill (param $dst i32) (param $n i32) (param $v i32) (result i32)
    (local $i i32)
    (block $done
      (loop $L
        (call $gas (i64.const 1))
        (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
        (i32.store8 (i32.add (local.get $dst) (local.get $i)) (local.get $v))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $L)))
    (local.get $i))

  (func (export "gas_fill") (param $dst i32) (param $n i32) (param $v i32) (result i32)
    (call $priv_gas_fill (local.get $dst) (local.get $n) (local.get $v)))
  (func (export "gas_fill$gas") (param $dst i32) (param $n i32) (param $v i32) (result i64) (i64.const 0))
)

;; Cross OSR threshold across invocations within 10000 gas budget per call
(assert_return (invoke "gas_sum" (i32.const 9000)) (i32.const 40495500))
(assert_return (invoke "gas_sum" (i32.const 9000)) (i32.const 40495500))
(assert_return (invoke "gas_sum" (i32.const 9000)) (i32.const 40495500))
(assert_return (invoke "gas_sum" (i32.const 9000)) (i32.const 40495500))
(assert_return (invoke "gas_sum" (i32.const 9000)) (i32.const 40495500))
(assert_return (invoke "gas_sum" (i32.const 9000)) (i32.const 40495500))
(assert_return (invoke "gas_sum" (i32.const 9000)) (i32.const 40495500))
(assert_return (invoke "gas_sum" (i32.const 9000)) (i32.const 40495500))
(assert_return (invoke "gas_fill" (i32.const 0) (i32.const 9000) (i32.const 9)) (i32.const 9000))
(assert_return (invoke "gas_fill" (i32.const 0) (i32.const 9000) (i32.const 9)) (i32.const 9000))
(assert_return (invoke "gas_fill" (i32.const 0) (i32.const 9000) (i32.const 9)) (i32.const 9000))
(assert_return (invoke "gas_fill" (i32.const 0) (i32.const 9000) (i32.const 9)) (i32.const 9000))
(assert_return (invoke "gas_fill" (i32.const 0) (i32.const 9000) (i32.const 9)) (i32.const 9000))
(assert_return (invoke "gas_fill" (i32.const 0) (i32.const 9000) (i32.const 9)) (i32.const 9000))
(assert_return (invoke "gas_fill" (i32.const 0) (i32.const 9000) (i32.const 9)) (i32.const 9000))
(assert_return (invoke "gas_fill" (i32.const 0) (i32.const 9000) (i32.const 9)) (i32.const 9000))

;; Mid-OSR out-of-gas trap must leave StackCost == 0 and allow recovery
(assert_trap (invoke "gas_sum" (i32.const 15000)) "OutOfGas")
(assert_return (invoke "gas_sum" (i32.const 100)) (i32.const 4950))

;; Mid-OSR OOB trap must leave StackCost == 0 and allow recovery
(assert_trap (invoke "gas_fill" (i32.const 64000) (i32.const 3000) (i32.const 1)) "out of bounds memory access")
(assert_return (invoke "gas_fill" (i32.const 0) (i32.const 128) (i32.const 2)) (i32.const 128))
