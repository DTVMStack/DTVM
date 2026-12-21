;; dWasm conformance tests for MIRLoopOpt:
;; 1. Exact gas accounting, partial-write preservation, and trap priority
;;    under DwasmGasBatch + MIRLoopOpt (CPU_EXCEPTION=ON and OFF).
;; 2. OOB vs OutOfGas ordering and post-trap recovery.
;; 3. Negative control: trapping div_s inside gas-metered loop preserves
;;    exact trap priority and remaining gas.

(module
  (memory 1 1)
  (func $gas (export "__instrumented_use_gas") (param i64))

  (func (export "store64") (param i32 f64)
    (f64.store (local.get 0) (local.get 1)))
  (func (export "load64") (param i32) (result f64)
    (f64.load (local.get 0)))

  ;; 1. Gas-batched counted affine loop with invariant offset + scalar LICM.
  ;;    Each iter charges 10 gas; 10000 gas allows 1000 iters max.
  (func (export "gas_affine_sum") (param $dst i32) (param $src i32) (param $a_ptr i32) (param $n_bytes i32)
    (local $i i32)
    (if (i32.ne (local.get $n_bytes) (i32.const 0))
      (then
        (loop $L
          (call $gas (i64.const 10))
          (f64.store
            (i32.add (local.get $dst) (local.get $i))
            (f64.add
              (f64.load (i32.add (local.get $src) (local.get $i)))
              (f64.mul (f64.load (local.get $a_ptr)) (f64.const 2.0))))
          (local.set $i (i32.add (local.get $i) (i32.const 8)))
          (br_if $L (i32.ne (local.get $i) (local.get $n_bytes)))))))
  (func (export "gas_affine_sum$gas") (param i32 i32 i32 i32) (result i64) (i64.const 0))

  ;; 2. Loop with trapping div_s + gas + memory write: trap priority between
  ;;    OutOfGas, IntegerDivByZero, and OutOfBoundsMemory must remain exact.
  (func (export "gas_div_mem") (param $dst i32) (param $n i32) (param $d i32) (result i32)
    (local $i i32)
    (local $acc i32)
    (block $done
      (loop $L
        (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
        (call $gas (i64.const 100))
        (local.set $acc (i32.add (local.get $acc) (i32.div_s (i32.const 1000) (i32.sub (local.get $d) (local.get $i)))))
        (i32.store (i32.add (local.get $dst) (i32.shl (local.get $i) (i32.const 2))) (local.get $acc))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $L)))
    (local.get $acc))
  (func (export "gas_div_mem$gas") (param i32 i32 i32) (result i64) (i64.const 0))

  (func (export "load32") (param i32) (result i32)
    (i32.load (local.get 0)))
)

;; 1. Normal execution across batch boundary (70 iters = 560 bytes -> 700 gas).
(invoke "store64" (i32.const 1024) (f64.const 3.0))
(invoke "store64" (i32.const 2048) (f64.const 1.0))
(invoke "store64" (i32.const 2056) (f64.const 2.0))
(invoke "store64" (i32.const 2600) (f64.const 5.0))
(invoke "gas_affine_sum" (i32.const 3072) (i32.const 2048) (i32.const 1024) (i32.const 560))
(assert_return (invoke "gas_affine_sum$gas" (i32.const 3072) (i32.const 2048) (i32.const 1024) (i32.const 560)) (i64.const 9300))
(assert_return (invoke "load64" (i32.const 3072)) (f64.const 7.0))
(assert_return (invoke "load64" (i32.const 3080)) (f64.const 8.0))
(assert_return (invoke "load64" (i32.const 3624)) (f64.const 11.0))

;; 2. OOB on iteration 2 (dst = 65520, n_bytes = 24): first 2 writes survive,
;;    3rd iter charges 10 gas then traps OOB -> 30 gas spent -> 9970 left!
(assert_trap (invoke "gas_affine_sum" (i32.const 65520) (i32.const 2048) (i32.const 1024) (i32.const 24)) "error_code: 90007\nerror_msg: OutOfBoundsMemory")
(assert_trap (invoke "gas_affine_sum$gas" (i32.const 65520) (i32.const 2048) (i32.const 1024) (i32.const 24)) "9970")
(assert_return (invoke "load64" (i32.const 65520)) (f64.const 7.0))
(assert_return (invoke "load64" (i32.const 65528)) (f64.const 8.0))

;; 3. Trap priority: div_s by 0 on iter 1 (charges 2*100=200 gas -> 9800 left)
;;    and preserves iter 0 write at 4096.
(assert_trap (invoke "gas_div_mem" (i32.const 4096) (i32.const 5) (i32.const 1)) "error_code: 90003\nerror_msg: integer divide by zero")
(assert_trap (invoke "gas_div_mem$gas" (i32.const 4096) (i32.const 5) (i32.const 1)) "9800")
(assert_return (invoke "load32" (i32.const 4096)) (i32.const 1000))

;; 4. Recovery after traps: 0-trip gas_div_mem succeeds with 10000 gas.
(assert_return (invoke "gas_div_mem" (i32.const 4096) (i32.const 0) (i32.const 0)) (i32.const 0))
(assert_return (invoke "gas_div_mem$gas" (i32.const 4096) (i32.const 0) (i32.const 0)) (i64.const 10000))
