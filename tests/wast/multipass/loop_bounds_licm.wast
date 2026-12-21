;; Regression tests for MIRLoopOpt (Part A counted affine loop bounds-check
;; versioning + non-overlap guarded invariant load hoisting, and Part B
;; deterministic trap-safe dMIR scalar LICM).

(module
  (memory 1 2)

  (func (export "store64") (param i32 f64)
    (f64.store (local.get 0) (local.get 1)))
  (func (export "load64") (param i32) (result f64)
    (f64.load (local.get 0)))
  (func (export "store32") (param i32 i32)
    (i32.store (local.get 0) (local.get 1)))
  (func (export "load32") (param i32) (result i32)
    (i32.load (local.get 0)))

  ;; 1. gemm-style 1-block bottom-tested counted affine loop:
  ;;    C[j] += 1.5 * A_ik * B[j] with j = 0; j != bound; j += 8.
  ;;    Exercises bounds-check versioning, invariant A_ik non-overlap guarded
  ;;    load hoisting, and scalar LICM on (1.5 * A_ik).
  (func (export "gemm_inner") (param $c_ptr i32) (param $b_ptr i32) (param $a_ptr i32) (param $bound i32)
    (local $j i32)
    (local $addr i32)
    (if (i32.ne (local.get $bound) (i32.const 0))
      (then
        (loop $L
          (local.set $addr (i32.add (local.get $c_ptr) (local.get $j)))
          (f64.store
            (local.get $addr)
            (f64.add
              (f64.load (local.get $addr))
              (f64.mul
                (f64.mul (f64.load (local.get $a_ptr)) (f64.const 1.5))
                (f64.load (i32.add (local.get $b_ptr) (local.get $j))))))
          (local.set $j (i32.add (local.get $j) (i32.const 8)))
          (br_if $L (i32.ne (local.get $j) (local.get $bound)))))))

  ;; 2. durbin-style 1-block bottom-tested negative-step countdown loop:
  ;;    step = -8, exit condition (k != -8), with invariant base + 48 offset.
  (func (export "durbin_inner") (param $r_ptr i32) (param $y_ptr i32) (param $base i32) (param $k_bytes i32) (result f64)
    (local $k i32)
    (local $acc f64)
    (local.set $k (local.get $k_bytes))
    (loop $L
      (local.set $acc
        (f64.add
          (local.get $acc)
          (f64.mul
            (f64.load (i32.add (local.get $r_ptr) (local.get $k)))
            (f64.load (i32.add (local.get $base) (i32.const 48))))))
      (f64.store
        (i32.add (i32.add (local.get $base) (i32.const 48)) (local.get $k))
        (local.get $acc))
      (local.set $k (i32.add (local.get $k) (i32.const -8)))
      (br_if $L (i32.ne (local.get $k) (i32.const -8))))
    (local.get $acc))

  ;; 3. 2-block top-tested loop with <u bound and step = 4 (tests 0-trip,
  ;;    partial writes before OOB trap, and step > 1 wraparound safety).
  (func (export "top_tested_fill") (param $dst i32) (param $start i32) (param $bound i32) (param $val i32) (result i32)
    (local $i i32)
    (local.set $i (local.get $start))
    (block $done
      (loop $L
        (br_if $done (i32.ge_u (local.get $i) (local.get $bound)))
        (i32.store
          (i32.add (local.get $dst) (local.get $i))
          (i32.add (local.get $val) (local.get $i)))
        (local.set $i (i32.add (local.get $i) (i32.const 4)))
        (br $L)))
    (local.get $i))

  ;; 4. 2-block top-tested <=u loop (tests Bound == 0xFFFFFFFF wraparound).
  (func (export "top_tested_ule") (param $dst i32) (param $start i32) (param $bound i32) (result i32)
    (local $i i32)
    (local $sum i32)
    (local.set $i (local.get $start))
    (block $done
      (loop $L
        (br_if $done (i32.gt_u (local.get $i) (local.get $bound)))
        (local.set $sum (i32.add (local.get $sum) (i32.load8_u (i32.add (local.get $dst) (local.get $i)))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $L)))
    (local.get $sum))

  ;; 5. Signed <s countdown/countup loop with invariant FP/int ops + negative
  ;;    control: trapping fptosi inside 0-trip loop must NOT trap.
  (func (export "trapping_fptosi_zero_trip") (param $n i32) (param $x f64) (result i32)
    (local $i i32)
    (local $acc i32)
    (block $done
      (loop $L
        (br_if $done (i32.ge_s (local.get $i) (local.get $n)))
        (local.set $acc (i32.add (local.get $acc) (i32.trunc_f64_s (local.get $x))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $L)))
    (local.get $acc))
)

;; 1. gemm_inner: normal disjoint arrays
;; C = [10, 20, 30], B = [2, 4, 6], A_ik = 2.0 -> C += 3.0 * B -> [16, 32, 48]
(invoke "store64" (i32.const 1024) (f64.const 10.0))
(invoke "store64" (i32.const 1032) (f64.const 20.0))
(invoke "store64" (i32.const 1040) (f64.const 30.0))
(invoke "store64" (i32.const 2048) (f64.const 2.0))
(invoke "store64" (i32.const 2056) (f64.const 4.0))
(invoke "store64" (i32.const 2064) (f64.const 6.0))
(invoke "store64" (i32.const 3072) (f64.const 2.0))
(invoke "gemm_inner" (i32.const 1024) (i32.const 2048) (i32.const 3072) (i32.const 24))
(assert_return (invoke "load64" (i32.const 1024)) (f64.const 16.0))
(assert_return (invoke "load64" (i32.const 1032)) (f64.const 32.0))
(assert_return (invoke "load64" (i32.const 1040)) (f64.const 48.0))

;; 1b. gemm_inner with aliasing A_ptr inside C[0..24): MUST fall back to slow
;;     loop and observe the mutated C[1] value when j == 8!
;;     C = [1, 2, 3], B = [1, 1, 1], a_ptr = 1032 (C[1])
;;     j=0: C[0] = 1 + 1.5*2*1 = 4
;;     j=8: C[1] = 2 + 1.5*2*1 = 5 (now C[1] == 5!)
;;     j=16: C[2] = 3 + 1.5*5*1 = 10.5 (would be 6.0 if A_ptr were wrongly hoisted!)
(invoke "store64" (i32.const 1024) (f64.const 1.0))
(invoke "store64" (i32.const 1032) (f64.const 2.0))
(invoke "store64" (i32.const 1040) (f64.const 3.0))
(invoke "store64" (i32.const 2048) (f64.const 1.0))
(invoke "store64" (i32.const 2056) (f64.const 1.0))
(invoke "store64" (i32.const 2064) (f64.const 1.0))
(invoke "gemm_inner" (i32.const 1024) (i32.const 2048) (i32.const 1032) (i32.const 24))
(assert_return (invoke "load64" (i32.const 1024)) (f64.const 4.0))
(assert_return (invoke "load64" (i32.const 1032)) (f64.const 5.0))
(assert_return (invoke "load64" (i32.const 1040)) (f64.const 10.5))

;; 1c. Partial writes before OOB trap in gemm_inner:
;;     c_ptr = 65520 ([65520..65528) valid, [65528..65536) valid, [65536..65544) OOB!)
(invoke "store64" (i32.const 65520) (f64.const 1.0))
(invoke "store64" (i32.const 65528) (f64.const 2.0))
(assert_trap (invoke "gemm_inner" (i32.const 65520) (i32.const 2048) (i32.const 3072) (i32.const 24)) "out of bounds memory access")
(assert_return (invoke "load64" (i32.const 65520)) (f64.const 4.0))
(assert_return (invoke "load64" (i32.const 65528)) (f64.const 5.0))

;; 2. durbin_inner: negative-step countdown loop + invariant (base + 48)
(invoke "store64" (i32.const 4000) (f64.const 2.0))
(invoke "store64" (i32.const 4008) (f64.const 3.0))
(invoke "store64" (i32.const 4048) (f64.const 5.0))
(assert_return (invoke "durbin_inner" (i32.const 4000) (i32.const 4048) (i32.const 4000) (i32.const 8)) (f64.const 25.0))
(assert_return (invoke "load64" (i32.const 4056)) (f64.const 15.0))
(assert_return (invoke "load64" (i32.const 4048)) (f64.const 25.0))

;; 3. 2-block top-tested loop: 0-trip, normal, partial write on OOB, 32-bit wrap
(assert_return (invoke "top_tested_fill" (i32.const 65536) (i32.const 0) (i32.const 0) (i32.const 77)) (i32.const 0))
(assert_return (invoke "top_tested_fill" (i32.const 5000) (i32.const 0) (i32.const 16) (i32.const 100)) (i32.const 16))
(assert_return (invoke "load32" (i32.const 5000)) (i32.const 100))
(assert_return (invoke "load32" (i32.const 5012)) (i32.const 112))
(assert_trap (invoke "top_tested_fill" (i32.const 65528) (i32.const 0) (i32.const 12) (i32.const 42)) "out of bounds memory access")
(assert_return (invoke "load32" (i32.const 65528)) (i32.const 42))
(assert_return (invoke "load32" (i32.const 65532)) (i32.const 46))
;; 32-bit wraparound at start = 0xFFFFFFFC: dst + start wraps to 0 on iter 0,
;; wait: dst=16, start=0xFFFFFFFC -> 12 (valid), iter 1: 16+0=16 (valid), ...
;; Wait: start=0xFFFFFFFC, bound=0xFFFFFFFE, step=4 -> FinalIV wraps! Guard
;; must fall back to slow loop (which traps OOB at dst + 0xFFFFFFFC + 4!).
(assert_trap (invoke "top_tested_fill" (i32.const 16) (i32.const -4) (i32.const -2) (i32.const 1)) "out of bounds memory access")

;; 4. <=u with bound == 0xFFFFFFFF wraps cleanly to slow loop and traps OOB.
(assert_trap (invoke "top_tested_ule" (i32.const 0) (i32.const 65534) (i32.const -1)) "out of bounds memory access")

;; 5. Trapping fptosi inside 0-trip loop must not hoist/trap; traps when n > 0.
(assert_return (invoke "trapping_fptosi_zero_trip" (i32.const 0) (f64.const 1e20)) (i32.const 0))
(assert_trap (invoke "trapping_fptosi_zero_trip" (i32.const 1) (f64.const 1e20)) "integer overflow")
