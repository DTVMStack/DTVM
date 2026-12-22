;; Regression tests for profitability-gated Guarded-mode (!UseSoftMemCheck)
;; invariant linear-memory load hoisting in MIRLoopOpt.

(module
  (memory 1 2)

  (func (export "store64") (param i32 f64)
    (f64.store (local.get 0) (local.get 1)))
  (func (export "load64") (param i32) (result f64)
    (f64.load (local.get 0)))

  ;; 1. Profitable (inline): gemm-style C[j] += (A_ik * 1.5) * B[j]
  ;;    A_ik feeds loop-invariant fmul (A_ik * 1.5) -> hoisted in Guarded mode.
  (func (export "gemm_inline") (param $c_ptr i32) (param $b_ptr i32) (param $a_ptr i32) (param $bound i32)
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

  ;; 2. Profitable (single-def local copy): $a = load(a_ptr); $s = $a * $alpha;
  ;;    C[j] += $s * B[j]. Tests copy propagation through loop-local temp.
  (func (export "gemm_local_copy") (param $c_ptr i32) (param $b_ptr i32) (param $a_ptr i32) (param $alpha f64) (param $bound i32)
    (local $j i32)
    (local $addr i32)
    (local $a f64)
    (local $scaled f64)
    (if (i32.ne (local.get $bound) (i32.const 0))
      (then
        (loop $L
          (local.set $a (f64.load (local.get $a_ptr)))
          (local.set $scaled (f64.mul (local.get $a) (local.get $alpha)))
          (local.set $addr (i32.add (local.get $c_ptr) (local.get $j)))
          (f64.store
            (local.get $addr)
            (f64.add
              (f64.load (local.get $addr))
              (f64.mul
                (local.get $scaled)
                (f64.load (i32.add (local.get $b_ptr) (local.get $j))))))
          (local.set $j (i32.add (local.get $j) (i32.const 8)))
          (br_if $L (i32.ne (local.get $j) (local.get $bound)))))))

  ;; 3. Unprofitable (atax-style): y[j] += A[j] * tmp_i
  ;;    tmp_i only multiplies loop-variant A[j] -> skipped by Guarded gate.
  (func (export "atax_unprofitable") (param $y_ptr i32) (param $a_ptr i32) (param $tmp_ptr i32) (param $bound i32)
    (local $j i32)
    (local $addr i32)
    (block $done
      (loop $L
        (br_if $done (i32.ge_u (local.get $j) (local.get $bound)))
        (local.set $addr (i32.add (local.get $y_ptr) (local.get $j)))
        (f64.store
          (local.get $addr)
          (f64.add
            (f64.load (local.get $addr))
            (f64.mul
              (f64.load (i32.add (local.get $a_ptr) (local.get $j)))
              (f64.load (local.get $tmp_ptr)))))
        (local.set $j (i32.add (local.get $j) (i32.const 8)))
        (br $L))))

  ;; 4. Mixed profitable + unprofitable invariant loads in one loop:
  ;;    a_ptr feeds (a * 1.5), while u_ptr only feeds (u * B[j]).
  (func (export "gemm_mixed_loads") (param $c_ptr i32) (param $b_ptr i32) (param $a_ptr i32) (param $u_ptr i32) (param $bound i32)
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
              (f64.add
                (f64.mul
                  (f64.mul (f64.load (local.get $a_ptr)) (f64.const 1.5))
                  (f64.load (i32.add (local.get $b_ptr) (local.get $j))))
                (f64.mul
                  (f64.load (local.get $u_ptr))
                  (f64.load (i32.add (local.get $b_ptr) (local.get $j)))))))
          (local.set $j (i32.add (local.get $j) (i32.const 8)))
          (br_if $L (i32.ne (local.get $j) (local.get $bound)))))))

  ;; 5. Zero-trip safety with OOB invariant load feeding invariant arithmetic.
  (func (export "zero_trip_oob_guard") (param $c_ptr i32) (param $a_ptr i32) (param $bound i32) (result f64)
    (local $j i32)
    (local $acc f64)
    (block $done
      (loop $L
        (br_if $done (i32.ge_u (local.get $j) (local.get $bound)))
        (local.set $acc
          (f64.add
            (local.get $acc)
            (f64.mul (f64.load (local.get $a_ptr)) (f64.const 2.0))))
        (local.set $j (i32.add (local.get $j) (i32.const 8)))
        (br $L)))
    (local.get $acc))
)

;; 1a. gemm_inline: disjoint arrays
(invoke "store64" (i32.const 1024) (f64.const 10.0))
(invoke "store64" (i32.const 1032) (f64.const 20.0))
(invoke "store64" (i32.const 1040) (f64.const 30.0))
(invoke "store64" (i32.const 2048) (f64.const 2.0))
(invoke "store64" (i32.const 2056) (f64.const 4.0))
(invoke "store64" (i32.const 2064) (f64.const 6.0))
(invoke "store64" (i32.const 3072) (f64.const 2.0))
(invoke "gemm_inline" (i32.const 1024) (i32.const 2048) (i32.const 3072) (i32.const 24))
(assert_return (invoke "load64" (i32.const 1024)) (f64.const 16.0))
(assert_return (invoke "load64" (i32.const 1032)) (f64.const 32.0))
(assert_return (invoke "load64" (i32.const 1040)) (f64.const 48.0))

;; 1b. gemm_inline: aliasing a_ptr inside C[0..24) must fall back to slow loop
(invoke "store64" (i32.const 1024) (f64.const 1.0))
(invoke "store64" (i32.const 1032) (f64.const 2.0))
(invoke "store64" (i32.const 1040) (f64.const 3.0))
(invoke "store64" (i32.const 2048) (f64.const 1.0))
(invoke "store64" (i32.const 2056) (f64.const 1.0))
(invoke "store64" (i32.const 2064) (f64.const 1.0))
(invoke "gemm_inline" (i32.const 1024) (i32.const 2048) (i32.const 1032) (i32.const 24))
(assert_return (invoke "load64" (i32.const 1024)) (f64.const 4.0))
(assert_return (invoke "load64" (i32.const 1032)) (f64.const 5.0))
(assert_return (invoke "load64" (i32.const 1040)) (f64.const 10.5))

;; 1c. gemm_inline: OOB a_ptr and partial-write OOB c_ptr fallback
(assert_trap (invoke "gemm_inline" (i32.const 1024) (i32.const 2048) (i32.const 65536) (i32.const 24)) "out of bounds memory access")
(invoke "store64" (i32.const 65520) (f64.const 1.0))
(invoke "store64" (i32.const 65528) (f64.const 2.0))
(assert_trap (invoke "gemm_inline" (i32.const 65520) (i32.const 2048) (i32.const 3072) (i32.const 24)) "out of bounds memory access")
(assert_return (invoke "load64" (i32.const 65520)) (f64.const 4.0))
(assert_return (invoke "load64" (i32.const 65528)) (f64.const 5.0))

;; 2a. gemm_local_copy: disjoint arrays
(invoke "store64" (i32.const 1024) (f64.const 10.0))
(invoke "store64" (i32.const 1032) (f64.const 20.0))
(invoke "store64" (i32.const 1040) (f64.const 30.0))
(invoke "store64" (i32.const 2048) (f64.const 2.0))
(invoke "store64" (i32.const 2056) (f64.const 4.0))
(invoke "store64" (i32.const 2064) (f64.const 6.0))
(invoke "store64" (i32.const 3072) (f64.const 2.0))
(invoke "gemm_local_copy" (i32.const 1024) (i32.const 2048) (i32.const 3072) (f64.const 1.5) (i32.const 24))
(assert_return (invoke "load64" (i32.const 1024)) (f64.const 16.0))
(assert_return (invoke "load64" (i32.const 1032)) (f64.const 32.0))
(assert_return (invoke "load64" (i32.const 1040)) (f64.const 48.0))

;; 2b. gemm_local_copy: aliasing fallback
(invoke "store64" (i32.const 1024) (f64.const 1.0))
(invoke "store64" (i32.const 1032) (f64.const 2.0))
(invoke "store64" (i32.const 1040) (f64.const 3.0))
(invoke "store64" (i32.const 2048) (f64.const 1.0))
(invoke "store64" (i32.const 2056) (f64.const 1.0))
(invoke "store64" (i32.const 2064) (f64.const 1.0))
(invoke "gemm_local_copy" (i32.const 1024) (i32.const 2048) (i32.const 1032) (f64.const 1.5) (i32.const 24))
(assert_return (invoke "load64" (i32.const 1024)) (f64.const 4.0))
(assert_return (invoke "load64" (i32.const 1032)) (f64.const 5.0))
(assert_return (invoke "load64" (i32.const 1040)) (f64.const 10.5))

;; 3. atax_unprofitable: disjoint, aliasing, and 0-trip
(invoke "store64" (i32.const 4096) (f64.const 1.0))
(invoke "store64" (i32.const 4104) (f64.const 2.0))
(invoke "store64" (i32.const 4112) (f64.const 3.0))
(invoke "store64" (i32.const 5120) (f64.const 2.0))
(invoke "store64" (i32.const 5128) (f64.const 4.0))
(invoke "store64" (i32.const 5136) (f64.const 6.0))
(invoke "store64" (i32.const 6144) (f64.const 3.0))
(invoke "atax_unprofitable" (i32.const 4096) (i32.const 5120) (i32.const 6144) (i32.const 24))
(assert_return (invoke "load64" (i32.const 4096)) (f64.const 7.0))
(assert_return (invoke "load64" (i32.const 4104)) (f64.const 14.0))
(assert_return (invoke "load64" (i32.const 4112)) (f64.const 21.0))
(invoke "atax_unprofitable" (i32.const 4096) (i32.const 5120) (i32.const 65536) (i32.const 0))

;; 3b. atax_unprofitable aliasing
(invoke "store64" (i32.const 4096) (f64.const 1.0))
(invoke "store64" (i32.const 4104) (f64.const 2.0))
(invoke "store64" (i32.const 4112) (f64.const 3.0))
(invoke "store64" (i32.const 5120) (f64.const 1.0))
(invoke "store64" (i32.const 5128) (f64.const 1.0))
(invoke "store64" (i32.const 5136) (f64.const 1.0))
(invoke "atax_unprofitable" (i32.const 4096) (i32.const 5120) (i32.const 4104) (i32.const 24))
(assert_return (invoke "load64" (i32.const 4096)) (f64.const 3.0))
(assert_return (invoke "load64" (i32.const 4104)) (f64.const 4.0))
(assert_return (invoke "load64" (i32.const 4112)) (f64.const 7.0))

;; 4. gemm_mixed_loads: disjoint + aliasing on profitable a_ptr + aliasing on unprofitable u_ptr
(invoke "store64" (i32.const 1024) (f64.const 1.0))
(invoke "store64" (i32.const 1032) (f64.const 2.0))
(invoke "store64" (i32.const 1040) (f64.const 3.0))
(invoke "store64" (i32.const 2048) (f64.const 1.0))
(invoke "store64" (i32.const 2056) (f64.const 1.0))
(invoke "store64" (i32.const 2064) (f64.const 1.0))
(invoke "store64" (i32.const 3072) (f64.const 2.0))
(invoke "store64" (i32.const 3080) (f64.const 4.0))
(invoke "gemm_mixed_loads" (i32.const 1024) (i32.const 2048) (i32.const 3072) (i32.const 3080) (i32.const 24))
;; delta per elem = 1.5*2 + 4 = 7.0
(assert_return (invoke "load64" (i32.const 1024)) (f64.const 8.0))
(assert_return (invoke "load64" (i32.const 1032)) (f64.const 9.0))
(assert_return (invoke "load64" (i32.const 1040)) (f64.const 10.0))

(invoke "store64" (i32.const 1024) (f64.const 1.0))
(invoke "store64" (i32.const 1032) (f64.const 2.0))
(invoke "store64" (i32.const 1040) (f64.const 3.0))
(invoke "gemm_mixed_loads" (i32.const 1024) (i32.const 2048) (i32.const 1032) (i32.const 1032) (i32.const 24))
;; j=0: C[0] = 1 + 1.5*2 + 2 = 6.0
;; j=8: C[1] = 2 + 1.5*2 + 2 = 7.0
;; j=16: C[2] = 3 + 1.5*7 + 7 = 20.5
(assert_return (invoke "load64" (i32.const 1024)) (f64.const 6.0))
(assert_return (invoke "load64" (i32.const 1032)) (f64.const 7.0))
(assert_return (invoke "load64" (i32.const 1040)) (f64.const 20.5))

;; 5. zero_trip_oob_guard
(assert_return (invoke "zero_trip_oob_guard" (i32.const 1024) (i32.const 65536) (i32.const 0)) (f64.const 0.0))
(assert_trap (invoke "zero_trip_oob_guard" (i32.const 1024) (i32.const 65536) (i32.const 8)) "out of bounds memory access")
