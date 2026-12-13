;; Regression tests for x86 three-address/scaled LEA64_32r lowering,
;; loop-aware branch probability/spill-weight allocation, and FastRA
;; global register pinning / copy+subreg+self-update coalescing.

(module
  (memory 1)
  (data (i32.const 0) "\11\22\33\44\55\66\77\88\99\aa\bb\cc\dd\ee\ff\01")

  ;; Helper called from a looping function to verify CSR preservation across calls.
  (func $clobber_caller_saved (param $x i64) (result i64)
    (local $a i64) (local $b i64) (local $c i64) (local $d i64)
    (local.set $a (i64.add (local.get $x) (i64.const 1)))
    (local.set $b (i64.mul (local.get $a) (i64.const 3)))
    (local.set $c (i64.xor (local.get $b) (i64.const 0x55aa55aa)))
    (local.set $d (i64.add (local.get $c) (local.get $a)))
    (i64.add (local.get $d) (local.get $b))
  )

  ;; 1. Three-address i32.add and scaled i32.add(base, shl(idx, 1|2|3)) wrap32.
  (func (export "lea_scaled_wrap") (param $base i32) (param $idx i32) (result i32)
    (local $a i32) (local $b i32) (local $c i32)
    ;; base + (idx << 1), base + (idx << 2), base + (idx << 3), plus shift >= 32
    (local.set $a (i32.add (local.get $base) (i32.shl (local.get $idx) (i32.const 1))))
    (local.set $b (i32.add (i32.shl (local.get $idx) (i32.const 2)) (local.get $base)))
    (local.set $c (i32.add (local.get $base) (i32.shl (local.get $idx) (i32.const 35))))
    (i32.xor (i32.add (local.get $a) (local.get $b)) (local.get $c))
  )

  ;; 2. Scaled shift + displacement wrap32 addressing into linear memory.
  (func (export "lea_shift_disp_load") (param $idx i32) (result i32)
    (i32.load8_u offset=0
      (i32.add (i32.shl (local.get $idx) (i32.const 3)) (i32.const 8)))
  )

  ;; 3. Call-free hot loop exercising caller-saved GPR + XMM pinning and
  ;;    chained 2-address self-updates (fib-style) + f64 accumulation.
  (func (export "callfree_pin_loop") (param $n i32) (result i64)
    (local $a i64) (local $b i64) (local $i i32) (local $acc f64)
    (local $step f64) (local $scale f64) (local $lim i32)
    (local.set $a (i64.const 0))
    (local.set $b (i64.const 1))
    (local.set $i (i32.const 0))
    (local.set $acc (f64.const 1.0))
    (local.set $step (f64.const 0.25))
    (local.set $scale (f64.const 1.5))
    (local.set $lim (local.get $n))
    (loop $L
      (local.set $a (i64.add (local.get $a) (local.get $b)))
      (local.set $b (i64.add (local.get $b) (local.get $a)))
      (local.set $a (i64.add (local.get $a) (local.get $b)))
      (local.set $b (i64.add (local.get $b) (local.get $a)))
      (local.set $acc (f64.add (local.get $acc) (f64.mul (local.get $step) (local.get $scale))))
      (br_if $L (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (local.get $lim)))
    )
    (i64.add (local.get $b) (i64.trunc_f64_s (local.get $acc)))
  )

  ;; 4. Loop with calls + div/rem + variable shift + reused local.tee temp across two loops.
  (func (export "loop_with_calls_div_shift") (param $n i32) (result i64)
    (local $i i32) (local $sum i64) (local $base i32) (local $tmp i32)
    (local $sh i32) (local $q i32)
    (local.set $base (i32.const 256))
    (local.set $i (i32.const 0))
    ;; Loop 1: write n entries using local.tee $tmp (single-block temp reused in Loop 2).
    (loop $L1
      (local.set $tmp (i32.add (local.get $base) (i32.shl (local.get $i) (i32.const 3))))
      (i64.store (local.get $tmp) (i64.extend_i32_u (i32.add (local.get $i) (i32.const 7))))
      (br_if $L1 (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (local.get $n)))
    )
    ;; Loop 2: read entries, invoke helper call, execute div/rem and variable shift.
    (local.set $i (i32.const 0))
    (local.set $sum (i64.const 0))
    (loop $L2
      (local.set $tmp (i32.add (local.get $base) (i32.shl (local.get $i) (i32.const 3))))
      (local.set $q (i32.rem_u (i32.add (local.get $i) (i32.const 13)) (i32.const 5)))
      (local.set $sh (i32.and (local.get $q) (i32.const 3)))
      (local.set $sum
        (i64.add (local.get $sum)
          (call $clobber_caller_saved
            (i64.shl (i64.load (local.get $tmp)) (i64.extend_i32_u (local.get $sh))))))
      (br_if $L2 (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (local.get $n)))
    )
    (local.get $sum)
  )

  ;; 5. High-register-pressure nested loop (exercises GreedyRA loop BPI + spill weights
  ;;    and FastRA CSR pinning + SUBREG_TO_REG folding).
  (func (export "nested_stencil_check") (param $rows i32) (param $cols i32) (result f64)
    (local $r i32) (local $c i32) (local $row_off i32) (local $addr i32)
    (local $sum f64) (local $v f64) (local $w1 f64) (local $w2 f64)
    (local.set $w1 (f64.const 0.25))
    (local.set $w2 (f64.const 0.75))
    (local.set $r (i32.const 0))
    (local.set $row_off (i32.const 1024))
    (loop $R
      (local.set $c (i32.const 0))
      (loop $C
        (local.set $addr (i32.add (local.get $row_off) (i32.shl (local.get $c) (i32.const 3))))
        (local.set $v (f64.add (f64.mul (f64.convert_i32_s (local.get $r)) (local.get $w1))
                               (f64.mul (f64.convert_i32_s (local.get $c)) (local.get $w2))))
        (f64.store (local.get $addr) (local.get $v))
        (local.set $sum (f64.add (local.get $sum) (f64.load (local.get $addr))))
        (br_if $C (i32.lt_u (local.tee $c (i32.add (local.get $c) (i32.const 1))) (local.get $cols)))
      )
      (local.set $row_off (i32.add (local.get $row_off) (i32.shl (local.get $cols) (i32.const 3))))
      (br_if $R (i32.lt_u (local.tee $r (i32.add (local.get $r) (i32.const 1))) (local.get $rows)))
    )
    (local.get $sum)
  )
)

;; Wrap32 boundary checks for LEA64_32r lowering
(assert_return (invoke "lea_scaled_wrap" (i32.const 0) (i32.const 1)) (i32.const 14))
(assert_return (invoke "lea_scaled_wrap" (i32.const 0xffffffff) (i32.const 0x20000000)) (i32.const 0x40000001))
(assert_return (invoke "lea_scaled_wrap" (i32.const 0x80000000) (i32.const 0x40000000)) (i32.const 0))

;; Scaled shift + disp wrap32 memory access (0x20000000 << 3 wraps to 0, +8 = byte 8 = 0x99)
(assert_return (invoke "lea_shift_disp_load" (i32.const 0)) (i32.const 0x99))
(assert_return (invoke "lea_shift_disp_load" (i32.const 0x20000000)) (i32.const 0x99))
(assert_return (invoke "lea_shift_disp_load" (i32.const 0xffffffff)) (i32.const 0x11))

;; Call-free loop (n=10 -> F(41) + trunc(1 + 10*0.375) = 165580141 + 4 = 165580145)
(assert_return (invoke "callfree_pin_loop" (i32.const 10)) (i64.const 165580145))

;; Loop with calls, div/rem, variable shift, and reused local.tee temp
(assert_return (invoke "loop_with_calls_div_shift" (i32.const 8)) (i64.const 11497811688))

;; Nested stencil check: sum_{r=0..7} sum_{c=0..7} (0.25*r + 0.75*c) = 64 * (0.25*3.5 + 0.75*3.5) = 224.0
(assert_return (invoke "nested_stencil_check" (i32.const 8) (i32.const 8)) (f64.const 224.0))
