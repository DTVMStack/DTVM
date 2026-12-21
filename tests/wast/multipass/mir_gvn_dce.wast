;; End-to-end tests for MIRValueOpt (copy propagation, dominator GVN/CSE,
;; dead dassign elimination, trap/call preservation, and loop/merge soundness).

(module
  (memory 1 4)
  (global $calls (mut i32) (i32.const 0))

  (func $bump (param i32) (result i32)
    (global.set $calls (i32.add (global.get $calls) (i32.const 1)))
    (i32.add (local.get 0) (i32.const 10)))

  (func (export "get_calls") (result i32)
    (global.get $calls))

  ;; Copy chains, local.tee unsharing, and same-block GVN on address + arithmetic.
  (func (export "copy_tee_gvn") (param $a i32) (param $b i32) (result i32)
    (local $x i32)
    (local $y i32)
    (local $z i32)
    (local $addr i32)
    (local.set $x (local.get $a))
    (local.set $y (local.get $x))
    (local.set $z (local.get $y))
    (local.set $addr
      (i32.shl (i32.add (local.get $z) (local.get $b)) (i32.const 2)))
    (i32.store
      (local.get $addr)
      (i32.add
        (i32.mul (local.get $z) (local.get $b))
        (i32.mul (local.get $a) (local.get $b))))
    ;; Recompute exact same address expression after local.tee on $y.
    (local.tee $y
      (i32.load (i32.shl (i32.add (local.get $x) (local.get $b)) (i32.const 2))))
    (drop)
    (i32.add (local.get $y) (local.get $z)))

  ;; Dead local.set of pure computation vs live call/trap whose result is unused.
  (func (export "dead_pure_keeps_call") (param $x i32) (result i32)
    (local $dead i32)
    (local.set $dead (i32.mul (local.get $x) (i32.const 7)))
    (local.set $dead (call $bump (local.get $x)))
    (local.set $dead (i32.add (local.get $x) (i32.const 3)))
    (local.get $x))

  (func (export "dead_div_still_traps") (param $x i32) (param $d i32) (result i32)
    (local $dead i32)
    (local.set $dead (i32.div_u (local.get $x) (local.get $d)))
    (i32.add (local.get $x) (i32.const 1)))

  (func (export "dead_fptosi_still_traps") (param $v f64) (result i32)
    (local $dead i32)
    (local.set $dead (i32.trunc_f64_s (local.get $v)))
    (i32.const 99))

  ;; Dominated block GVN & merge block non-propagation across if/else.
  (func (export "dom_and_merge") (param $cond i32) (param $x i32) (result i32)
    (local $k i32)
    (local $m i32)
    (local $inv i32)
    (local.set $k (i32.const 5))
    (local.set $inv (i32.mul (local.get $x) (i32.const 3)))
    (if (local.get $cond)
      (then
        (local.set $m (i32.const 10))
        (local.set $inv (i32.add (i32.mul (local.get $x) (i32.const 3)) (local.get $k))))
      (else
        (local.set $m (local.get $x))
        (local.set $inv (i32.add (local.get $inv) (i32.const 1)))))
    (i32.add (local.get $m) (local.get $inv)))

  ;; Loop-invariant address base vs loop-carried induction & accumulator.
  (func (export "loop_dot_sum") (param $n i32) (param $base_a i32) (param $base_b i32) (result f64)
    (local $i i32)
    (local $acc f64)
    (local $off i32)
    (local.set $i (i32.const 0))
    (local.set $acc (f64.const 0.0))
    (block $done
      (loop $L
        (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
        (local.set $off (i32.shl (local.get $i) (i32.const 3)))
        (f64.store (i32.add (local.get $base_a) (local.get $off))
          (f64.convert_i32_s (i32.add (local.get $i) (i32.const 1))))
        (f64.store (i32.add (local.get $base_b) (local.get $off))
          (f64.convert_i32_s (i32.add (local.get $i) (i32.const 2))))
        (local.set $acc
          (f64.add
            (local.get $acc)
            (f64.mul
              (f64.load (i32.add (local.get $base_a) (local.get $off)))
              (f64.load (i32.add (local.get $base_b) (local.get $off))))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $L)))
    (local.get $acc))

  ;; Bounds check + memory.grow invalidation across calls/grow.
  (func (export "grow_and_recheck") (param $idx i32) (result i32)
    (local $v i32)
    (local.set $v (i32.load (local.get $idx)))
    (drop (memory.grow (i32.const 1)))
    (i32.store (i32.add (local.get $idx) (i32.const 65536)) (i32.add (local.get $v) (i32.const 7)))
    (i32.load (i32.add (local.get $idx) (i32.const 65536))))
)

(assert_return (invoke "copy_tee_gvn" (i32.const 5) (i32.const 3)) (i32.const 35))
(assert_return (invoke "dead_pure_keeps_call" (i32.const 4)) (i32.const 4))
(assert_return (invoke "get_calls") (i32.const 1))
(assert_return (invoke "dead_div_still_traps" (i32.const 10) (i32.const 2)) (i32.const 11))
(assert_trap (invoke "dead_div_still_traps" (i32.const 10) (i32.const 0)) "integer divide by zero")
(assert_return (invoke "dead_fptosi_still_traps" (f64.const 12.5)) (i32.const 99))
(assert_trap (invoke "dead_fptosi_still_traps" (f64.const nan)) "invalid conversion to integer")
(assert_return (invoke "dom_and_merge" (i32.const 1) (i32.const 4)) (i32.const 27))
(assert_return (invoke "dom_and_merge" (i32.const 0) (i32.const 4)) (i32.const 17))
(assert_return (invoke "loop_dot_sum" (i32.const 4) (i32.const 1024) (i32.const 2048)) (f64.const 40.0))
(assert_return (invoke "grow_and_recheck" (i32.const 64)) (i32.const 7))
