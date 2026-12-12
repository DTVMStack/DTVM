;; Regression coverage for X86CgLoopOpt (GreedyRA CgIR LICM + 16B loop header
;; alignment + 32B backedge branch-boundary alignment in ELF and DirectText).

(module
  ;; Wide 64-bit constant + loop-invariant i64.extend_i32_u in a tight loop
  ;; (matches the wide_compare loop shape; tests 0-trip and positive trips).
  (func (export "wide_const_and_uext") (param $n i32) (result i64)
    (local $i i64)
    (local $a i64)
    (local $b i64)
    (local $sum i64)
    (block $done
      (loop $L
        (br_if $done (i64.ge_u (local.get $i) (i64.extend_i32_u (local.get $n))))
        (local.set $a (i64.mul (local.get $i) (i64.const -7046029254386353131)))
        (local.set $b (i64.rotl (local.get $a) (i64.const 17)))
        (local.set $sum (i64.add (local.get $sum) (i64.xor (local.get $a) (local.get $b))))
        (local.set $i (i64.add (local.get $i) (i64.const 1)))
        (br $L)))
    (local.get $sum))

  ;; Nested loops with outer-invariant wide constant + sign-extension hoisted
  ;; across two loop levels through a conditional preheader.
  (func (export "nested_hoist_cond_preheader") (param $outer i32) (param $inner i32) (param $seed i32) (result i64)
    (local $i i32)
    (local $j i32)
    (local $acc i64)
    (if (i32.gt_s (local.get $outer) (i32.const 0))
      (then
        (block $out_done
          (loop $out
            (local.set $j (i32.const 0))
            (block $in_done
              (loop $in
                (br_if $in_done (i32.ge_s (local.get $j) (local.get $inner)))
                (local.set $acc
                  (i64.add
                    (local.get $acc)
                    (i64.xor
                      (i64.and
                        (i64.extend_i32_s (local.get $seed))
                        (i64.const 0x3ffffffffffffffe))
                      (i64.extend_i32_u (local.get $j)))))
                (local.set $j (i32.add (local.get $j) (i32.const 1)))
                (br $in)))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br_if $out (i32.lt_s (local.get $i) (local.get $outer)))))))
    (local.get $acc))

  ;; Negative control: local mutated on an alternate path inside the loop must
  ;; NOT be treated as loop-invariant.
  (func (export "mutated_local_not_invariant") (param $n i32) (param $k i32) (result i64)
    (local $i i32)
    (local $sum i64)
    (block $done
      (loop $L
        (br_if $done (i32.ge_s (local.get $i) (local.get $n)))
        (local.set $sum (i64.add (local.get $sum) (i64.extend_i32_u (local.get $k))))
        (if (i32.eqz (i32.and (local.get $i) (i32.const 1)))
          (then (local.set $k (i32.add (local.get $k) (i32.const 3)))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $L)))
    (local.get $sum))

  ;; Negative control: trapping div inside a 0-trip loop must NOT hoist/trap;
  ;; when trip count > 0, it must still trap.
  (func (export "trapping_div_in_loop") (param $n i32) (param $d i32) (result i32)
    (local $i i32)
    (local $acc i32)
    (block $done
      (loop $L
        (br_if $done (i32.ge_s (local.get $i) (local.get $n)))
        (local.set $acc (i32.add (local.get $acc) (i32.div_s (i32.const 100) (local.get $d))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $L)))
    (local.get $acc))

  ;; Long loop body exercising short/wide branch relaxation + 16B header align +
  ;; 32B backedge guard in both ELF and Lazy DirectText paths.
  (func (export "wide_backedge_loop") (param $n i32) (result i64)
    (local $i i32)
    (local $a i64)
    (local $b i64)
    (local.set $a (i64.const 1))
    (local.set $b (i64.const 3))
    (block $done
      (loop $L
        (br_if $done (i32.ge_s (local.get $i) (local.get $n)))
        (local.set $a (i64.xor (i64.add (local.get $a) (local.get $b)) (i64.const 0x123456789abcdef1)))
        (local.set $b (i64.add (local.get $b) (i64.rotl (local.get $a) (i64.const 7))))
        (local.set $a (i64.xor (i64.add (local.get $a) (local.get $b)) (i64.const 0x0fedcba987654321)))
        (local.set $b (i64.add (local.get $b) (i64.rotr (local.get $a) (i64.const 11))))
        (local.set $a (i64.add (local.get $a) (i64.extend_i32_u (local.get $n))))
        (local.set $b (i64.xor (local.get $b) (i64.extend_i32_s (local.get $n))))
        (local.set $a (i64.add (local.get $a) (i64.shl (local.get $b) (i64.const 3))))
        (local.set $b (i64.xor (local.get $b) (i64.shr_u (local.get $a) (i64.const 5))))
        (local.set $a (i64.add (local.get $a) (i64.mul (local.get $b) (i64.const 5))))
        (local.set $b (i64.add (local.get $b) (i64.const 17)))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $L)))
    (i64.xor (local.get $a) (local.get $b)))

  ;; Multiple hoisted ops sharing a chained in-loop COPY of a loop-invariant local.
  (func (export "shared_copy_multi_op") (param $n i32) (param $k i32) (result i64)
    (local $i i32)
    (local $c1 i32)
    (local $c2 i32)
    (local $acc i64)
    (block $done
      (loop $L
        (br_if $done (i32.ge_s (local.get $i) (local.get $n)))
        (local.set $c1 (local.get $k))
        (local.set $c2 (local.get $c1))
        (local.set $acc
          (i64.add
            (local.get $acc)
            (i64.add
              (i64.add
                (i64.xor (i64.extend_i32_u (local.get $c2))
                         (i64.extend_i32_s (local.get $c2)))
                (i64.shl (i64.extend_i32_u (local.get $c2))
                         (i64.extend_i32_u (local.get $c2))))
              (i64.extend_i32_u (local.get $i)))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $L)))
    (local.get $acc))

  ;; Loop-invariant parameter read through single-def protectUnsafeValue COPYs
  ;; feeding multiple hoisted BMI2 shifts and extensions (exercises DeadCopy
  ;; deduplication and fixpoint cleanup without UAF).
  (func (export "shared_copy_same_inst") (param $n i32) (param $x i64) (result i64)
    (local $i i32)
    (local $acc i64)
    (block $done
      (loop $L
        (br_if $done (i32.ge_s (local.get $i) (local.get $n)))
        (local.set $acc
          (i64.add
            (local.get $acc)
            (i64.add
              (i64.add
                (i64.shl (local.get $x) (local.get $x))
                (i64.shr_u (local.get $x) (local.get $x)))
              (i64.extend_i32_u (i32.add (local.get $i) (i32.rem_u (local.get $n) (i32.const 7)))))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $L)))
    (local.get $acc))
)

(assert_return (invoke "wide_const_and_uext" (i32.const 0)) (i64.const 0))
(assert_return (invoke "wide_const_and_uext" (i32.const 1)) (i64.const 0))
(assert_return (invoke "wide_const_and_uext" (i32.const 10)) (i64.const 4383302699173827795))

(assert_return (invoke "nested_hoist_cond_preheader" (i32.const 0) (i32.const 5) (i32.const -5)) (i64.const 0))
(assert_return (invoke "nested_hoist_cond_preheader" (i32.const 3) (i32.const 4) (i32.const -5)) (i64.const -78))
(assert_return (invoke "nested_hoist_cond_preheader" (i32.const 3) (i32.const 4) (i32.const 7)) (i64.const 66))

(assert_return (invoke "mutated_local_not_invariant" (i32.const 0) (i32.const 5)) (i64.const 0))
(assert_return (invoke "mutated_local_not_invariant" (i32.const 5) (i32.const 2)) (i64.const 28))

(assert_return (invoke "trapping_div_in_loop" (i32.const 0) (i32.const 0)) (i32.const 0))
(assert_trap (invoke "trapping_div_in_loop" (i32.const 1) (i32.const 0)) "integer divide by zero")
(assert_return (invoke "trapping_div_in_loop" (i32.const 3) (i32.const 5)) (i32.const 60))

(assert_return (invoke "wide_backedge_loop" (i32.const 0)) (i64.const 2))
(assert_return (invoke "wide_backedge_loop" (i32.const 5)) (i64.const -7851842438529785681))

(assert_return (invoke "shared_copy_multi_op" (i32.const 0) (i32.const -3)) (i64.const 0))
(assert_return (invoke "shared_copy_multi_op" (i32.const 5) (i32.const 3)) (i64.const 130))
(assert_return (invoke "shared_copy_multi_op" (i32.const 4) (i32.const -3)) (i64.const 9223372019674906630))

(assert_return (invoke "shared_copy_same_inst" (i32.const 0) (i64.const 0x102030405)) (i64.const 0))
(assert_return (invoke "shared_copy_same_inst" (i32.const 5) (i64.const 0x102030405)) (i64.const 693271460835))
