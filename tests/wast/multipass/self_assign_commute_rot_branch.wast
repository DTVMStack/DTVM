;; Regression coverage for:
;; 1) Self-assigning commutative integer binary ops (dassign v = op(LHS, v))
;; 2) Constant-count i32/i64 rotl/rotr (BMI2 RORX non-destructive & count masking)
;; 3) i64.extend_i32_u of MOVZX32rr8/16 sources (comparisons and sub-word loads)
;; 4) Inverted fallthrough conditional branches and split-edge PHI blocks

(module
  (memory 1)
  (data (i32.const 0) "\ff\fe\80\7f")

  ;; Alternating local.tee chain (models unrolled Fibonacci / accumulator loops).
  (func (export "tee_add_chain_i64") (param $n i32) (result i64)
    (local $a i64)
    (local $b i64)
    (local $i i32)
    (local.set $a (i64.const 1))
    (local.set $b (i64.const 0))
    (block $done
      (loop $L
        (br_if $done (i32.ge_s (local.get $i) (local.get $n)))
        (local.get $a)
        (local.get $b)
        (i64.add)
        (local.tee $b)
        (local.get $a)
        (i64.add)
        (local.tee $a)
        (local.get $b)
        (i64.add)
        (local.tee $b)
        (local.get $a)
        (i64.add)
        (local.set $a)
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $L)))
    (local.get $a))

  ;; Cover mul, and, or, xor with RHS == target local.
  (func (export "self_assign_bitwise_mul") (param $x i32) (param $y i32) (result i32)
    (local $acc i32)
    (local.set $acc (local.get $y))
    (local.set $acc (i32.mul (local.get $x) (local.get $acc)))
    (local.set $acc (i32.xor (i32.add (local.get $x) (i32.const 7)) (local.get $acc)))
    (local.set $acc (i32.or (i32.and (local.get $x) (i32.const 0xff)) (local.get $acc)))
    (local.set $acc (i32.and (i32.or (local.get $x) (i32.const 0x0f0f0f0f)) (local.get $acc)))
    (local.get $acc))

  ;; Negative control: trapping LHS must still trap.
  (func (export "self_assign_trapping_lhs") (param $a i32) (param $b i32) (result i32)
    (local $acc i32)
    (local.set $acc (i32.const 42))
    (local.set $acc (i32.add (i32.div_s (local.get $a) (local.get $b)) (local.get $acc)))
    (local.get $acc))

  ;; Constant rotates with live source preserved across rotate.
  (func (export "rot_const_i32") (param $x i32) (result i32)
    (i32.xor
      (i32.add
        (i32.rotl (local.get $x) (i32.const 13))
        (i32.rotr (local.get $x) (i32.const 35)))
      (i32.add
        (i32.rotl (local.get $x) (i32.const 0))
        (i32.rotr (local.get $x) (i32.const 32)))))

  (func (export "rot_const_i64") (param $x i64) (result i64)
    (i64.xor
      (i64.add
        (i64.rotl (local.get $x) (i64.const 17))
        (i64.rotr (local.get $x) (i64.const 65)))
      (i64.add
        (i64.rotl (local.get $x) (i64.const -1))
        (i64.rotr (local.get $x) (i64.const 64)))))

  ;; Zero-extend MOVZX32rr8/MOVZX32rr16 results directly to i64.
  (func (export "uext_cmp_and_loads") (param $a i64) (param $b i64) (result i64)
    (local $c i64)
    (local.set $c
      (i64.add
        (i64.extend_i32_u (i64.lt_u (local.get $a) (local.get $b)))
        (i64.extend_i32_u (i32.load8_u (i32.const 0)))))
    (i64.add
      (local.get $c)
      (i64.extend_i32_u (i32.load16_u (i32.const 0)))))

  ;; Diamond if/else branches that exercise fallthrough JCC inversion and split edges.
  (func (export "branch_invert_diamond") (param $x i64) (result i64)
    (local $r i64)
    (if (i64.lt_s (local.get $x) (i64.const 0))
      (then (local.set $r (i64.sub (i64.const 0) (local.get $x))))
      (else
        (if (i64.lt_u (local.get $x) (i64.const 10))
          (then (local.set $r (i64.add (local.get $x) (i64.const 100))))
          (else (local.set $r (i64.mul (local.get $x) (i64.const 3)))))))
    (local.get $r))
)

(assert_return (invoke "tee_add_chain_i64" (i32.const 0)) (i64.const 1))
(assert_return (invoke "tee_add_chain_i64" (i32.const 1)) (i64.const 5))
(assert_return (invoke "tee_add_chain_i64" (i32.const 7)) (i64.const 514229))

(assert_return (invoke "self_assign_bitwise_mul" (i32.const 13) (i32.const 29)) (i32.const 269))
(assert_return (invoke "self_assign_bitwise_mul" (i32.const -7) (i32.const 100)) (i32.const -515))
(assert_trap (invoke "self_assign_trapping_lhs" (i32.const 10) (i32.const 0)) "integer divide by zero")

(assert_return (invoke "rot_const_i32" (i32.const 0x12345678)) (i32.const 0xa97d21e5))
(assert_return (invoke "rot_const_i64" (i64.const 0x0123456789abcdef)) (i64.const 0x8ad45e102e325ddb))

(assert_return (invoke "uext_cmp_and_loads" (i64.const 5) (i64.const 10)) (i64.const 65535))
(assert_return (invoke "uext_cmp_and_loads" (i64.const 10) (i64.const 5)) (i64.const 65534))

(assert_return (invoke "branch_invert_diamond" (i64.const -9)) (i64.const 9))
(assert_return (invoke "branch_invert_diamond" (i64.const 4)) (i64.const 104))
(assert_return (invoke "branch_invert_diamond" (i64.const 12)) (i64.const 36))
