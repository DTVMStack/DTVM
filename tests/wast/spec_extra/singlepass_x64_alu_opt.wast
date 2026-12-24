;; Regression tests for x64 Singlepass direct-destination, commutative-operand
;; reuse, u32 i64 constant compaction, handleLoadAdd aliasing, and br_table
;; lowering (strict Wasm 1.0 MVP, dWasm-compatible).
(module
  (memory 1)
  (data (i32.const 0) "\01\02\03\04\10\20\30\40\ff\ee\dd\cc\00\00\00\00\05\00\00\00\00\00\00\00\0a\00\00\00\00\00\00\00")

  ;; 1. Commutative i32/i64 ops with imm LHS and temp-reg RHS (plus u32 i64 consts).
  (func (export "comm_i32") (param $x i32) (result i32)
    (i32.xor
      (i32.const 0x55aa)
      (i32.or
        (i32.const 0x0f0f)
        (i32.and
          (i32.const 0x7fff)
          (i32.mul
            (i32.const 7)
            (i32.add (i32.const 13) (local.get $x)))))))

  (func (export "comm_i64_u32") (param $x i64) (result i64)
    (i64.xor
      (i64.const 0x80000000)
      (i64.and
        (i64.const 0xffffffff)
        (i64.or
          (i64.const 0x89abcdef)
          (i64.mul
            (i64.const 0x00000013)
            (i64.add (i64.const 0xdeadbeef) (local.get $x)))))))

  (func (export "const_i64_boundaries") (param $sel i32) (result i64)
    (if (result i64) (i32.eq (local.get $sel) (i32.const 0))
      (then (i64.const 0x7fffffff))
      (else
        (if (result i64) (i32.eq (local.get $sel) (i32.const 1))
          (then (i64.const 0x80000000))
          (else
            (if (result i64) (i32.eq (local.get $sel) (i32.const 2))
              (then (i64.const 0xffffffff))
              (else (i64.const 0x100000001b3))))))))

  ;; 2. Non-commutative sub with imm LHS and temp-reg RHS (Ret aliases RHS guard).
  (func (export "sub_imm_reg_i32") (param $a i32) (result i32)
    (i32.sub (i32.const 100) (i32.add (local.get $a) (i32.const 3))))

  (func (export "sub_imm_reg_i64") (param $a i64) (result i64)
    (i64.sub (i64.const 0xffffffff) (i64.xor (local.get $a) (i64.const 0x55555555))))

  ;; 3. Shift/rotate with imm LHS and temp-reg RHS (CL load before Ret write).
  (func (export "shift_imm_reg_i32") (param $s i32) (result i32)
    (i32.xor
      (i32.xor
        (i32.shl (i32.const 0x1234) (i32.and (local.get $s) (i32.const 31)))
        (i32.shr_u (i32.const -256) (i32.add (local.get $s) (i32.const 1))))
      (i32.xor
        (i32.shr_s (i32.const -256) (i32.add (local.get $s) (i32.const 1)))
        (i32.xor
          (i32.rotl (i32.const 0x01020304) (i32.add (local.get $s) (i32.const 3)))
          (i32.rotr (i32.const 0x80000001) (i32.add (local.get $s) (i32.const 5)))))))

  (func (export "shift_imm_reg_i64") (param $s i64) (result i64)
    (i64.xor
      (i64.shl (i64.const 0xffffffff) (i64.and (local.get $s) (i64.const 63)))
      (i64.xor
        (i64.shr_u (i64.const -1) (i64.add (local.get $s) (i64.const 7)))
        (i64.rotl (i64.const 0x80000001) (i64.add (local.get $s) (i64.const 11))))))

  ;; 4. Bit-count ops on temp-reg, imm, and spilled temp-mem (>6 live GPR temps).
  (func (export "bitcnt_i32") (param $x i32) (result i32)
    (i32.add
      (i32.add (i32.clz (i32.xor (local.get $x) (i32.const 0)))
               (i32.ctz (i32.add (local.get $x) (i32.const 1))))
      (i32.popcnt (i32.mul (local.get $x) (i32.const 3)))))

  (func (export "bitcnt_i64") (param $x i64) (result i64)
    (i64.add
      (i64.add (i64.clz (i64.or (local.get $x) (i64.const 0)))
               (i64.ctz (i64.add (local.get $x) (i64.const 0))))
      (i64.popcnt (i64.and (local.get $x) (i64.const 0xffffffff)))))

  ;; 5. Deep eval stack (>6 live GPR temps) hitting Ret.isMem() fallback paths
  ;;    for binary, sub, shift, and bitcount ops.
  (func (export "deep_stack_i32") (param $a i32) (param $b i32) (result i32)
    (local.get $a)                 ;; t0
    (local.get $b)                 ;; t1
    (i32.add (local.get $a) (i32.const 1)) ;; t2
    (i32.add (local.get $a) (i32.const 2)) ;; t3
    (i32.add (local.get $a) (i32.const 3)) ;; t4
    (i32.add (local.get $a) (i32.const 4)) ;; t5
    (i32.add (local.get $a) (i32.const 5)) ;; t6 (spilled)
    (i32.add (local.get $a) (i32.const 6)) ;; t7 (spilled)
    ;; Spilled LHS/RHS binary, sub, shift, bitcount:
    (i32.popcnt)
    (i32.shl)
    (i32.sub)
    (i32.add)
    (i32.xor)
    (i32.sub)
    (i32.add)
    (i32.add))

  (func (export "deep_sub_imm_shift") (param $x i32) (param $s i32) (result i32)
    (local.get $x)
    (local.get $x)
    (local.get $x)
    (local.get $x)
    (local.get $x)
    (local.get $x)
    (i32.sub (i32.const 1000) (i32.shl (i32.const 3) (local.get $s)))
    (i32.add)
    (i32.add)
    (i32.add)
    (i32.add)
    (i32.add)
    (i32.add))

  ;; 6. Float commutative and non-commutative ops with pooled and spilled literals.
  (func (export "float_ops") (param $x f64) (result f64)
    (f64.sub
      (f64.const 100.5)
      (f64.add
        (f64.const 2.25)
        (f64.mul (f64.const 3.5) (local.get $x)))))

  (func (export "float_spilled_lits") (param $x f64) (result f64)
    (f64.add (f64.const 1.0)
      (f64.add (f64.const 2.0)
        (f64.add (f64.const 3.0)
          (f64.add (f64.const 4.0)
            (f64.add (f64.const 5.0)
              (f64.add (f64.const 6.0)
                (f64.add (f64.const 7.0)
                  (f64.add (f64.const 8.0)
                    (f64.add (f64.const 9.0)
                      (f64.add (f64.const 10.0) (local.get $x))))))))))))

  ;; 7. handleLoadAdd inside a loop with imm LHS and dynamic Base (Ret vs Base guard).
  (func (export "loop_load_add") (param $n i32) (result i32)
    (local $i i32)
    (local $acc i32)
    (loop $L
      (local.set $acc
        (i32.add
          (local.get $acc)
          (i32.add
            (i32.const 1000)
            (i32.load (i32.mul (local.get $i) (i32.const 4))))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $L (i32.lt_u (local.get $i) (local.get $n))))
    (local.get $acc))

  ;; 8. br_table with Bound = 1, 2, 4, 5 (small-table jmp + out-of-line table).
  (func (export "br_tab_1") (param $x i32) (result i32)
    (block $def
      (block $c0
        (br_table $c0 $def (local.get $x)))
      (return (i32.const 10)))
    (i32.const 99))

  (func (export "br_tab_2") (param $x i32) (result i32)
    (block $def
      (block $c1
        (block $c0
          (br_table $c0 $c1 $def (local.get $x)))
        (return (i32.const 10)))
      (return (i32.const 20)))
    (i32.const 99))

  (func (export "br_tab_4") (param $x i32) (result i32)
    (block $def
      (block $c3
        (block $c2
          (block $c1
            (block $c0
              (br_table $c0 $c1 $c2 $c3 $def (local.get $x)))
            (return (i32.const 10)))
          (return (i32.const 20)))
        (return (i32.const 30)))
      (return (i32.const 40)))
    (i32.const 99))

  (func (export "br_tab_5") (param $x i32) (result i32)
    (block $def
      (block $c4
        (block $c3
          (block $c2
            (block $c1
              (block $c0
                (br_table $c0 $c1 $c2 $c3 $c4 $def (local.get $x)))
              (return (i32.const 10)))
            (return (i32.const 20)))
          (return (i32.const 30)))
        (return (i32.const 40)))
      (return (i32.const 50)))
    (i32.const 99))
)

;; (((13+5)*7) & 0x7fff | 0x0f0f) ^ 0x55aa = (126 | 0x0f0f) ^ 0x55aa = 0x0f7f ^ 0x55aa = 0x5ad5
(assert_return (invoke "comm_i32" (i32.const 5)) (i32.const 0x5ad5))
;; (((0xdeadbeef + 1) * 0x13) | 0x89abcdef) & 0xffffffff ^ 0x80000000 = 0x0fefefff
(assert_return (invoke "comm_i64_u32" (i64.const 1)) (i64.const 0x0fefefff))
(assert_return (invoke "const_i64_boundaries" (i32.const 0)) (i64.const 0x7fffffff))
(assert_return (invoke "const_i64_boundaries" (i32.const 1)) (i64.const 0x80000000))
(assert_return (invoke "const_i64_boundaries" (i32.const 2)) (i64.const 0xffffffff))
(assert_return (invoke "const_i64_boundaries" (i32.const 3)) (i64.const 0x100000001b3))

(assert_return (invoke "sub_imm_reg_i32" (i32.const 7)) (i32.const 90))
(assert_return (invoke "sub_imm_reg_i32" (i32.const 120)) (i32.const -23))
(assert_return (invoke "sub_imm_reg_i64" (i64.const 0x55555550)) (i64.const 0xfffffffa))

(assert_return (invoke "shift_imm_reg_i32" (i32.const 0))
  (i32.const 0x84100a14))
(assert_return (invoke "shift_imm_reg_i32" (i32.const 32))
  (i32.const 0x84100a14))
(assert_return (invoke "shift_imm_reg_i64" (i64.const 1))
  (i64.const 0x00fff7fe00001001))

(assert_return (invoke "bitcnt_i32" (i32.const 0)) (i32.const 32))
(assert_return (invoke "bitcnt_i32" (i32.const 5)) (i32.const 34))
(assert_return (invoke "bitcnt_i64" (i64.const 0)) (i64.const 128))
(assert_return (invoke "bitcnt_i64" (i64.const 0x100000001)) (i64.const 32))

(assert_return (invoke "deep_stack_i32" (i32.const 10) (i32.const 2)) (i32.const 38))
(assert_return (invoke "deep_sub_imm_shift" (i32.const 1) (i32.const 4)) (i32.const 958))

(assert_return (invoke "float_ops" (f64.const 2.0)) (f64.const 91.25))
(assert_return (invoke "float_spilled_lits" (f64.const 0.5)) (f64.const 55.5))

;; Memory dwords: 0x04030201 + 0x40302010 + 0xccddeeff + 3000 = 0x11111cc8 (mod 2^32)
(assert_return (invoke "loop_load_add" (i32.const 3)) (i32.const 0x11111cc8))

(assert_return (invoke "br_tab_1" (i32.const 0)) (i32.const 10))
(assert_return (invoke "br_tab_1" (i32.const 1)) (i32.const 99))
(assert_return (invoke "br_tab_1" (i32.const -1)) (i32.const 99))
(assert_return (invoke "br_tab_2" (i32.const 0)) (i32.const 10))
(assert_return (invoke "br_tab_2" (i32.const 1)) (i32.const 20))
(assert_return (invoke "br_tab_2" (i32.const 2)) (i32.const 99))
(assert_return (invoke "br_tab_4" (i32.const 0)) (i32.const 10))
(assert_return (invoke "br_tab_4" (i32.const 1)) (i32.const 20))
(assert_return (invoke "br_tab_4" (i32.const 2)) (i32.const 30))
(assert_return (invoke "br_tab_4" (i32.const 3)) (i32.const 40))
(assert_return (invoke "br_tab_4" (i32.const 4)) (i32.const 99))
(assert_return (invoke "br_tab_5" (i32.const 0)) (i32.const 10))
(assert_return (invoke "br_tab_5" (i32.const 1)) (i32.const 20))
(assert_return (invoke "br_tab_5" (i32.const 2)) (i32.const 30))
(assert_return (invoke "br_tab_5" (i32.const 3)) (i32.const 40))
(assert_return (invoke "br_tab_5" (i32.const 4)) (i32.const 50))
(assert_return (invoke "br_tab_5" (i32.const 5)) (i32.const 99))
(assert_return (invoke "br_tab_5" (i32.const -1)) (i32.const 99))
