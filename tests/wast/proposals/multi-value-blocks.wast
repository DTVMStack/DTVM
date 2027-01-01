;; WebAssembly multi-value blocks and function signatures.

(module
  (type $p1_r2 (func (param i32) (result i32 i32)))
  (type $p2_r2 (func (param i32 i32) (result i32 i32)))
  (type $p2_r1 (func (param i32 i32) (result i32)))
  (type $p2_r0 (func (param i32 i32)))
  (type $p0_r2 (func (result i32 i32)))
  (type $p0_r3_mix (func (result i32 i64 f32)))
  (type $p0_r4_mix (func (result i32 i64 f32 f64)))
  (type $p4_r4_rev (func (param i32 i64 f32 f64) (result f64 f32 i64 i32)))
  (type $p4_r4_bal (func (param i32 i64 f32 f64) (result i32 i64 f32 f64)))
  (type $p0_r5_i64 (func (result i64 i64 i64 i64 i64)))
  (type $p1_r1 (func (param i32) (result i32)))
  (type $p2_i32_i64_r2_i32_i64 (func (param i32 i64) (result i32 i64)))
  (type $p0_r2_i32_i64 (func (result i32 i64)))
  (type $p2_r1_i32_i64 (func (param i32 i64) (result i32)))
  (type $p4_loop_mix (func (param i32 i64 f32 f64) (result i64)))

  ;; block: 1 param -> 2 results
  (func (export "block_dup") (param i32) (result i32)
    (local.get 0)
    (block (type $p1_r2)
      (local.get 0))
    (i32.add))

  ;; block: 2 params -> 2 results (parallel copy swap via br)
  (func (export "block_swap_br") (param i32 i32 i32) (result i32)
    (local.get 0)
    (local.get 1)
    (block (type $p2_r2)
      (local.get 2)
      (if (param i32 i32) (result i32 i32)
        (then
          (br 1)))
      (local.get 0)
      (local.get 1)
      (i32.add)
      (drop)
      (drop)
      (drop)
      (local.get 1)
      (local.get 0))
    (i32.const 10)
    (i32.mul)
    (i32.add))

  ;; block: 2 params -> 0 results
  (func (export "block_consume") (param i32 i32) (result i32)
    (local $sum i32)
    (local.get 0)
    (local.get 1)
    (block (type $p2_r0)
      (i32.add)
      (local.set $sum))
    (local.get $sum))

  ;; block: 0 params -> 2 results, early br
  (func (export "block_r2_br") (param i32) (result i32)
    (block (type $p0_r2)
      (i32.const 3)
      (i32.const 7)
      (br_if 0 (local.get 0))
      (drop)
      (drop)
      (i32.const 10)
      (i32.const 20))
    (i32.sub))

  ;; block: >2 results (3 mixed types, exercises ExtReturnTypes)
  (func (export "block_r3_mix") (param i32) (result i32)
    (local $i i32)
    (local $j i64)
    (local $f f32)
    (block (type $p0_r3_mix)
      (local.get 0)
      (i64.const 5)
      (f32.const 2.5))
    (local.set $f)
    (local.set $j)
    (local.set $i)
    (i32.add
      (local.get $i)
      (i32.add (i32.wrap_i64 (local.get $j)) (i32.trunc_f32_s (local.get $f)))))

  ;; block: 4 mixed types reversed (param i32 i64 f32 f64) -> (result f64 f32 i64 i32)
  (func (export "block_p4_r4_rev") (param i32 i64 f32 f64) (result i64)
    (local $i32 i32)
    (local $i64 i64)
    (local $f32 f32)
    (local $f64 f64)
    (local.get 0)
    (local.get 1)
    (local.get 2)
    (local.get 3)
    (block (type $p4_r4_rev)
      (local.set $f64)
      (local.set $f32)
      (local.set $i64)
      (local.set $i32)
      (local.get $f64)
      (local.get $f32)
      (local.get $i64)
      (local.get $i32))
    (local.set $i32)
    (local.set $i64)
    (local.set $f32)
    (local.set $f64)
    (i64.add
      (i64.add (i64.extend_i32_s (local.get $i32)) (local.get $i64))
      (i64.add (i64.trunc_f32_s (local.get $f32)) (i64.trunc_f64_s (local.get $f64)))))

  ;; block: 5 i64 results (exercises ExtReturnTypes > 2 and multi-cell copying)
  (func (export "block_r5_i64") (result i64)
    (block (type $p0_r5_i64)
      (i64.const 100)
      (i64.const 20)
      (i64.const 3)
      (i64.const 4000)
      (i64.const 50000))
    (i64.add)
    (i64.add)
    (i64.add)
    (i64.add))

  ;; block with div_s (FLAG_TEMP_MEM in Singlepass) fed into chained multi-value blocks
  (func (export "block_div_chain") (param i32 i32) (result i32)
    (local $a i32)
    (local $b i32)
    (i32.div_s (local.get 0) (local.get 1))
    (block (type $p1_r2)
      (i32.const 1)
      (i32.add)
      (local.get 1))
    (block (type $p2_r2)
      (local.set $b)
      (local.set $a)
      (i32.mul (local.get $a) (i32.const 2))
      (i32.add (local.get $b) (i32.const 3)))
    (i32.add))

  ;; loop: Fibonacci using pure loop params (tests alias-safe parallel copy)
  (func (export "loop_fib") (param $n i32) (result i32)
    (local $i i32)
    (local $a i32)
    (local $b i32)
    (i32.const 0)
    (i32.const 1)
    (loop (type $p2_r1)
      (local.set $b)
      (local.set $a)
      (local.get $i)
      (local.get $n)
      (i32.lt_u)
      (if (result i32)
        (then
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (local.get $b)
          (i32.add (local.get $a) (local.get $b))
          (br 1))
        (else
          (local.get $a)))))

  ;; loop: swap params directly on stack with br_if after compare (tests fusion guard)
  (func (export "loop_swap") (param $a i32) (param $b i32) (param $k i32) (result i32)
    (local $x i32)
    (local $y i32)
    (local.get $a)
    (local.get $b)
    (loop (type $p2_r1)
      (local.set $y)
      (local.set $x)
      (local.get $y)
      (local.get $x)
      (local.set $k (i32.sub (local.get $k) (i32.const 1)))
      (local.get $k)
      (i32.const 0)
      (i32.gt_s)
      (br_if 0)
      (drop)))

  ;; loop: mixed types (i32, i64, f32, f64) -> i64
  (func (export "loop_mix") (param $n i32) (result i64)
    (local $cnt i32)
    (local $acc i64)
    (local $f f32)
    (local $d f64)
    (local.get $n)
    (i64.const 0)
    (f32.const 1.0)
    (f64.const 2.0)
    (loop (type $p4_loop_mix)
      (local.set $d)
      (local.set $f)
      (local.set $acc)
      (local.set $cnt)
      (local.get $cnt)
      (i32.eqz)
      (if (result i64)
        (then
          (i64.add (local.get $acc)
                   (i64.add (i64.trunc_f32_s (local.get $f))
                            (i64.trunc_f64_s (local.get $d)))))
        (else
          (i32.sub (local.get $cnt) (i32.const 1))
          (i64.add (local.get $acc) (i64.extend_i32_s (local.get $cnt)))
          (f32.add (local.get $f) (f32.const 1.0))
          (f64.add (local.get $d) (f64.const 1.0))
          (br 1)))))

  ;; if/else with params + results, plus compare immediately before `if` (fusion guard)
  (func (export "if_else_swap") (param i32 i32) (result i32)
    (local $x i32)
    (local $y i32)
    (local.get 0)
    (local.get 1)
    (local.get 0)
    (local.get 1)
    (i32.lt_s)
    (if (type $p2_r2)
      (then
        (local.set $y)
        (local.set $x)
        (local.get $y)
        (local.get $x))
      (else
        (local.set $y)
        (local.set $x)
        (i32.add (local.get $x) (i32.const 10))
        (i32.add (local.get $y) (i32.const 20))))
    (i32.mul (i32.const 100))
    (i32.add))

  ;; balanced if without else (1 param -> 1 result)
  (func (export "if_no_else_p1") (param $x i32) (param $c i32) (result i32)
    (local.get $x)
    (local.get $c)
    (if (type $p1_r1)
      (then
        (i32.const 1)
        (i32.add))))

  ;; balanced if without else (4 mixed params -> same 4 mixed results)
  (func (export "if_no_else_p4") (param i32 i64 f32 f64 i32) (result i64)
    (local $i i32)
    (local $j i64)
    (local $f f32)
    (local $d f64)
    (local.get 0)
    (local.get 1)
    (local.get 2)
    (local.get 3)
    (local.get 4)
    (if (type $p4_r4_bal)
      (then
        (local.set $d)
        (local.set $f)
        (local.set $j)
        (local.set $i)
        (i32.add (local.get $i) (i32.const 10))
        (i64.add (local.get $j) (i64.const 20))
        (f32.add (local.get $f) (f32.const 3.0))
        (f64.add (local.get $d) (f64.const 4.0))))
    (local.set $d)
    (local.set $f)
    (local.set $j)
    (local.set $i)
    (i64.add
      (i64.add (i64.extend_i32_s (local.get $i)) (local.get $j))
      (i64.add (i64.trunc_f32_s (local.get $f)) (i64.trunc_f64_s (local.get $d)))))

  ;; balanced if without else containing br 0 in then
  (func (export "if_no_else_br") (param $x i32) (param $y i64) (param $c i32) (result i64)
    (local $res_i32 i32)
    (local $res_i64 i64)
    (local.get $x)
    (local.get $y)
    (local.get $c)
    (if (type $p2_i32_i64_r2_i32_i64)
      (then
        (drop)
        (drop)
        (i32.const 7)
        (i64.const 9)
        (br 0)))
    (local.set $res_i64)
    (local.set $res_i32)
    (i64.add (i64.extend_i32_s (local.get $res_i32)) (local.get $res_i64)))

  ;; br_table with mixed targets: loop (param i32 i32), block (result i32 i32), if (result i32 i32)
  (func (export "br_table_mixed") (param $sel i32) (result i32)
    (local $step i32)
    (local $a i32)
    (local $b i32)
    (block (type $p0_r2)
      (i32.const 1)
      (i32.const 2)
      (loop (type $p2_r2)
        (local.set $b)
        (local.set $a)
        (local.get $step)
        (if (type $p0_r2)
          (then
            (local.get $b)
            (local.get $a)
            (local.get $sel)
            (br_table 2 1 0 2))
          (else
            (local.set $step (i32.const 1))
            (i32.add (local.get $a) (i32.const 10))
            (i32.add (local.get $b) (i32.const 20))
            (local.get $sel)
            (br_table 1 2 0 2)))
        (drop)
        (drop)
        (i32.const 99)
        (i32.const 1)))
    (i32.mul (i32.const 100))
    (i32.add))

  ;; br_table with constant immediate index
  (func (export "br_table_const") (param $c i32) (result i32)
    (block (type $p0_r2)
      (block (type $p0_r2)
        (i32.const 5)
        (i32.const 8)
        (i32.const 1)
        (br_table 0 1 1))
      (i32.add)
      (i32.const 100)
      (br 0))
    (i32.mul (i32.const 10))
    (i32.add))

  ;; polymorphic stack at block end with multi-value result (tests checkTopTypes fix)
  (func (export "poly_end") (param $c i32) (result i64)
    (local $res_i32 i32)
    (local $res_i64 i64)
    (block (type $p0_r2_i32_i64)
      (local.get $c)
      (if
        (then
          (unreachable)
          (i64.const 123)
          (br 1)))
      (i32.const 4)
      (i64.const 5))
    (local.set $res_i64)
    (local.set $res_i32)
    (i64.add (i64.extend_i32_s (local.get $res_i32)) (local.get $res_i64)))

  ;; unreachable followed by multi-value block (tests skipCurrentBlock on s33)
  (func (export "poly_skip") (param $c i32) (result i32)
    (block (type $p0_r2)
      (local.get $c)
      (if (then
        (unreachable)
        (i32.const 1)
        (block (type $p1_r2)
          (drop)
          (i32.const 2)
          (i32.const 3))
        (drop)
        (drop)))
      (i32.const 11)
      (i32.const 22))
    (i32.add))

  ;; interpreter fusion guard: MVP loop before AND after a multi-value block
  (func (export "fusion_guard") (param $n i32) (result i32)
    (local $i i32)
    (local $acc i32)
    (loop $l1
      (local.set $acc (i32.add (local.get $acc) (local.get $i)))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $l1 (i32.lt_u (local.get $i) (local.get $n))))
    (local.get $acc)
    (block (type $p1_r2)
      (i32.const 1))
    (i32.add)
    (local.set $acc)
    (local.set $i (i32.const 0))
    (loop $l2
      (local.set $acc (i32.add (local.get $acc) (i32.const 2)))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $l2 (i32.lt_u (local.get $i) (local.get $n))))
    (local.get $acc))

  ;; if with unreachable then and valid else (with params + results)
  (func (export "if_unreach_then") (param $x i32) (param $c i32) (result i32)
    (local.get $x)
    (local.get $c)
    (if (type $p1_r2)
      (then
        (unreachable))
      (else
        (i32.const 3)))
    (i32.add))
)

(assert_return (invoke "block_dup" (i32.const 21)) (i32.const 42))
(assert_return (invoke "block_swap_br" (i32.const 3) (i32.const 7) (i32.const 1)) (i32.const 73))
(assert_return (invoke "block_swap_br" (i32.const 3) (i32.const 7) (i32.const 0)) (i32.const 37))
(assert_return (invoke "block_consume" (i32.const 13) (i32.const 29)) (i32.const 42))
(assert_return (invoke "block_r2_br" (i32.const 1)) (i32.const -4))
(assert_return (invoke "block_r2_br" (i32.const 0)) (i32.const -10))
(assert_return (invoke "block_r3_mix" (i32.const 10)) (i32.const 17))
(assert_return (invoke "block_p4_r4_rev" (i32.const 1) (i64.const 2) (f32.const 3.0) (f64.const 4.0)) (i64.const 10))
(assert_return (invoke "block_r5_i64") (i64.const 54123))
(assert_return (invoke "block_div_chain" (i32.const 20) (i32.const 4)) (i32.const 19))
(assert_return (invoke "loop_fib" (i32.const 0)) (i32.const 0))
(assert_return (invoke "loop_fib" (i32.const 1)) (i32.const 1))
(assert_return (invoke "loop_fib" (i32.const 10)) (i32.const 55))
(assert_return (invoke "loop_swap" (i32.const 11) (i32.const 22) (i32.const 1)) (i32.const 22))
(assert_return (invoke "loop_swap" (i32.const 11) (i32.const 22) (i32.const 2)) (i32.const 11))
(assert_return (invoke "loop_swap" (i32.const 11) (i32.const 22) (i32.const 3)) (i32.const 22))
(assert_return (invoke "loop_mix" (i32.const 4)) (i64.const 21))
(assert_return (invoke "if_else_swap" (i32.const 2) (i32.const 5)) (i32.const 205))
(assert_return (invoke "if_else_swap" (i32.const 5) (i32.const 2)) (i32.const 2215))
(assert_return (invoke "if_no_else_p1" (i32.const 7) (i32.const 0)) (i32.const 7))
(assert_return (invoke "if_no_else_p1" (i32.const 7) (i32.const 1)) (i32.const 8))
(assert_return (invoke "if_no_else_p4" (i32.const 1) (i64.const 2) (f32.const 3.0) (f64.const 4.0) (i32.const 0)) (i64.const 10))
(assert_return (invoke "if_no_else_p4" (i32.const 1) (i64.const 2) (f32.const 3.0) (f64.const 4.0) (i32.const 1)) (i64.const 47))
(assert_return (invoke "if_no_else_br" (i32.const 10) (i64.const 20) (i32.const 0)) (i64.const 30))
(assert_return (invoke "if_no_else_br" (i32.const 10) (i64.const 20) (i32.const 1)) (i64.const 16))
(assert_return (invoke "br_table_mixed" (i32.const 0)) (i32.const 1122))
(assert_return (invoke "br_table_mixed" (i32.const 1)) (i32.const 2211))
(assert_return (invoke "br_table_mixed" (i32.const 2)) (i32.const 199))
(assert_return (invoke "br_table_mixed" (i32.const 9)) (i32.const 2211))
(assert_return (invoke "br_table_const" (i32.const 0)) (i32.const 85))
(assert_return (invoke "poly_end" (i32.const 0)) (i64.const 9))
(assert_trap (invoke "poly_end" (i32.const 1)) "unreachable")
(assert_return (invoke "poly_skip" (i32.const 0)) (i32.const 33))
(assert_trap (invoke "poly_skip" (i32.const 1)) "unreachable")
(assert_return (invoke "fusion_guard" (i32.const 5)) (i32.const 21))
(assert_return (invoke "if_unreach_then" (i32.const 10) (i32.const 0)) (i32.const 13))
(assert_trap (invoke "if_unreach_then" (i32.const 10) (i32.const 1)) "unreachable")

;; Valid non-minimal positive s33 type index 0 (\x80\x00)
(module binary
  "\00\61\73\6d\01\00\00\00\01\0c\02\60\01\7f\02\7f\7f\60\01\7f\01\7f\03\02\01\01\07\0e\01\0a\64\75\70\5f\70\61\64\64\65\64\00\00\0a\0d\01\0b\00\20\00\02\80\00\20\00\0b\6a\0b"
)
(assert_return (invoke "dup_padded" (i32.const 19)) (i32.const 38))

;; Valid 5-byte positive s33 type index 0 (\x80\x80\x80\x80\x00)
(module binary
  "\00\61\73\6d\01\00\00\00\01\0c\02\60\01\7f\02\7f\7f\60\01\7f\01\7f\03\02\01\01\07\0e\01\0a\64\75\70\5f\35\62\79\74\65\73\00\00\0a\10\01\0e\00\20\00\02\80\80\80\80\00\20\00\0b\6a\0b"
)
(assert_return (invoke "dup_5bytes" (i32.const 23)) (i32.const 46))

;; Valid 5-byte s33 inside skipped if-branch (findBlockAddrSlow / skipBlockType)
(module binary
  "\00\61\73\6d\01\00\00\00\01\0c\02\60\01\7f\02\7f\7f\60\01\7f\01\7f\03\02\01\01\07\0d\01\09\73\6b\69\70\5f\73\33\33\70\00\00\0a\18\01\16\00\20\00\04\7f\41\01\02\80\80\80\80\00\41\02\0b\6a\05\41\2a\0b\0b"
)
(assert_return (invoke "skip_s33p" (i32.const 0)) (i32.const 42))
(assert_return (invoke "skip_s33p" (i32.const 1)) (i32.const 3))

;; Validation rejections.
;; Entry param mismatch
(assert_invalid
  (module
    (type $t (func (param i32 i64) (result i32)))
    (func (block (type $t) (drop) (i32.const 0)) (drop)))
  "type mismatch"
)

;; Exit result mismatch
(assert_invalid
  (module
    (type $t (func (param i32) (result i32 i32)))
    (func (i32.const 1) (block (type $t)) (drop) (drop)))
  "type mismatch"
)

;; Unbalanced if without else (different types)
(assert_invalid
  (module
    (type $t (func (param i32) (result i64)))
    (func (result i64)
      (i32.const 1)
      (i32.const 0)
      (if (type $t) (then (i64.extend_i32_s)))))
  "else branch missing"
)

;; Unbalanced if without else (different arity)
(assert_invalid
  (module
    (type $t (func (param i32) (result i32 i32)))
    (func (result i32)
      (i32.const 1)
      (i32.const 0)
      (if (type $t) (then (i32.const 2)))
      (drop)))
  "else branch missing"
)

;; Else branch result mismatch
(assert_invalid
  (module
    (type $t (func (param i32) (result i32 i64)))
    (func
      (i32.const 1)
      (i32.const 0)
      (if (type $t)
        (then (i64.const 2))
        (else (i32.const 2)))
      (drop)
      (drop)))
  "type mismatch"
)

;; br_table target mismatch (block i32 vs block i64)
(assert_invalid
  (module
    (func (result i32)
      (block (result i64)
        (block (result i32)
          (i32.const 1)
          (i32.const 0)
          (br_table 0 1))
        (i64.extend_i32_s))
      (i32.wrap_i64)))
  "br_table targets"
)

;; br_table target mismatch (loop param i32 vs block result i64)
(assert_invalid
  (module
    (type $lp (func (param i32) (result i32)))
    (func (result i32)
      (block (result i64)
        (i32.const 1)
        (loop (type $lp)
          (i32.const 0)
          (br_table 0 1))
        (i64.extend_i32_s))
      (i32.wrap_i64)))
  "br_table targets"
)

;; Extra concrete value after unreachable at multi-value block end
(assert_invalid
  (module
    (type $r2 (func (result i32 i64)))
    (func (block (type $r2) (unreachable) (i32.const 1) (i32.const 2) (i64.const 3)) (drop) (drop)))
  "type mismatch"
)

;; OOB type index (5)
(assert_invalid
  (module binary
    "\00\61\73\6d\01\00\00\00\01\04\01\60\00\00\03\02\01\00\0a\07\01\05\00\02\05\0b\0b"
  )
  "unknown type"
)

;; Non-minimal negative s33 = -1 (\xff\x7f instead of 0x7f)
(assert_invalid
  (module binary
    "\00\61\73\6d\01\00\00\00\01\05\01\60\00\01\7f\03\02\01\00\0a\0a\01\08\00\02\ff\7f\41\01\0b\0b"
  )
  "invalid value type"
)

;; Non-minimal negative s33 = -64 (\xc0\x7f instead of 0x40)
(assert_invalid
  (module binary
    "\00\61\73\6d\01\00\00\00\01\04\01\60\00\00\03\02\01\00\0a\08\01\06\00\02\c0\7f\0b\0b"
  )
  "invalid value type"
)

;; Negative s33 = -63 (\x41)
(assert_invalid
  (module binary
    "\00\61\73\6d\01\00\00\00\01\04\01\60\00\00\03\02\01\00\0a\07\01\05\00\02\41\0b\0b"
  )
  "invalid value type"
)

;; Invalid 5-byte s33 high bits (\x80\x80\x80\x80\x20)
(assert_invalid
  (module binary
    "\00\61\73\6d\01\00\00\00\01\04\01\60\00\00\03\02\01\00\0a\0b\01\09\00\02\80\80\80\80\20\0b\0b"
  )
  "integer too large"
)

;; Overlong 6-byte s33 (\x80\x80\x80\x80\x80\x00)
(assert_invalid
  (module binary
    "\00\61\73\6d\01\00\00\00\01\04\01\60\00\00\03\02\01\00\0a\0c\01\0a\00\02\80\80\80\80\80\00\0b\0b"
  )
  "integer representation too long"
)

;; Negative 5-byte s33 = -2^32 (\x80\x80\x80\x80\x70)
(assert_invalid
  (module binary
    "\00\61\73\6d\01\00\00\00\01\04\01\60\00\00\03\02\01\00\0a\0b\01\09\00\02\80\80\80\80\70\0b\0b"
  )
  "invalid value type"
)

(module
  (type $tuple (func (param i32) (result i32 i64 f32 f64)))
  (global $bias i32 (i32.const 1))
  (table 2 funcref)
  (elem (i32.const 0) $values $wrong)
  (func $values (export "values") (type $tuple)
    local.get 0 global.get $bias i32.add i64.const 8589934593
    f32.const -0.5 f64.const 2.25)
  (func $wrong (param i32) (result i32 i64 f32 i64)
    local.get 0 i64.const 1 f32.const 0 i64.const 2)
  (func (export "indirect") (param i32) (result i32 i64 f32 f64)
    i32.const 10 local.get 0 call_indirect (type $tuple))
  (func (export "twice") (result i32 i64 f32 f64 i32 i64 f32 f64)
    i32.const 20 call $values i32.const 30 call $values return)
  (func (export "branch") (result i32 i64 f32 f64)
    i32.const 40 call $values br 0)
  (func $pair (param i32) (result i32 i32)
    local.get 0 i32.eqz
    if
      i32.const 3 i32.const 4 return
    end
    local.get 0 i32.const 1 i32.sub call $pair
    i32.const 1 i32.add)
  (func (export "sum") (result i32)
    i32.const 5 call $pair i32.add)
  (func $trap (result i32 i64) unreachable)
  ;; WABT 1.0.27 emits malformed JSON for assert_trap with multiple results.
  (func (export "trap") call $trap drop drop)
  (func (export "wrong-type")
    i32.const 10 i32.const 1 call_indirect (type $tuple) drop drop drop drop)
  (func (export "wide") (result i64 i64 i64 i64 i64 i64 i64 i64)
    i64.const 1 i64.const 2 i64.const 3 i64.const 4
    i64.const 5 i64.const 6 i64.const 7 i64.const 8)
)
(assert_return (invoke "values" (i32.const 0))
  (i32.const 1) (i64.const 8589934593) (f32.const -0.5) (f64.const 2.25))
(assert_return (invoke "indirect" (i32.const 0))
  (i32.const 11) (i64.const 8589934593) (f32.const -0.5) (f64.const 2.25))
(assert_trap (invoke "wrong-type") "indirect call type mismatch")
(assert_trap (invoke "trap") "unreachable")
(assert_return (invoke "wide")
  (i64.const 1) (i64.const 2) (i64.const 3) (i64.const 4)
  (i64.const 5) (i64.const 6) (i64.const 7) (i64.const 8))
(assert_return (invoke "twice")
  (i32.const 21) (i64.const 8589934593) (f32.const -0.5) (f64.const 2.25)
  (i32.const 31) (i64.const 8589934593) (f32.const -0.5) (f64.const 2.25))
(assert_return (invoke "branch")
  (i32.const 41) (i64.const 8589934593) (f32.const -0.5) (f64.const 2.25))
(assert_return (invoke "sum") (i32.const 12))

(assert_invalid (module (func (result i32 i64) i32.const 1)) "type mismatch")
(assert_invalid
  (module (func (result i32 i64 f32) i32.const 1 i64.const 2 f64.const 3 return))
  "type mismatch")
(assert_invalid
  (module
    (func $f (result i32 i64) i32.const 1 i64.const 2)
    (func (result i64 i32) call $f))
  "type mismatch")

(assert_unlinkable
  (module (import "spectest" "print_i32" (func (param i32) (result i32 i32))))
  "incompatible import type")

;; ExtReturnTypes (>2 returns) exception-unwind cleanup check: invalid 2nd valtype (0x55)
(assert_invalid
  (module binary
    "\00\61\73\6d\01\00\00\00\01\07\01\60\00\03\7f\55\7e"
  )
  "invalid value type"
)
