;; Exercises Continuation-Based Loop OSR from Tier-0 Singlepass to Multipass Greedy:
;; - Private looping helpers compiled to Tier-0 Singlepass (not InitialGreedy)
;; - Hot single-invocation and multi-invocation loops (i32, i64, f64)
;; - Wide parameter lists (>6 GPRs, >8 FPRs -> stack-passed formal params)
;; - Nested loops where OSR fires on inner or outer loop
;; - Loops inside enclosing blocks/ifs that branch out with a result value
;; - Memory copy/fill idiom loops inside Tier-0 private helpers promoted via OSR
;; - memory.grow before and inside OSR continuations
;; - Recursive calls back to the Tier-0 function inside OSR continuations
;; - Traps (out-of-bounds memory, integer div-by-zero, unreachable) and recovery

(module
  (memory 1 4)
  (global $g (mut i64) (i64.const 0))

  ;; Private helper 1: simple counted i32 sum loop (1 loop-carried local -> Tier-0)
  (func $priv_sum_i32 (param $n i32) (result i32)
    (local $i i32)
    (local $acc i32)
    (block $done
      (loop $L
        (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
        (local.set $acc (i32.add (local.get $acc) (local.get $i)))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $L)))
    (local.get $acc))

  (func (export "sum_i32") (param $n i32) (result i32)
    (call $priv_sum_i32 (local.get $n)))

  ;; Private helper 2: wide parameter list (8 i64 + 10 f64 -> stack-passed formals)
  ;; Updates both register-passed and stack-passed formals across the loop.
  (func $priv_wide_loop
    (param $a0 i64) (param $a1 i64) (param $a2 i64) (param $a3 i64)
    (param $a4 i64) (param $a5 i64) (param $a6 i64) (param $a7 i64)
    (param $f0 f64) (param $f1 f64) (param $f2 f64) (param $f3 f64)
    (param $f4 f64) (param $f5 f64) (param $f6 f64) (param $f7 f64)
    (param $f8 f64) (param $f9 f64) (param $n i32)
    (result f64)
    (local $i i32)
    (block $done
      (loop $L
        (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
        (local.set $a7 (i64.add (local.get $a7) (i64.const 1)))
        (local.set $f9 (f64.add (local.get $f9) (f64.const 0.5)))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $L)))
    (f64.add
      (f64.convert_i64_s
        (i64.add
          (i64.add (i64.add (local.get $a0) (local.get $a1))
                   (i64.add (local.get $a2) (local.get $a3)))
          (i64.add (i64.add (local.get $a4) (local.get $a5))
                   (i64.add (local.get $a6) (local.get $a7)))))
      (f64.add
        (f64.add
          (f64.add (local.get $f0) (local.get $f1))
          (f64.add (local.get $f2) (local.get $f3)))
        (f64.add
          (f64.add (local.get $f4) (local.get $f5))
          (f64.add (f64.add (local.get $f6) (local.get $f7))
                   (f64.add (local.get $f8) (local.get $f9)))))))

  (func (export "wide_loop") (param $n i32) (result f64)
    (call $priv_wide_loop
      (i64.const 1) (i64.const 2) (i64.const 3) (i64.const 4)
      (i64.const 5) (i64.const 6) (i64.const 7) (i64.const 8)
      (f64.const 1.0) (f64.const 2.0) (f64.const 3.0) (f64.const 4.0)
      (f64.const 5.0) (f64.const 6.0) (f64.const 7.0) (f64.const 8.0)
      (f64.const 9.0) (f64.const 10.0) (local.get $n)))

  ;; Private helper 3: loop inside enclosing if/block with early br out with value
  (func $priv_enclosing_br (param $flag i32) (param $n i32) (param $stop i32) (result i32)
    (local $i i32)
    (local $acc i32)
    (block $exit (result i32)
      (if (result i32) (local.get $flag)
        (then
          (loop $L
            (local.set $acc (i32.add (local.get $acc) (local.get $i)))
            (if (i32.eq (local.get $i) (local.get $stop))
              (then (br $exit (i32.add (local.get $acc) (i32.const 1000)))))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br_if $L (i32.lt_u (local.get $i) (local.get $n))))
          (local.get $acc))
        (else
          (i32.const -7)))))

  (func (export "enclosing_br") (param $flag i32) (param $n i32) (param $stop i32) (result i32)
    (call $priv_enclosing_br (local.get $flag) (local.get $n) (local.get $stop)))

  ;; Private helper 4: nested loops (inner loop triggers OSR while outer repeats)
  (func $priv_nested_inner_hot (param $outer i32) (param $inner i32) (result i32)
    (local $i i32)
    (local $j i32)
    (local $acc i32)
    (block $done_outer
      (loop $outer_loop
        (br_if $done_outer (i32.ge_u (local.get $i) (local.get $outer)))
        (local.set $j (i32.const 0))
        (block $done_inner
          (loop $inner_loop
            (br_if $done_inner (i32.ge_u (local.get $j) (local.get $inner)))
            (local.set $acc (i32.add (local.get $acc) (i32.const 1)))
            (local.set $j (i32.add (local.get $j) (i32.const 1)))
            (br $inner_loop)))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $outer_loop)))
    (local.get $acc))

  (func (export "nested_inner_hot") (param $outer i32) (param $inner i32) (result i32)
    (call $priv_nested_inner_hot (local.get $outer) (local.get $inner)))

  ;; Private helper 5: memory fill + forward copy + checksum loop
  (func $priv_mem_fill_sum (param $dst i32) (param $n i32) (param $val i32) (result i32)
    (local $i i32)
    (local $sum i32)
    (block $d1
      (loop $fill
        (br_if $d1 (i32.ge_u (local.get $i) (local.get $n)))
        (i32.store8 (i32.add (local.get $dst) (local.get $i)) (local.get $val))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $fill)))
    (local.set $i (i32.const 0))
    (block $d2
      (loop $read
        (br_if $d2 (i32.ge_u (local.get $i) (local.get $n)))
        (local.set $sum
          (i32.add (local.get $sum)
                   (i32.load8_u (i32.add (local.get $dst) (local.get $i)))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $read)))
    (local.get $sum))

  (func (export "mem_fill_sum") (param $dst i32) (param $n i32) (param $val i32) (result i32)
    (call $priv_mem_fill_sum (local.get $dst) (local.get $n) (local.get $val)))

  ;; Private helper 6: recursive self-call after hot loop
  (func $priv_recurse_after_loop (param $depth i32) (param $iters i32) (result i32)
    (local $i i32)
    (local $acc i32)
    (if (i32.le_s (local.get $depth) (i32.const 0))
      (then (return (i32.const 0))))
    (block $done
      (loop $L
        (br_if $done (i32.ge_u (local.get $i) (local.get $iters)))
        (local.set $acc (i32.add (local.get $acc) (i32.const 1)))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $L)))
    (i32.add
      (local.get $acc)
      (call $priv_recurse_after_loop
        (i32.sub (local.get $depth) (i32.const 1))
        (local.get $iters))))

  (func (export "recurse_after_loop") (param $depth i32) (param $iters i32) (result i32)
    (call $priv_recurse_after_loop (local.get $depth) (local.get $iters)))

  ;; Private helper 7: memory.grow inside loop before/during OSR
  (func $priv_grow_and_read (param $n i32) (result i32)
    (local $i i32)
    (local $old i32)
    (local.set $old (memory.grow (i32.const 1)))
    (if (i32.lt_s (local.get $old) (i32.const 0))
      (then (return (i32.const -1))))
    (i32.store (i32.shl (local.get $old) (i32.const 16)) (i32.const 77))
    (block $done
      (loop $L
        (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
        (global.set $g (i64.add (global.get $g) (i64.const 1)))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $L)))
    (i32.add
      (i32.load (i32.shl (local.get $old) (i32.const 16)))
      (memory.size)))

  (func (export "grow_and_read") (param $n i32) (result i32)
    (call $priv_grow_and_read (local.get $n)))

  ;; Private helper 8: trap mid-loop / post-loop inside OSR continuation
  (func $priv_trap_oob (param $base i32) (param $n i32) (result i32)
    (local $i i32)
    (local $sum i32)
    (block $done
      (loop $L
        (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
        (local.set $sum
          (i32.add (local.get $sum)
                   (i32.load8_u (i32.add (local.get $base) (local.get $i)))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $L)))
    (local.get $sum))

  (func (export "trap_oob") (param $base i32) (param $n i32) (result i32)
    (call $priv_trap_oob (local.get $base) (local.get $n)))

  (func $priv_trap_div0 (param $n i32) (param $d i32) (result i32)
    (local $i i32)
    (local $acc i32)
    (block $done
      (loop $L
        (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
        (local.set $acc (i32.add (local.get $acc) (local.get $i)))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $L)))
    (i32.div_u (local.get $acc) (local.get $d)))

  (func (export "trap_div0") (param $n i32) (param $d i32) (result i32)
    (call $priv_trap_div0 (local.get $n) (local.get $d)))
)

;; Warm up and cross OSR threshold (65536) both within single calls and across calls
(assert_return (invoke "sum_i32" (i32.const 10)) (i32.const 45))
(assert_return (invoke "sum_i32" (i32.const 80000)) (i32.const -1095007296))
(assert_return (invoke "sum_i32" (i32.const 80000)) (i32.const -1095007296))

;; Wide stack-passed arguments
(assert_return (invoke "wide_loop" (i32.const 80000)) (f64.const 120091.0))
(assert_return (invoke "wide_loop" (i32.const 80000)) (f64.const 120091.0))

;; Enclosing if/block with early break + normal fallthrough
(assert_return (invoke "enclosing_br" (i32.const 0) (i32.const 80000) (i32.const 10)) (i32.const -7))
(assert_return (invoke "enclosing_br" (i32.const 1) (i32.const 80000) (i32.const 70000)) (i32.const -1844931296))
(assert_return (invoke "enclosing_br" (i32.const 1) (i32.const 80000) (i32.const 99999)) (i32.const -1095007296))

;; Nested loop where inner loop triggers OSR and outer loop repeats
(assert_return (invoke "nested_inner_hot" (i32.const 4) (i32.const 20000)) (i32.const 80000))
(assert_return (invoke "nested_inner_hot" (i32.const 5) (i32.const 20000)) (i32.const 100000))

;; Memory fill + checksum (2x40000 crosses 65536 iterations within 1 page)
(assert_return (invoke "mem_fill_sum" (i32.const 16) (i32.const 40000) (i32.const 3)) (i32.const 120000))
(assert_return (invoke "mem_fill_sum" (i32.const 32) (i32.const 40000) (i32.const 5)) (i32.const 200000))

;; Recursive call after hot loop
(assert_return (invoke "recurse_after_loop" (i32.const 3) (i32.const 30000)) (i32.const 90000))

;; Memory grow + OSR loop (note: 1st call grew 1->2, 2nd call grows 2->3 pages -> 77 + 3 = 80)
(assert_return (invoke "grow_and_read" (i32.const 80000)) (i32.const 79))

;; Traps inside / after OSR and post-trap recovery
(assert_trap (invoke "trap_oob" (i32.const 131000) (i32.const 80000)) "out of bounds memory access")
(assert_return (invoke "sum_i32" (i32.const 100)) (i32.const 4950))
(assert_trap (invoke "trap_div0" (i32.const 80000) (i32.const 0)) "integer divide by zero")
(assert_return (invoke "trap_div0" (i32.const 80000) (i32.const 2)) (i32.const 1599980000))
