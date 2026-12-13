;; Exercises validation-stage FunctionSummary classification and Tier-0
;; Singlepass + Private Tiering cooperation in Lazy Multipass:
;; - Non-loop functions with 0x03 bytes in immediates/locals/offsets
;; - Unreachable dead-code loops after unconditional branches
;; - Pure-register private looping helpers (Tier-0 start + private tiering)
;; - Depth-2 FP loops, depth-3 word loops, and loop-carried integer loops
;; - Traps and recovery across mixed Tier-0 / Initial-Greedy / Private-Greedy

(module
  (memory 1 2)

  ;; Non-loop helper containing multiple 0x03 immediate bytes:
  ;; local index 3, i32.const 3, load/store offset 3.
  (func $imm03_helper (param $x i32) (result i32)
    (local $l1 i32) (local $l2 i32) (local $l3 i32)
    (local.set $l3 (i32.const 3))
    (i32.store offset=3 (i32.const 0) (i32.add (local.get $x) (local.get $l3)))
    (i32.add (i32.load offset=3 (i32.const 0)) (local.get $l3))
  )

  ;; Unreachable loop inside dead code after br 0; must not trigger loop tiering.
  (func $dead_loop_helper (param $x i32) (result i32)
    (block $exit
      (br $exit)
      (loop $dead_outer
        (loop $dead_inner
          (drop (f64.add (f64.const 1.5) (f64.const 2.5)))
          (br $dead_inner)
        )
        (br $dead_outer)
      )
    )
    (i32.add (local.get $x) (i32.const 10))
  )

  ;; Pure-register private loop with 3 written locals (< 4 loop-carried):
  ;; starts on Tier-0 Singlepass and participates in private tiering when hot.
  (func $private_hot_loop
    (param $n i32)
    (param $a i64) (param $b i64) (param $c i64) (param $d i64)
    (param $e i64) (param $f i64) (param $g i64) (param $h i64)
    (result i64)
    (local $i i32) (local $x i64) (local $sum i64)
    (local.set $x (i64.const 1))
    (loop $again
      (local.set $x
        (i64.and
          (i64.add (i64.mul (local.get $x) (i64.const 1103515245)) (i64.const 12345))
          (i64.const 1023)))
      (local.set $sum (i64.add (local.get $sum) (local.get $x)))
      (br_if $again
        (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (local.get $n)))
    )
    (i64.add
      (local.get $sum)
      (i64.add
        (i64.add (i64.add (local.get $a) (local.get $b))
                 (i64.add (local.get $c) (local.get $d)))
        (i64.add (i64.add (local.get $e) (local.get $f))
                 (i64.add (local.get $g) (local.get $h)))))
  )

  ;; Qualifying depth-2 call-free FP loop (Initial Greedy).
  (func $nested_fp (param $n i32) (result f64)
    (local $i i32) (local $j i32) (local $acc f64)
    (loop $outer
      (local.set $j (i32.const 0))
      (loop $inner
        (local.set $acc (f64.add (local.get $acc) (f64.const 1.5)))
        (br_if $inner
          (i32.lt_u (local.tee $j (i32.add (local.get $j) (i32.const 1))) (local.get $n)))
      )
      (br_if $outer
        (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (local.get $n)))
    )
    (local.get $acc)
  )

  ;; Qualifying depth-3 call-free word loop (Initial Greedy).
  (func $deep_word (param $n i32) (result i32)
    (local $i i32) (local $j i32) (local $k i32)
    (i32.store (i32.const 64) (i32.const 1))
    (i32.store (i32.const 68) (i32.const 2))
    (loop $l1
      (local.set $j (i32.const 0))
      (loop $l2
        (local.set $k (i32.const 0))
        (loop $l3
          (i32.store (i32.const 64)
            (i32.add (i32.load (i32.const 64)) (i32.load (i32.const 68))))
          (br_if $l3
            (i32.lt_u (local.tee $k (i32.add (local.get $k) (i32.const 1))) (local.get $n)))
        )
        (br_if $l2
          (i32.lt_u (local.tee $j (i32.add (local.get $j) (i32.const 1))) (local.get $n)))
      )
      (br_if $l1
        (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (local.get $n)))
    )
    (i32.load (i32.const 64))
  )

  ;; Trap helper (cold Tier-0).
  (func $trap_div (param $d i32) (result i32)
    (i32.div_s (i32.const 42) (local.get $d))
  )

  (func (export "run_imm03") (param $x i32) (result i32)
    (i32.add (call $imm03_helper (local.get $x)) (call $dead_loop_helper (local.get $x)))
  )

  (func (export "run_hot") (param $iters i32) (param $trips i32) (result i64)
    (local $i i32) (local $acc i64)
    (loop $again
      (local.set $acc
        (i64.add (local.get $acc)
          (call $private_hot_loop (local.get $trips)
            (i64.const 1) (i64.const 2) (i64.const 3) (i64.const 4)
            (i64.const 5) (i64.const 6) (i64.const 7) (i64.const 8))))
      (br_if $again
        (i32.lt_u (local.tee $i (i32.add (local.get $i) (i32.const 1))) (local.get $iters)))
    )
    (local.get $acc)
  )

  (func (export "run_nested_fp") (param $n i32) (result f64)
    (call $nested_fp (local.get $n))
  )

  (func (export "run_deep_word") (param $n i32) (result i32)
    (call $deep_word (local.get $n))
  )

  (func (export "run_trap_div") (param $d i32) (result i32)
    (call $trap_div (local.get $d))
  )
)

;; imm03_helper(5) = 5 + 3 + 3 = 11; dead_loop_helper(5) = 15; sum = 26
(assert_return (invoke "run_imm03" (i32.const 5)) (i32.const 26))
(assert_return (invoke "run_imm03" (i32.const 5)) (i32.const 26))

;; private_hot_loop(trips=4):
;; sum = 1886; + (1+..+8=36) = 1922; 200 * 1922 = 384400
(assert_return (invoke "run_hot" (i32.const 1) (i32.const 4)) (i64.const 1922))
(assert_return (invoke "run_hot" (i32.const 200) (i32.const 4)) (i64.const 384400))

;; nested_fp(3) = 9 * 1.5 = 13.5
(assert_return (invoke "run_nested_fp" (i32.const 3)) (f64.const 13.5))
;; deep_word(2) = 1 + 8 * 2 = 17
(assert_return (invoke "run_deep_word" (i32.const 2)) (i32.const 17))

;; Trap and recovery
(assert_trap (invoke "run_trap_div" (i32.const 0)) "integer divide by zero")
(assert_return (invoke "run_trap_div" (i32.const 6)) (i32.const 7))
(assert_return (invoke "run_imm03" (i32.const 5)) (i32.const 26))
