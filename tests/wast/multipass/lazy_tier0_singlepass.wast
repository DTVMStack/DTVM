;; Exercises mixed Multipass <-> Tier-0 Singlepass interop in Lazy Multipass:
;; - Exported Multipass Greedy functions calling private Tier-0 Singlepass helpers
;; - Private Tier-0 Singlepass helpers calling exported Multipass Greedy functions
;; - Callee-saved register preservation across nested mixed calls
;; - Register + stack overflow arguments (8 i64 + 10 f64 params) both ways
;; - memory.grow inside Multipass called by Tier-0, and inside Tier-0 called by
;;   both Tier-0 and Multipass (verifying MemBase/MemSize reload)
;; - call_indirect and global mutations across mixed tiers
;; - Traps (div-by-zero, int overflow, unreachable, OOB) and recovery across tiers

(module
  (memory 1 4)
  (global $g (mut i64) (i64.const 100))

  (type $i32_to_i32 (func (param i32) (result i32)))
  (type $wide_sig (func
    (param i64 i64 i64 i64 i64 i64 i64 i64
           f64 f64 f64 f64 f64 f64 f64 f64 f64 f64)
    (result f64)))

  (table 4 funcref)
  (elem (i32.const 0) $tier0_inc $mp_mul3 $tier0_trap_div0 $mp_trap_oob)

  ;; Exported Multipass function (compiled by BG Greedy)
  (func $mp_mul3 (export "mp_mul3") (param $x i32) (result i32)
    (global.set $g (i64.add (global.get $g) (i64.extend_i32_s (local.get $x))))
    (i32.mul (local.get $x) (i32.const 3))
  )

  ;; Exported Multipass memory.grow helper
  (func $mp_grow_and_write (export "mp_grow_and_write")
    (param $pages i32) (param $val i32) (result i32)
    (local $old i32)
    (local.set $old (memory.grow (local.get $pages)))
    (if (i32.ge_s (local.get $old) (i32.const 0))
      (then
        (i32.store (i32.shl (local.get $old) (i32.const 16)) (local.get $val))
      )
    )
    (local.get $old)
  )

  ;; Exported Multipass OOB trap
  (func $mp_trap_oob (export "mp_trap_oob") (param $addr i32) (result i32)
    (i32.load (local.get $addr))
  )

  ;; Exported Multipass wide-argument callee (8 i64 + 10 f64 -> stack args!)
  (func $mp_wide_callee (export "mp_wide_callee") (type $wide_sig)
    (f64.add
      (f64.convert_i64_s
        (i64.add
          (i64.add (i64.add (local.get 0) (local.get 1))
                   (i64.add (local.get 2) (local.get 3)))
          (i64.add (i64.add (local.get 4) (local.get 5))
                   (i64.add (local.get 6) (local.get 7)))))
      (f64.add
        (f64.add
          (f64.add (local.get 8) (local.get 9))
          (f64.add (local.get 10) (local.get 11)))
        (f64.add
          (f64.add (local.get 12) (local.get 13))
          (f64.add (f64.add (local.get 14) (local.get 15))
                   (f64.add (local.get 16) (local.get 17))))))
  )

  ;; Private Tier-0 Singlepass leaf
  (func $tier0_inc (param $x i32) (result i32)
    (global.set $g (i64.add (global.get $g) (i64.const 1)))
    (i32.add (local.get $x) (i32.const 1))
  )

  ;; Private Tier-0 Singlepass calling Multipass and back to Tier-0
  (func $tier0_mixed_chain (param $x i32) (result i32)
    (local $a i32)
    (local $b i32)
    (local.set $a (call $tier0_inc (local.get $x)))
    (local.set $b (call $mp_mul3 (local.get $a)))
    (i32.add (local.get $b) (call $tier0_inc (local.get $b)))
  )

  ;; Private Tier-0 Singlepass wide-argument callee calling Multipass wide callee
  (func $tier0_wide_bridge (type $wide_sig)
    (f64.add
      (f64.const 0.5)
      (call $mp_wide_callee
        (local.get 0) (local.get 1) (local.get 2) (local.get 3)
        (local.get 4) (local.get 5) (local.get 6) (local.get 7)
        (local.get 8) (local.get 9) (local.get 10) (local.get 11)
        (local.get 12) (local.get 13) (local.get 14) (local.get 15)
        (local.get 16) (local.get 17)))
  )

  ;; Private Tier-0 calling Multipass memory.grow then reading the new page
  (func $tier0_calls_mp_grow (param $val i32) (result i32)
    (local $old i32)
    (local $addr i32)
    (local.set $old (call $mp_grow_and_write (i32.const 1) (local.get $val)))
    (local.set $addr (i32.shl (local.get $old) (i32.const 16)))
    (i32.add
      (i32.load (local.get $addr))
      (memory.size))
  )

  ;; Private Tier-0 growing memory itself
  (func $tier0_grow_self (param $val i32) (result i32)
    (local $old i32)
    (local.set $old (memory.grow (i32.const 1)))
    (i32.store (i32.shl (local.get $old) (i32.const 16)) (local.get $val))
    (local.get $old)
  )

  ;; Private Tier-0 calling another Tier-0 that grows memory, then reading new page
  (func $tier0_calls_tier0_grow (param $val i32) (result i32)
    (local $old i32)
    (local.set $old (call $tier0_grow_self (local.get $val)))
    (i32.add
      (i32.load (i32.shl (local.get $old) (i32.const 16)))
      (memory.size))
  )

  ;; Private Tier-0 trap helpers
  (func $tier0_trap_div0 (param $d i32) (result i32)
    (i32.div_s (i32.const 100) (local.get $d))
  )

  (func $tier0_trap_overflow (param $a i32) (param $b i32) (result i32)
    (i32.div_s (local.get $a) (local.get $b))
  )

  (func $tier0_calls_mp_oob (param $addr i32) (result i32)
    (i32.add (call $mp_trap_oob (local.get $addr)) (i32.const 1))
  )

  ;; Private Tier-0 call_indirect dispatcher
  (func $tier0_indirect (param $idx i32) (param $x i32) (result i32)
    (call_indirect (type $i32_to_i32) (local.get $x) (local.get $idx))
  )

  ;; Exported Multipass entry points exercising callee-saved preservation across
  ;; Tier-0 calls with many live locals across the call boundary.
  (func (export "run_mixed_chain") (param $x i32) (result i32)
    (local $s1 i64) (local $s2 i64) (local $s3 i64)
    (local $s4 i64) (local $s5 i64) (local $r i32)
    (local.set $s1 (i64.add (i64.extend_i32_s (local.get $x)) (i64.const 11)))
    (local.set $s2 (i64.mul (local.get $s1) (i64.const 3)))
    (local.set $s3 (i64.xor (local.get $s2) (i64.const 7)))
    (local.set $s4 (i64.add (local.get $s3) (i64.const 19)))
    (local.set $s5 (i64.sub (local.get $s4) (local.get $s1)))
    (local.set $r (call $tier0_mixed_chain (local.get $x)))
    (i32.add
      (local.get $r)
      (i32.wrap_i64
        (i64.add (i64.add (local.get $s1) (local.get $s2))
                 (i64.add (i64.add (local.get $s3) (local.get $s4))
                          (local.get $s5)))))
  )

  (func (export "run_wide") (result f64)
    (call $tier0_wide_bridge
      (i64.const 1) (i64.const 2) (i64.const 3) (i64.const 4)
      (i64.const 5) (i64.const 6) (i64.const 7) (i64.const 8)
      (f64.const 1.0) (f64.const 2.0) (f64.const 3.0) (f64.const 4.0)
      (f64.const 5.0) (f64.const 6.0) (f64.const 7.0) (f64.const 8.0)
      (f64.const 9.0) (f64.const 10.0))
  )

  (func (export "run_mp_grow_via_tier0") (param $val i32) (result i32)
    (call $tier0_calls_mp_grow (local.get $val))
  )

  (func (export "run_tier0_grow_via_tier0") (param $val i32) (result i32)
    (call $tier0_calls_tier0_grow (local.get $val))
  )

  (func (export "run_indirect") (param $idx i32) (param $x i32) (result i32)
    (call $tier0_indirect (local.get $idx) (local.get $x))
  )

  (func (export "run_trap_div0") (param $d i32) (result i32)
    (call $tier0_trap_div0 (local.get $d))
  )

  (func (export "run_trap_overflow") (param $a i32) (param $b i32) (result i32)
    (call $tier0_trap_overflow (local.get $a) (local.get $b))
  )

  (func (export "run_trap_mp_oob") (param $addr i32) (result i32)
    (call $tier0_calls_mp_oob (local.get $addr))
  )

  (func (export "get_global") (result i64)
    (global.get $g)
  )
)

;; x=4:
;; s1=15, s2=45, s3=42, s4=61, s5=46 -> sum = 209
;; tier0_mixed_chain(4): a=5, b=15, 15 + 16 = 31
;; total = 240; global g = 100 + 1 + 5 + 1 = 107
(assert_return (invoke "run_mixed_chain" (i32.const 4)) (i32.const 240))
(assert_return (invoke "get_global") (i64.const 107))
;; Repeat call after stub patching
(assert_return (invoke "run_mixed_chain" (i32.const 4)) (i32.const 240))
(assert_return (invoke "get_global") (i64.const 114))

;; Wide args: sum(1..8)=36 + sum(1..10)=55 + 0.5 = 91.5
(assert_return (invoke "run_wide") (f64.const 91.5))
(assert_return (invoke "run_wide") (f64.const 91.5))

;; Memory grow across Multipass <-> Tier-0 boundaries (1 -> 2 -> 3 pages)
(assert_return (invoke "run_mp_grow_via_tier0" (i32.const 777)) (i32.const 779))
(assert_return (invoke "run_tier0_grow_via_tier0" (i32.const 888)) (i32.const 891))

;; call_indirect across tiers
(assert_return (invoke "run_indirect" (i32.const 0) (i32.const 9)) (i32.const 10))
(assert_return (invoke "run_indirect" (i32.const 1) (i32.const 9)) (i32.const 27))

;; Traps and recovery across mixed tiers
(assert_trap (invoke "run_trap_div0" (i32.const 0)) "integer divide by zero")
(assert_return (invoke "run_trap_div0" (i32.const 4)) (i32.const 25))
(assert_trap (invoke "run_trap_overflow" (i32.const -2147483648) (i32.const -1)) "integer overflow")
(assert_trap (invoke "run_indirect" (i32.const 2) (i32.const 0)) "integer divide by zero")
(assert_trap (invoke "run_trap_mp_oob" (i32.const 1048576)) "out of bounds memory access")
(assert_trap (invoke "run_indirect" (i32.const 3) (i32.const 1048576)) "out of bounds memory access")
;; Recovery after traps
(assert_return (invoke "run_wide") (f64.const 91.5))
(assert_return (invoke "run_mixed_chain" (i32.const 4)) (i32.const 240))
