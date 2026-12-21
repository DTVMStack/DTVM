;; Multipass Wasm frontend bounded small-callee inlining tests.
;; Covers leaf arithmetic, multi-param, traps, memory load/store (with and
;; without caller memory ops), nested calls, local non-aliasing, void callees,
;; early return/branch inside callee, recursion, and oversized callees.

(module
  (memory 1)
  (data (i32.const 0) "\01\02\03\04\05\06\07\08")
  (global $g (mut i32) (i32.const 10))

  ;; Basic leaf helper
  (func $add1 (param i32) (result i32)
    (i32.add (local.get 0) (i32.const 1)))

  (func (export "call_add1") (param i32) (result i32)
    (call $add1 (local.get 0)))

  ;; Multi-param arithmetic helper
  (func $fma (param i32 i32 i32) (result i32)
    (i32.add (i32.mul (local.get 0) (local.get 1)) (local.get 2)))

  (func (export "call_fma") (param i32 i32 i32) (result i32)
    (call $fma (local.get 0) (local.get 1) (local.get 2)))

  ;; Nested inline calls (depth 2)
  (func $double_plus_one (param i32) (result i32)
    (call $add1 (i32.shl (local.get 0) (i32.const 1))))

  (func (export "call_nested") (param i32) (result i32)
    (call $double_plus_one (call $add1 (local.get 0))))

  ;; Caller-local non-aliasing: callee overwrites its own locals 0 and 1
  (func $clobber_locals (param i32 i32) (result i32)
    (local i32)
    (local.set 2 (i32.add (local.get 0) (local.get 1)))
    (local.set 0 (i32.const 999))
    (local.set 1 (i32.const -999))
    (local.get 2))

  (func (export "no_local_alias") (param i32 i32) (result i32)
    (local i32)
    (local.set 2 (call $clobber_locals (local.get 0) (local.get 1)))
    (i32.add (i32.add (local.get 0) (local.get 1)) (local.get 2)))

  ;; Void callee with memory store side effect
  (func $store_i32 (param i32 i32)
    (i32.store (local.get 0) (local.get 1)))

  ;; Callee with memory load (caller has NO direct memory ops)
  (func $load_i32 (param i32) (result i32)
    (i32.load (local.get 0)))

  (func (export "mem_roundtrip_via_helpers") (param i32 i32) (result i32)
    (call $store_i32 (local.get 0) (local.get 1))
    (call $load_i32 (local.get 0)))

  ;; Caller WITH its own memory ops calling memory helper
  (func (export "mem_load_and_add") (param i32 i32) (result i32)
    (i32.store (i32.const 128) (local.get 1))
    (i32.add (call $load_i32 (local.get 0)) (i32.load (i32.const 128))))

  ;; Global get/set inside callee
  (func $bump_global (param i32) (result i32)
    (global.set $g (i32.add (global.get $g) (local.get 0)))
    (global.get $g))

  (func (export "call_bump_global") (param i32) (result i32)
    (call $bump_global (local.get 0)))

  ;; Trap inside callee: div_s by zero and overflow
  (func $div_s (param i32 i32) (result i32)
    (i32.div_s (local.get 0) (local.get 1)))

  (func (export "call_div_s") (param i32 i32) (result i32)
    (call $div_s (local.get 0) (local.get 1)))

  ;; Unreachable trap inside callee
  (func $always_trap (result i32)
    (unreachable))

  (func (export "call_trap") (result i32)
    (call $always_trap))

  ;; Early return inside callee must NOT return from caller
  (func $clamp_pos (param i32) (result i32)
    (if (i32.lt_s (local.get 0) (i32.const 0))
      (then (return (i32.const 0))))
    (local.get 0))

  (func (export "call_early_return") (param i32) (result i32)
    (i32.add (call $clamp_pos (local.get 0)) (i32.const 100)))

  ;; br/br_if inside callee targeting inner block and exit
  (func $br_helper (param i32) (result i32)
    (block (result i32)
      (drop (br_if 0 (i32.const 42) (i32.eq (local.get 0) (i32.const 1))))
      (drop (br_if 1 (i32.const 99) (i32.eq (local.get 0) (i32.const 2))))
      (i32.add (local.get 0) (i32.const 7))))

  (func (export "call_br_helper") (param i32) (result i32)
    (i32.add (call $br_helper (local.get 0)) (i32.const 1)))

  ;; Self-recursion (must not inline infinitely)
  (func $fact (export "fact") (param i32) (result i32)
    (if (result i32) (i32.le_s (local.get 0) (i32.const 1))
      (then (i32.const 1))
      (else (i32.mul (local.get 0) (call $fact (i32.sub (local.get 0) (i32.const 1)))))))

  ;; Mutual recursion (must not inline infinitely)
  (func $is_even (export "is_even") (param i32) (result i32)
    (if (result i32) (i32.eqz (local.get 0))
      (then (i32.const 1))
      (else (call $is_odd (i32.sub (local.get 0) (i32.const 1))))))

  (func $is_odd (param i32) (result i32)
    (if (result i32) (i32.eqz (local.get 0))
      (then (i32.const 0))
      (else (call $is_even (i32.sub (local.get 0) (i32.const 1))))))

  ;; Large callee (> 64 bytes of bytecode, must be rejected by size budget)
  (func $large_helper (param i32) (result i32)
    (local i32)
    (local.set 1 (local.get 0))
    (local.set 1 (i32.add (local.get 1) (i32.const 1)))
    (local.set 1 (i32.add (local.get 1) (i32.const 2)))
    (local.set 1 (i32.add (local.get 1) (i32.const 3)))
    (local.set 1 (i32.add (local.get 1) (i32.const 4)))
    (local.set 1 (i32.add (local.get 1) (i32.const 5)))
    (local.set 1 (i32.add (local.get 1) (i32.const 6)))
    (local.set 1 (i32.add (local.get 1) (i32.const 7)))
    (local.set 1 (i32.add (local.get 1) (i32.const 8)))
    (local.set 1 (i32.add (local.get 1) (i32.const 9)))
    (local.set 1 (i32.add (local.get 1) (i32.const 10)))
    (local.set 1 (i32.add (local.get 1) (i32.const 11)))
    (local.set 1 (i32.add (local.get 1) (i32.const 12)))
    (local.set 1 (i32.add (local.get 1) (i32.const 13)))
    (local.get 1))

  (func (export "call_large") (param i32) (result i32)
    (call $large_helper (local.get 0)))

  ;; Float helper
  (func $f64_fma (param f64 f64 f64) (result f64)
    (f64.add (f64.mul (local.get 0) (local.get 1)) (local.get 2)))

  (func (export "call_f64_fma") (param f64 f64 f64) (result f64)
    (call $f64_fma (local.get 0) (local.get 1) (local.get 2)))
)

(assert_return (invoke "call_add1" (i32.const 41)) (i32.const 42))
(assert_return (invoke "call_fma" (i32.const 3) (i32.const 4) (i32.const 5)) (i32.const 17))
(assert_return (invoke "call_nested" (i32.const 4)) (i32.const 11))
(assert_return (invoke "no_local_alias" (i32.const 10) (i32.const 20)) (i32.const 60))
(assert_return (invoke "mem_roundtrip_via_helpers" (i32.const 64) (i32.const 0x12345678)) (i32.const 0x12345678))
(assert_return (invoke "mem_load_and_add" (i32.const 64) (i32.const 2)) (i32.const 0x1234567a))
(assert_trap (invoke "mem_roundtrip_via_helpers" (i32.const 65536) (i32.const 1)) "out of bounds memory access")
(assert_return (invoke "call_bump_global" (i32.const 5)) (i32.const 15))
(assert_return (invoke "call_bump_global" (i32.const 7)) (i32.const 22))
(assert_return (invoke "call_div_s" (i32.const 20) (i32.const 4)) (i32.const 5))
(assert_trap (invoke "call_div_s" (i32.const 1) (i32.const 0)) "integer divide by zero")
(assert_trap (invoke "call_div_s" (i32.const -2147483648) (i32.const -1)) "integer overflow")
(assert_trap (invoke "call_trap") "unreachable")
(assert_return (invoke "call_early_return" (i32.const -5)) (i32.const 100))
(assert_return (invoke "call_early_return" (i32.const 12)) (i32.const 112))
(assert_return (invoke "call_br_helper" (i32.const 1)) (i32.const 43))
(assert_return (invoke "call_br_helper" (i32.const 2)) (i32.const 100))
(assert_return (invoke "call_br_helper" (i32.const 3)) (i32.const 11))
(assert_return (invoke "fact" (i32.const 5)) (i32.const 120))
(assert_return (invoke "is_even" (i32.const 10)) (i32.const 1))
(assert_return (invoke "is_even" (i32.const 7)) (i32.const 0))
(assert_return (invoke "call_large" (i32.const 0)) (i32.const 91))
(assert_return (invoke "call_f64_fma" (f64.const 2.5) (f64.const 4.0) (f64.const 1.5)) (f64.const 11.5))
