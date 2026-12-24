;; Test deterministic loop + constant-argument cost-benefit inlining in WasmInliner.
;; Exercises:
;; 1. Straight-line leaf callee > 64 B and <= 224 B called in a loop with a const arg.
;; 2. Same callee > 96 B called in a loop with only non-const args (declined).
;; 3. Same callee > 64 B called outside a loop (cold call declined).
;; 4. Straight-line leaf callee > 64 B and <= 96 B called in a loop with non-const args.
;; 5. Non-straight-line callee (if/else) > 64 B called in a loop with const arg (declined).
;; 6. Memory load/store + OOB trap parity inside an inlined > 64 B loop callee.
;; 7. Mixed cold + loop caller exceeding the 512 B cold budget (up to 2048 B loop budget).

(module
  (memory 1)

  ;; Straight-line leaf helper (> 64 B and <= 224 B) with memory load/store and ARX ops.
  (func $sl_mem_mix (param $slot i32) (param $x i32) (result i32)
    (local $addr i32) (local $v i32)
    (local.set $addr (i32.shl (local.get $slot) (i32.const 2)))
    (local.set $v (i32.load (local.get $addr)))
    (local.set $v (i32.xor (local.get $v) (local.get $x)))
    (local.set $v (i32.add (local.get $v) (i32.const 17)))
    (local.set $v (i32.rotl (local.get $v) (i32.const 5)))
    (local.set $v (i32.xor (local.get $v) (i32.const 0x5a5a)))
    (local.set $v (i32.add (local.get $v) (local.get $slot)))
    (local.set $v (i32.rotr (local.get $v) (i32.const 3)))
    (local.set $v (i32.mul (local.get $v) (i32.const 33)))
    (local.set $v (i32.xor (local.get $v) (local.get $x)))
    (local.set $v (i32.add (local.get $v) (i32.const 101)))
    (local.set $v (i32.rotl (local.get $v) (i32.const 7)))
    (local.set $v (i32.xor (local.get $v) (i32.const 0x1234)))
    (local.set $v (i32.add (local.get $v) (local.get $slot)))
    (local.set $v (i32.rotr (local.get $v) (i32.const 11)))
    (i32.store (local.get $addr) (local.get $v))
    (local.get $v))

  ;; Straight-line leaf helper (> 64 B and <= 96 B) for non-const loop bonus coverage.
  (func $sl_medium (param $a i32) (param $b i32) (result i32)
    (local $t i32)
    (local.set $t (i32.add (local.get $a) (local.get $b)))
    (local.set $t (i32.xor (local.get $t) (i32.rotl (local.get $a) (i32.const 3))))
    (local.set $t (i32.add (local.get $t) (i32.rotr (local.get $b) (i32.const 5))))
    (local.set $t (i32.xor (local.get $t) (i32.const 0x3c3c)))
    (local.set $t (i32.mul (local.get $t) (i32.const 13)))
    (local.set $t (i32.add (local.get $t) (local.get $a)))
    (local.set $t (i32.xor (local.get $t) (local.get $b)))
    (local.set $t (i32.rotl (local.get $t) (i32.const 9)))
    (local.set $t (i32.add (local.get $t) (i32.const 7)))
    (local.get $t))

  ;; Non-straight-line leaf helper (> 64 B) with if/else; must not take loop bonus.
  (func $branchy_mix (param $a i32) (param $b i32) (result i32)
    (local $t i32)
    (local.set $t (i32.add (local.get $a) (local.get $b)))
    (if (i32.and (local.get $t) (i32.const 1))
      (then
        (local.set $t (i32.xor (i32.rotl (local.get $t) (i32.const 5)) (i32.const 0x1111)))
        (local.set $t (i32.add (local.get $t) (i32.const 29)))
        (local.set $t (i32.mul (local.get $t) (i32.const 7))))
      (else
        (local.set $t (i32.xor (i32.rotr (local.get $t) (i32.const 3)) (i32.const 0x2222)))
        (local.set $t (i32.sub (local.get $t) (i32.const 19)))
        (local.set $t (i32.mul (local.get $t) (i32.const 11)))))
    (local.set $t (i32.add (local.get $t) (i32.xor (local.get $a) (local.get $b))))
    (local.set $t (i32.rotl (local.get $t) (i32.const 4)))
    (local.set $t (i32.xor (local.get $t) (i32.const 0x4567)))
    (local.get $t))

  ;; Small cold helper (<= 64 B).
  (func $tiny_add (param $x i32) (result i32)
    (i32.add (local.get $x) (i32.const 3)))

  ;; Loop calls with const arg (> 64 B, <= 224 B) + cold call + mixed budget (> 512 B total).
  (func (export "loop_const_calls") (param $n i32) (param $seed i32) (result i32)
    (local $i i32) (local $acc i32)
    (i32.store (i32.const 0) (i32.const 11))
    (i32.store (i32.const 4) (i32.const 22))
    (i32.store (i32.const 8) (i32.const 33))
    (i32.store (i32.const 12) (i32.const 44))
    (i32.store (i32.const 16) (i32.const 55))
    (i32.store (i32.const 20) (i32.const 66))
    (local.set $acc (call $tiny_add (local.get $seed)))
    (local.set $i (i32.const 0))
    (loop $L
      (local.set $acc (call $sl_mem_mix (i32.const 0) (local.get $acc)))
      (local.set $acc (call $sl_mem_mix (i32.const 1) (local.get $acc)))
      (local.set $acc (call $sl_mem_mix (i32.const 2) (local.get $acc)))
      (local.set $acc (call $sl_mem_mix (i32.const 3) (local.get $acc)))
      (local.set $acc (call $sl_mem_mix (i32.const 4) (local.get $acc)))
      (local.set $acc (call $sl_mem_mix (i32.const 5) (local.get $acc)))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $L (i32.lt_u (local.get $i) (local.get $n))))
    (call $tiny_add (local.get $acc)))

  ;; Loop calls with dynamic args only (> 96 B declined) and medium callee (<= 96 B allowed).
  (func (export "loop_dyn_and_medium") (param $n i32) (param $slot i32) (param $seed i32) (result i32)
    (local $i i32) (local $acc i32)
    (local.set $acc (local.get $seed))
    (local.set $i (i32.const 0))
    (loop $L
      (local.set $acc (call $sl_mem_mix (i32.and (i32.add (local.get $slot) (local.get $i)) (i32.const 3)) (local.get $acc)))
      (local.set $acc (call $sl_medium (local.get $acc) (local.get $i)))
      (local.set $acc (call $branchy_mix (i32.const 5) (local.get $acc)))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $L (i32.lt_u (local.get $i) (local.get $n))))
    (local.get $acc))

  ;; Cold call to > 64 B callee (declined) plus OOB constant-arg trap check inside loop.
  (func (export "cold_call") (param $slot i32) (param $seed i32) (result i32)
    (call $sl_mem_mix (local.get $slot) (local.get $seed)))

  (func (export "loop_const_oob") (param $n i32) (result i32)
    (local $i i32) (local $acc i32)
    (local.set $i (i32.const 0))
    (loop $L
      ;; slot=16384 => addr = 65536 (first byte past 1-page memory)
      (local.set $acc (call $sl_mem_mix (i32.const 16384) (local.get $acc)))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $L (i32.lt_u (local.get $i) (local.get $n))))
    (local.get $acc))

  ;; In-bounds boundary check: slot=16383 => addr=65532 (last valid i32 in 1-page memory).
  (func (export "loop_const_last_valid") (param $seed i32) (result i32)
    (local $i i32) (local $acc i32)
    (i32.store (i32.const 65532) (i32.const 0x12345))
    (local.set $acc (local.get $seed))
    (local.set $i (i32.const 0))
    (loop $L
      (local.set $acc (call $sl_mem_mix (i32.const 16383) (local.get $acc)))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $L (i32.lt_u (local.get $i) (i32.const 2))))
    (local.get $acc))
)

(assert_return (invoke "loop_const_calls" (i32.const 4) (i32.const 7)) (i32.const 364685001))
(assert_return (invoke "loop_dyn_and_medium" (i32.const 4) (i32.const 1) (i32.const 9)) (i32.const -83581312))
(assert_return (invoke "cold_call" (i32.const 0) (i32.const 13)) (i32.const -85595210))
(assert_return (invoke "loop_const_last_valid" (i32.const 42)) (i32.const 1185329546))
(assert_trap (invoke "loop_const_oob" (i32.const 1)) "out of bounds memory access")
(assert_trap (invoke "cold_call" (i32.const 16384) (i32.const 0)) "out of bounds memory access")
