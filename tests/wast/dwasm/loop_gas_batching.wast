;; Verify exact dWasm gas loop batching and memory range proofs across
;; bottom-tested, top-tested, countdown, i64, forward/backward memory,
;; wraparound, OOB, div_s trap priority, u64 gas overflow, and post-trap
;; recovery. Each invocation starts with 10000 gas in the spec harness.
(module
  (memory 1 1)
  (global $state (mut i64) (i64.const 0))
  (func $gas (export "__instrumented_use_gas") (param i64))

  ;; 1. Bottom-tested counted arithmetic loop (i <u n, step +1, cost 7/iter).
  ;; Always executes at least 1 iteration when entered; guards n == 0 outside.
  (func (export "sum_bottom") (param $n i32) (result i32)
    (local $i i32)
    (local $acc i32)
    (if (i32.gt_u (local.get $n) (i32.const 0))
      (then
        (loop $L
          (call $gas (i64.const 7))
          (local.set $acc (i32.add (local.get $acc) (local.get $i)))
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br_if $L (i32.lt_u (local.get $i) (local.get $n))))))
    (local.get $acc))
  (func (export "sum_bottom$gas") (param i32) (result i64) (i64.const 0))

  ;; 2. Top-tested counted i64 loop with header gas charge (cost 13/iter,
  ;; plus 13 on the final exit check; writes global each completed iter).
  (func (export "sum_top_i64") (param $n i64) (result i64)
    (local $i i64)
    (local $acc i64)
    (global.set $state (i64.const 0))
    (block $done
      (loop $L
        (call $gas (i64.const 13))
        (br_if $done (i64.ge_u (local.get $i) (local.get $n)))
        (local.set $acc (i64.add (local.get $acc) (local.get $i)))
        (global.set $state (local.get $acc))
        (local.set $i (i64.add (local.get $i) (i64.const 1)))
        (br $L)))
    (local.get $acc))
  (func (export "sum_top_i64$gas") (param i64) (result i64) (i64.const 0))

  ;; 3. Top-tested loop with gas charge inside the body (after exit check),
  ;; charging cost 100 per completed iteration -> Batch 1 (64*100=6400) runs,
  ;; Batch 2 (3600 < 6400) falls back to scalar, OOG on iter 101 for n > 100.
  (func (export "oog_mid_batch") (param $n i32) (result i32)
    (local $i i32)
    (local $acc i32)
    (global.set $state (i64.const 0))
    (block $done
      (loop $L
        (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
        (call $gas (i64.const 100))
        (local.set $acc (i32.add (local.get $acc) (i32.const 1)))
        (global.set $state (i64.extend_i32_u (local.get $acc)))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $L)))
    (local.get $acc))
  (func (export "oog_mid_batch$gas") (param i32) (result i64) (i64.const 0))

  ;; 4. Forward memory fill (stepped byte pointer, cost 11/iter).
  ;; Writes (i + 1) & 0xff to dst + i; traps OOB on exact failing byte.
  (func (export "mem_fill_fwd") (param $dst i32) (param $n i32) (result i32)
    (local $i i32)
    (local $p i32)
    (local.set $p (local.get $dst))
    (block $done
      (loop $L
        (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
        (call $gas (i64.const 11))
        (i32.store8 (local.get $p) (i32.add (local.get $i) (i32.const 1)))
        (local.set $p (i32.add (local.get $p) (i32.const 1)))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $L)))
    (local.get $i))
  (func (export "mem_fill_fwd$gas") (param i32) (param i32) (result i64) (i64.const 0))

  ;; 5. Backward overlapping byte copy (src -= 1, dst -= 1, countdown != 0,
  ;; cost 9/iter). Preserves exact iteration order and underflow trapping.
  (func (export "mem_copy_bwd") (param $dst i32) (param $src i32) (param $n i32) (result i32)
    (local $rem i32)
    (local $d i32)
    (local $s i32)
    (local.set $rem (local.get $n))
    (local.set $d (local.get $dst))
    (local.set $s (local.get $src))
    (if (i32.ne (local.get $rem) (i32.const 0))
      (then
        (loop $L
          (call $gas (i64.const 9))
          (i32.store8 (local.get $d) (i32.load8_u (local.get $s)))
          (local.set $d (i32.sub (local.get $d) (i32.const 1)))
          (local.set $s (i32.sub (local.get $s) (i32.const 1)))
          (br_if $L (local.tee $rem (i32.sub (local.get $rem) (i32.const 1)))))))
    (local.get $rem))
  (func (export "mem_copy_bwd$gas") (param i32) (param i32) (param i32) (result i64) (i64.const 0))

  ;; 6. Loop containing trapping i32.div_s: MUST NOT be batched so trap
  ;; priority (div0 vs OutOfGas) and remaining gas remain exact.
  (func (export "div_trap_loop") (param $n i32) (param $zero_at i32) (result i32)
    (local $i i32)
    (local $acc i32)
    (local $d i32)
    (block $done
      (loop $L
        (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
        (call $gas (i64.const 100))
        (local.set $d (i32.sub (local.get $zero_at) (local.get $i)))
        (local.set $acc (i32.add (local.get $acc) (i32.div_s (i32.const 1000) (local.get $d))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $L)))
    (local.get $acc))
  (func (export "div_trap_loop$gas") (param i32) (param i32) (result i64) (i64.const 0))

  ;; 7. Huge u64 gas cost where K * C overflows uint64_t: MUST fall back safely.
  (func (export "huge_gas_cost") (param $n i32) (result i32)
    (local $i i32)
    (block $done
      (loop $L
        (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
        (call $gas (i64.const 0x4000000000000001))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $L)))
    (local.get $i))
  (func (export "huge_gas_cost$gas") (param i32) (result i64) (i64.const 0))

  (func (export "state") (result i64)
    (global.get $state))

  (func (export "load8") (param $addr i32) (result i32)
    (i32.load8_u (local.get $addr)))
)

;; 1. Bottom-tested arithmetic loop across batch boundaries (K = 64):
;; n = 0 -> sum = 0, gas = 10000
(assert_return (invoke "sum_bottom" (i32.const 0)) (i32.const 0))
(assert_return (invoke "sum_bottom$gas" (i32.const 0)) (i64.const 10000))
;; n = 1 -> sum = 0, gas = 10000 - 7 = 9993
(assert_return (invoke "sum_bottom" (i32.const 1)) (i32.const 0))
(assert_return (invoke "sum_bottom$gas" (i32.const 1)) (i64.const 9993))
;; n = 63 -> sum = 63*62/2 = 1953, gas = 10000 - 63*7 = 9559
(assert_return (invoke "sum_bottom" (i32.const 63)) (i32.const 1953))
(assert_return (invoke "sum_bottom$gas" (i32.const 63)) (i64.const 9559))
;; n = 64 -> sum = 64*63/2 = 2016, gas = 10000 - 64*7 = 9552
(assert_return (invoke "sum_bottom" (i32.const 64)) (i32.const 2016))
(assert_return (invoke "sum_bottom$gas" (i32.const 64)) (i64.const 9552))
;; n = 65 -> sum = 65*64/2 = 2080, gas = 10000 - 65*7 = 9545
(assert_return (invoke "sum_bottom" (i32.const 65)) (i32.const 2080))
(assert_return (invoke "sum_bottom$gas" (i32.const 65)) (i64.const 9545))
;; n = 130 -> sum = 130*129/2 = 8385, gas = 10000 - 130*7 = 9090 (2 batches + tail)
(assert_return (invoke "sum_bottom" (i32.const 130)) (i32.const 8385))
(assert_return (invoke "sum_bottom$gas" (i32.const 130)) (i64.const 9090))

;; 2. Top-tested i64 loop (charges 13 on each of n iters + 13 on final exit):
;; n = 64 -> sum = 64*63/2 = 2016, gas = 10000 - 65*13 = 9155
(assert_return (invoke "sum_top_i64" (i64.const 64)) (i64.const 2016))
(assert_return (invoke "sum_top_i64$gas" (i64.const 64)) (i64.const 9155))
(assert_return (invoke "state") (i64.const 2016))
;; n = 129 -> sum = 129*128/2 = 8256, gas = 10000 - 130*13 = 8310
(assert_return (invoke "sum_top_i64" (i64.const 129)) (i64.const 8256))
(assert_return (invoke "sum_top_i64$gas" (i64.const 129)) (i64.const 8310))

;; 3. Mid-batch-2 OutOfGas: budget 10000, cost 100/iter -> Batch 1 executes
;; 64 iterations (6400 gas), Batch 2 falls back (3600 < 6400) for 36 scalar
;; iterations, 101st traps OutOfGas with state=100 and gas=0.
(assert_trap (invoke "oog_mid_batch" (i32.const 150)) "error_code: 90099\nerror_msg: OutOfGas")
(assert_return (invoke "state") (i64.const 100))
(assert_trap (invoke "oog_mid_batch$gas" (i32.const 150)) "0")

;; 4. Forward memory fill in-bounds across multiple batches (140 bytes at 100):
;; gas = 10000 - 140*11 = 8460
(assert_return (invoke "mem_fill_fwd" (i32.const 100) (i32.const 140)) (i32.const 140))
(assert_return (invoke "mem_fill_fwd$gas" (i32.const 100) (i32.const 140)) (i64.const 8460))
(assert_return (invoke "load8" (i32.const 100)) (i32.const 1))
(assert_return (invoke "load8" (i32.const 239)) (i32.const 140))

;; 4b. Forward memory fill hitting OOB mid-batch-2!
;; Memory is 65536 bytes. Starting at 65450 with n=120:
;; Batch 1 covers [65450, 65514) (64 bytes, in-bounds! 64*11 = 704 gas).
;; Batch 2 would cover [65514, 65578) -> range proof fails -> scalar runs
;; 22 bytes [65514..65535] (total 86 writes), then iter 86 charges 11 gas
;; (total 87*11 = 957, gas left = 9043) and traps OOB at 65536!
(assert_trap (invoke "mem_fill_fwd" (i32.const 65450) (i32.const 120)) "error_code: 90007\nerror_msg: OutOfBoundsMemory")
(assert_return (invoke "load8" (i32.const 65535)) (i32.const 86))
(assert_trap (invoke "mem_fill_fwd$gas" (i32.const 65450) (i32.const 120)) "9043")

;; 4c. uint32 wraparound at 0xfffffff8 with n=128: range proof rejects, traps on
;; iter 0 after charging 11 gas -> 9989 left.
(assert_trap (invoke "mem_fill_fwd" (i32.const -8) (i32.const 128)) "error_code: 90007\nerror_msg: OutOfBoundsMemory")
(assert_trap (invoke "mem_fill_fwd$gas" (i32.const -8) (i32.const 128)) "9989")

;; 5. Backward overlapping copy: copy [100..239] (140 bytes, values 1..140)
;; to [104..243] backward from dst=243, src=239, n=140 (2 batches + tail).
;; gas = 10000 - 140*9 = 8740. Read memory before $gas replays the copy.
(assert_return (invoke "mem_copy_bwd" (i32.const 243) (i32.const 239) (i32.const 140)) (i32.const 0))
(assert_return (invoke "load8" (i32.const 104)) (i32.const 1))
(assert_return (invoke "load8" (i32.const 243)) (i32.const 140))
(assert_return (invoke "mem_copy_bwd$gas" (i32.const 243) (i32.const 239) (i32.const 140)) (i64.const 8740))

;; 5b. Backward copy underflowing 0 -> 0xffffffff mid-batch-2!
;; dst=80, src=80, n=100: Batch 1 copies [80..17] (64 bytes, 64*9 = 576 gas);
;; Batch 2 starts at addr=16 < Span=63 -> range proof rejects -> scalar copies
;; [16..0] (17 bytes, total 81 bytes), then iter 81 charges 9 (82*9 = 738, gas
;; left = 9262) and traps OOB at 0xffffffff!
(assert_trap (invoke "mem_copy_bwd" (i32.const 80) (i32.const 80) (i32.const 100)) "error_code: 90007\nerror_msg: OutOfBoundsMemory")
(assert_trap (invoke "mem_copy_bwd$gas" (i32.const 80) (i32.const 80) (i32.const 100)) "9262")

;; 6. Trapping div_s inside counted loop: must trap divide-by-zero on iter 40
;; (41*100 = 4100 gas charged -> 5900 left), NOT OutOfGas or wrong gas!
(assert_trap (invoke "div_trap_loop" (i32.const 128) (i32.const 40)) "error_code: 90003\nerror_msg: integer divide by zero")
(assert_trap (invoke "div_trap_loop$gas" (i32.const 128) (i32.const 40)) "5900")

;; 7. Huge u64 gas cost (K * C overflows u64): must trap OutOfGas on iter 0
;; with 0 gas left.
(assert_trap (invoke "huge_gas_cost" (i32.const 128)) "error_code: 90099\nerror_msg: OutOfGas")
(assert_trap (invoke "huge_gas_cost$gas" (i32.const 128)) "0")

;; 8. Post-trap recovery: subsequent batched call succeeds with exact gas!
(assert_return (invoke "sum_bottom" (i32.const 140)) (i32.const 9730))
(assert_return (invoke "sum_bottom$gas" (i32.const 140)) (i64.const 9020))
