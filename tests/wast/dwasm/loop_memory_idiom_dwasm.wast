;; dWasm conformance tests for MIRLoopIdiom:
;; 1. Gas-metered loops MUST NOT bypass per-iteration gas accounting or trap priority.
;; 2. Non-metered loops preserve exact OOB partial writes, overlap semantics, and recovery
;;    under both guarded memory and explicit software bounds checks.

(module
  (memory 1 1)
  (func $charge (export "__instrumented_use_gas") (param i64))

  (func (export "load8") (param i32) (result i32)
    (i32.load8_u (local.get 0)))

  (func (export "init_seq") (param $dst i32) (param $len i32) (param $seed i32)
    (local $i i32)
    (block $done
      (loop $L
        (br_if $done (i32.ge_u (local.get $i) (local.get $len)))
        (i32.store8
          (i32.add (local.get $dst) (local.get $i))
          (i32.add (local.get $seed) (local.get $i)))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $L))))

  ;; Gas-metered forward byte copy: 100 gas per iteration.
  ;; Loop body calls $charge => MUST NOT be rewritten to memmove!
  (func (export "metered_copy") (param $dst i32) (param $src i32) (param $n i32)
    (block $done
      (loop $L
        (br_if $done (i32.eqz (local.get $n)))
        (call $charge (i64.const 100))
        (i32.store8 (local.get $dst) (i32.load8_u (local.get $src)))
        (local.set $dst (i32.add (local.get $dst) (i32.const 1)))
        (local.set $src (i32.add (local.get $src) (i32.const 1)))
        (local.set $n (i32.add (local.get $n) (i32.const -1)))
        (br $L))))
  (func (export "metered_copy$gas") (param i32 i32 i32) (result i64) (i64.const 0))

  ;; Gas-metered memset: 50 gas per iteration.
  (func (export "metered_fill") (param $dst i32) (param $val i32) (param $n i32)
    (block $done
      (loop $L
        (br_if $done (i32.eqz (local.get $n)))
        (call $charge (i64.const 50))
        (i32.store8 (local.get $dst) (local.get $val))
        (local.set $dst (i32.add (local.get $dst) (i32.const 1)))
        (local.set $n (i32.add (local.get $n) (i32.const -1)))
        (br $L))))
  (func (export "metered_fill$gas") (param i32 i32 i32) (result i64) (i64.const 0))

  ;; Non-metered copy and fill (eligible for MIRLoopIdiom under dWasm).
  (func (export "fast_copy") (param $dst i32) (param $src i32) (param $n i32)
    (if (i32.ne (local.get $n) (i32.const 0))
      (then
        (loop $L
          (i32.store8 (local.get $dst) (i32.load8_u (local.get $src)))
          (local.set $dst (i32.add (local.get $dst) (i32.const 1)))
          (local.set $src (i32.add (local.get $src) (i32.const 1)))
          (br_if $L (local.tee $n (i32.add (local.get $n) (i32.const -1))))))))

  (func (export "fast_bwd_copy") (param $dst i32) (param $src i32) (param $n i32)
    (local $src_m1 i32)
    (if (i32.ne (local.get $n) (i32.const 0))
      (then
        (local.set $src_m1 (i32.add (local.get $src) (i32.const -1)))
        (loop $L
          (i32.store8
            (i32.add (i32.add (local.get $dst) (local.get $n)) (i32.const -1))
            (i32.load8_u (i32.add (local.get $src_m1) (local.get $n))))
          (br_if $L (local.tee $n (i32.add (local.get $n) (i32.const -1))))))))

  (func (export "fast_fill") (param $dst i32) (param $val i32) (param $n i32)
    (block $done
      (loop $L
        (br_if $done (i32.eqz (local.get $n)))
        (i32.store8 (local.get $dst) (local.get $val))
        (local.set $dst (i32.add (local.get $dst) (i32.const 1)))
        (local.set $n (i32.add (local.get $n) (i32.const -1)))
        (br $L))))
)

;; 1. Metered copy of 64 bytes costs 64 * 100 = 6400 gas -> remaining = 3600.
(invoke "init_seq" (i32.const 1024) (i32.const 200) (i32.const 10))
(assert_return (invoke "metered_copy$gas" (i32.const 2048) (i32.const 1024) (i32.const 64)) (i64.const 3600))
(assert_return (invoke "load8" (i32.const 2048)) (i32.const 10))
(assert_return (invoke "load8" (i32.const 2111)) (i32.const 73))

;; 2. Metered copy of 120 bytes runs out of gas at iteration 100 (100 * 100 = 10000).
;; First 100 bytes [3000..3099] MUST be written; byte 3100 MUST remain 0xee!
(invoke "fast_fill" (i32.const 3000) (i32.const 0xee) (i32.const 128))
(assert_trap (invoke "metered_copy" (i32.const 3000) (i32.const 1024) (i32.const 120))
             "error_code: 90099\nerror_msg: OutOfGas")
(assert_return (invoke "load8" (i32.const 3099)) (i32.const 109))
(assert_return (invoke "load8" (i32.const 3100)) (i32.const 0xee))
(assert_trap (invoke "metered_copy$gas" (i32.const 3000) (i32.const 1024) (i32.const 120)) "0")

;; 3. Metered fill trap priority: OOB after 56 iterations (56 * 50 = 2800 gas) vs OutOfGas.
;; At iter 56 (dst=65536), gas is charged first (57 * 50 = 2850), then store traps OOB => remaining 7150!
(invoke "fast_fill" (i32.const 65480) (i32.const 0x11) (i32.const 56))
(assert_trap (invoke "metered_fill" (i32.const 65480) (i32.const 0xaa) (i32.const 80))
             "error_code: 90007\nerror_msg: OutOfBoundsMemory")
(assert_return (invoke "load8" (i32.const 65480)) (i32.const 0xaa))
(assert_return (invoke "load8" (i32.const 65535)) (i32.const 0xaa))
(assert_trap (invoke "metered_fill$gas" (i32.const 65480) (i32.const 0xbb) (i32.const 80)) "7150")

;; 4. Non-metered overlapping repeat & backward memmove & OOB partial-write preservation + recovery.
(invoke "init_seq" (i32.const 4000) (i32.const 80) (i32.const 5))
(invoke "fast_copy" (i32.const 4001) (i32.const 4000) (i32.const 64))
(assert_return (invoke "load8" (i32.const 4064)) (i32.const 5))

(invoke "init_seq" (i32.const 5000) (i32.const 80) (i32.const 30))
(invoke "fast_bwd_copy" (i32.const 5003) (i32.const 5000) (i32.const 64))
(assert_return (invoke "load8" (i32.const 5003)) (i32.const 30))
(assert_return (invoke "load8" (i32.const 5066)) (i32.const 93))

(invoke "fast_fill" (i32.const 65480) (i32.const 0x22) (i32.const 56))
(assert_trap (invoke "fast_copy" (i32.const 65480) (i32.const 5000) (i32.const 80))
             "error_code: 90007\nerror_msg: OutOfBoundsMemory")
(assert_return (invoke "load8" (i32.const 65535)) (i32.const 82))

;; Recovery check after trap.
(invoke "fast_fill" (i32.const 6000) (i32.const 0x42) (i32.const 64))
(assert_return (invoke "load8" (i32.const 6063)) (i32.const 0x42))
