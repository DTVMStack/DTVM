;; dWasm conformance tests for MIRValueOpt WasmCheckMemoryAccess subsumption
;; and straight-line widening:
;; 1. Dominated checks with smaller/equal end-offset are subsumed safely.
;; 2. Straight-line widening never crosses stores, calls, or trapping ops.
;; 3. Partial writes before an OOB trap survive; trap priority is preserved.
;; 4. memory.grow invalidates earlier bounds checks; trap recovery works.

(module
  (memory 1 4)
  (func $gas (export "__instrumented_use_gas") (param i64))

  (func (export "load32") (param i32) (result i32)
    (i32.load (local.get 0)))

  (func (export "store32") (param i32 i32)
    (i32.store (local.get 0) (local.get 1)))

  (func (export "grow") (param i32) (result i32)
    (memory.grow (local.get 0)))

  ;; Higher offset checked first, then lower offset + store at same address.
  (func (export "subsumed_reads_and_write") (param $p i32) (result i32)
    (local $hi i32)
    (local $lo i32)
    (call $gas (i64.const 10))
    (local.set $hi (i32.load offset=8 (local.get $p)))
    (local.set $lo (i32.load offset=0 (local.get $p)))
    (i32.store offset=4 (local.get $p) (i32.add (local.get $hi) (local.get $lo)))
    (i32.load offset=4 (local.get $p)))
  (func (export "subsumed_reads_and_write$gas") (param i32) (result i64) (i64.const 0))

  ;; Straight-line consecutive reads (offset 0 then offset 4): widening OK.
  (func (export "consecutive_reads") (param $p i32) (result i32)
    (call $gas (i64.const 15))
    (i32.add
      (i32.load offset=0 (local.get $p))
      (i32.load offset=4 (local.get $p))))
  (func (export "consecutive_reads$gas") (param i32) (result i64) (i64.const 0))

  ;; Store before second OOB check: first write MUST persist if second traps!
  (func (export "store_then_oob_store") (param $p i32) (param $v i32)
    (call $gas (i64.const 20))
    (i32.store offset=0 (local.get $p) (local.get $v))
    (i32.store offset=4 (local.get $p) (i32.add (local.get $v) (i32.const 1))))
  (func (export "store_then_oob_store$gas") (param i32 i32) (result i64) (i64.const 0))

  ;; Trapping division between offset=0 (in-bounds) and offset=4 (OOB):
  ;; widening MUST NOT hoist the second check above div_u (trap priority).
  (func (export "div_between_checks") (param $p i32) (param $d i32) (result i32)
    (local $a i32)
    (local $q i32)
    (call $gas (i64.const 25))
    (local.set $a (i32.load offset=0 (local.get $p)))
    (local.set $q (i32.div_u (local.get $a) (local.get $d)))
    (i32.add (local.get $q) (i32.load offset=4 (local.get $p))))
  (func (export "div_between_checks$gas") (param i32 i32) (result i64) (i64.const 0))

  ;; Checks after memory.grow must observe the new boundary.
  (func (export "check_across_grow") (param $p i32) (result i32)
    (local $a i32)
    (call $gas (i64.const 30))
    (local.set $a (i32.load offset=0 (local.get $p)))
    (drop (memory.grow (i32.const 1)))
    (i32.store offset=65536 (local.get $p) (i32.add (local.get $a) (i32.const 7)))
    (i32.load offset=65536 (local.get $p)))
  (func (export "check_across_grow$gas") (param i32) (result i64) (i64.const 0))
)

;; Initialize memory[100..112] and verify subsumed reads + write.
(invoke "store32" (i32.const 100) (i32.const 11))
(invoke "store32" (i32.const 108) (i32.const 31))
(assert_return (invoke "subsumed_reads_and_write" (i32.const 100)) (i32.const 42))
(assert_return (invoke "subsumed_reads_and_write$gas" (i32.const 100)) (i64.const 9990))

;; Consecutive reads at boundary: 65528 fits [65528, 65536), 65532 traps OOB.
(invoke "store32" (i32.const 65528) (i32.const 5))
(invoke "store32" (i32.const 65532) (i32.const 9))
(assert_return (invoke "consecutive_reads" (i32.const 65528)) (i32.const 14))
(assert_trap (invoke "consecutive_reads" (i32.const 65532)) "error_code: 90007\nerror_msg: OutOfBoundsMemory")
(assert_trap (invoke "consecutive_reads$gas" (i32.const 65532)) "9985")

;; Partial write preservation: store at 65532 succeeds before store at 65536 traps!
(assert_trap (invoke "store_then_oob_store" (i32.const 65532) (i32.const 1234)) "error_code: 90007\nerror_msg: OutOfBoundsMemory")
(assert_return (invoke "load32" (i32.const 65532)) (i32.const 1234))
(assert_trap (invoke "store_then_oob_store$gas" (i32.const 65532) (i32.const 1234)) "9980")

;; Trap priority: div_u by 0 traps IntegerDivByZero BEFORE second load at 65536 traps OOB.
(assert_trap (invoke "div_between_checks" (i32.const 65532) (i32.const 0)) "error_code: 90003\nerror_msg: integer divide by zero")
(assert_trap (invoke "div_between_checks$gas" (i32.const 65532) (i32.const 0)) "9975")

;; Recovery + grow: after OOB, valid call works and memory.grow extends valid bounds.
(assert_return (invoke "div_between_checks" (i32.const 65528) (i32.const 1)) (i32.const 1239))
(assert_return (invoke "check_across_grow" (i32.const 16)) (i32.const 7))
(assert_return (invoke "check_across_grow$gas" (i32.const 16)) (i64.const 9970))
