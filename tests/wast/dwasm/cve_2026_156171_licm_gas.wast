;; Regression tests for CVE-2026-156171-class LICM fuel/gas-metering bypasses
;; (Wasmtime before 51.0.1 fuel metering bypass via Cranelift LICM).
;;
;; Verifies exact trap behavior, surviving state, and remaining gas across
;; Interpreter, Singlepass, and Multipass (guarded & software bounds checks)
;; when loop-invariant work resides in never-taken branches, multi-latch loops,
;; or inner loops inside gas-metered outer loops at gas=0 and exact boundaries.
(module
  (memory 1 1)
  (global $state (mut i64) (i64.const 0))
  (func $gas (export "__instrumented_use_gas") (param i64))

  ;; 1. Never-taken branch inside a gas-metered loop at gas=0 and exact bounds.
  ;;    Each loop header iteration charges 17 gas before the exit check.
  (func (export "never_taken_branch_gas")
    (param $pre_burn i64) (param $n i32) (param $flag i32) (param $d i32) (result i64)
    (local $i i32)
    (local $acc i64)
    (local $inv i64)
    (global.set $state (i64.const 0))
    (call $gas (local.get $pre_burn))
    (block $done
      (loop $L
        (call $gas (i64.const 17))
        (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
        (if (local.get $flag)
          (then
            ;; Never-taken branch containing loop-invariant wide constants,
            ;; pure extensions, memory access, and trapping division.
            (local.set $inv
              (i64.mul
                (i64.extend_i32_u (i32.div_s (i32.const 100) (local.get $d)))
                (i64.const 0x123456789abcdef1)))
            (i64.store (i32.const 0) (local.get $inv))
            (local.set $acc (i64.add (local.get $acc) (local.get $inv)))))
        (local.set $acc (i64.add (local.get $acc) (i64.const 3)))
        (global.set $state (local.get $acc))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $L)))
    (local.get $acc))
  (func (export "never_taken_branch_gas$gas") (param i64 i32 i32 i32) (result i64) (i64.const 0))

  ;; 2. Two-latch loop where the alternate latch carries loop-invariant work.
  (func (export "two_latch_gas")
    (param $pre_burn i64) (param $n i32) (param $take_alt i32) (result i64)
    (local $i i32)
    (local $acc i64)
    (global.set $state (i64.const 0))
    (call $gas (local.get $pre_burn))
    (block $done
      (loop $L
        (call $gas (i64.const 19))
        (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (if (local.get $take_alt)
          (then
            (local.set $acc
              (i64.add (local.get $acc)
                (i64.xor (i64.const 0x2468ace13579bdf0)
                         (i64.extend_i32_u (local.get $n)))))
            (global.set $state (local.get $acc))
            (br $L)))
        (local.set $acc (i64.add (local.get $acc) (i64.const 5)))
        (global.set $state (local.get $acc))
        (br $L)))
    (local.get $acc))
  (func (export "two_latch_gas$gas") (param i64 i32 i32) (result i64) (i64.const 0))

  ;; 3. Outer loop charges gas in its latch after an inner loop that may run 0
  ;;    times and carries wide loop-invariant constants.
  (func (export "outer_latch_gas_inner_loop")
    (param $pre_burn i64) (param $outer_n i32) (param $inner_n i32) (result i64)
    (local $oi i32)
    (local $ii i32)
    (local $acc i64)
    (global.set $state (i64.const 0))
    (call $gas (local.get $pre_burn))
    (block $odone
      (loop $OL
        (br_if $odone (i32.ge_u (local.get $oi) (local.get $outer_n)))
        (local.set $ii (i32.const 0))
        (block $idone
          (loop $IL
            (br_if $idone (i32.ge_u (local.get $ii) (local.get $inner_n)))
            (local.set $acc
              (i64.add (local.get $acc) (i64.const 0x0fedcba987654321)))
            (local.set $ii (i32.add (local.get $ii) (i32.const 1)))
            (br $IL)))
        (call $gas (i64.const 23))
        (global.set $state (local.get $acc))
        (local.set $oi (i32.add (local.get $oi) (i32.const 1)))
        (br $OL)))
    (local.get $acc))
  (func (export "outer_latch_gas_inner_loop$gas") (param i64 i32 i32) (result i64) (i64.const 0))

  ;; 4. Non-gas helper for verifying normal post-trap state inspection.
  (func (export "state") (result i64)
    (global.get $state))
  (func (export "load64_0") (result i64)
    (i64.load (i32.const 0)))
)

;; --- Case 1: gas=0 entering never-taken branch loop ---
;; pre_burn=10000 leaves 0 gas; first header charge (17) traps immediately.
(assert_trap (invoke "never_taken_branch_gas" (i64.const 10000) (i32.const 5) (i32.const 0) (i32.const 0))
  "error_code: 90099\nerror_msg: OutOfGas")
(assert_trap (invoke "never_taken_branch_gas$gas" (i64.const 10000) (i32.const 5) (i32.const 0) (i32.const 0)) "0")
(assert_return (invoke "state") (i64.const 0))
(assert_return (invoke "load64_0") (i64.const 0))

;; --- Case 2: exact gas boundary (3 * 17 = 51 gas left -> pre_burn=9949) ---
;; n=2 executes 2 body iters + 1 exit check = 51 gas -> 0 left, NO trap,
;; never-taken branch with d=0 must NOT execute or trap.
(assert_return (invoke "never_taken_branch_gas" (i64.const 9949) (i32.const 2) (i32.const 0) (i32.const 0))
  (i64.const 6))
(assert_return (invoke "never_taken_branch_gas$gas" (i64.const 9949) (i32.const 2) (i32.const 0) (i32.const 0))
  (i64.const 0))
(assert_return (invoke "load64_0") (i64.const 0))

;; 1 gas short of the 3rd header check (pre_burn=9950 -> 50 gas left):
;; iter 0 (17 -> 33), iter 1 (17 -> 16), 3rd header check (17 > 16) traps
;; OutOfGas (DTVM zeroes remaining gas to 0) with 2 completed iterations in $state (6).
(assert_trap (invoke "never_taken_branch_gas" (i64.const 9950) (i32.const 2) (i32.const 0) (i32.const 0))
  "error_code: 90099\nerror_msg: OutOfGas")
(assert_trap (invoke "never_taken_branch_gas$gas" (i64.const 9950) (i32.const 2) (i32.const 0) (i32.const 0))
  "0")
(assert_return (invoke "state") (i64.const 6))

;; Taken branch with d=0 traps AFTER charging iter 0 gas (51 - 17 = 34 left).
(assert_trap (invoke "never_taken_branch_gas" (i64.const 9949) (i32.const 1) (i32.const 1) (i32.const 0))
  "error_code: 90003\nerror_msg: integer divide by zero")
(assert_trap (invoke "never_taken_branch_gas$gas" (i64.const 9949) (i32.const 1) (i32.const 1) (i32.const 0))
  "34")
(assert_return (invoke "state") (i64.const 0))

;; --- Case 3: two-latch loop at gas=0 and exact boundary (3 * 19 = 57) ---
(assert_trap (invoke "two_latch_gas" (i64.const 10000) (i32.const 4) (i32.const 0))
  "error_code: 90099\nerror_msg: OutOfGas")
(assert_trap (invoke "two_latch_gas$gas" (i64.const 10000) (i32.const 4) (i32.const 0)) "0")
(assert_return (invoke "state") (i64.const 0))

(assert_return (invoke "two_latch_gas" (i64.const 9943) (i32.const 2) (i32.const 0))
  (i64.const 10))
(assert_return (invoke "two_latch_gas$gas" (i64.const 9943) (i32.const 2) (i32.const 0))
  (i64.const 0))

(assert_trap (invoke "two_latch_gas" (i64.const 9944) (i32.const 2) (i32.const 0))
  "error_code: 90099\nerror_msg: OutOfGas")
(assert_trap (invoke "two_latch_gas$gas" (i64.const 9944) (i32.const 2) (i32.const 0))
  "0")
(assert_return (invoke "state") (i64.const 10))

;; --- Case 4: outer latch gas check with 0-trip inner loop ---
;; Exact boundary for outer_n=2 is 2 * 23 = 46 gas (pre_burn=9954 -> 0 left).
(assert_return (invoke "outer_latch_gas_inner_loop" (i64.const 9954) (i32.const 2) (i32.const 0))
  (i64.const 0))
(assert_return (invoke "outer_latch_gas_inner_loop$gas" (i64.const 9954) (i32.const 2) (i32.const 0))
  (i64.const 0))

;; 1 gas short of 2nd latch charge (pre_burn=9955 -> 45 left): iter 0 charges
;; 23 leaving 22, iter 1 latch check traps OutOfGas (remaining gas zeroed to 0).
(assert_trap (invoke "outer_latch_gas_inner_loop" (i64.const 9955) (i32.const 2) (i32.const 0))
  "error_code: 90099\nerror_msg: OutOfGas")
(assert_trap (invoke "outer_latch_gas_inner_loop$gas" (i64.const 9955) (i32.const 2) (i32.const 0))
  "0")

;; Recovery check: normal call with flag=0, n=3 succeeds (4 * 17 = 68 spent -> 9932 left).
(assert_return (invoke "never_taken_branch_gas" (i64.const 0) (i32.const 3) (i32.const 0) (i32.const 0))
  (i64.const 9))
(assert_return (invoke "never_taken_branch_gas$gas" (i64.const 0) (i32.const 3) (i32.const 0) (i32.const 0))
  (i64.const 9932))
