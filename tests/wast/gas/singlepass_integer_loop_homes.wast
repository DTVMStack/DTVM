(module
  (memory 1)
  (func $__instrumented_use_gas (export "__instrumented_use_gas") (param i64))

  ;; Force the callee to use all three homes while the caller's are live.
  (func $clobber (result i32)
    (local $n i32) (local $x i32) (local $y i32)
    (loop $again
      (local.set $x (i32.add (local.get $x) (i32.const 3)))
      (local.set $y (i32.add (local.get $y) (i32.const 5)))
      (local.set $n (i32.add (local.get $n) (i32.const 1)))
      (br_if $again (i32.lt_u (local.get $n) (i32.const 2))))
    (i32.add (local.get $x) (local.get $y)))

  (func (export "run") (param $charge i64) (param $addr i32) (result i64)
    (local $i i32) (local $sum i64) (local $step i64)
    (local.set $step (i64.const 4294967296))
    (loop $loop
      (call $__instrumented_use_gas (local.get $charge))
      (local.set $step (i64.add (local.get $step) (i64.const 1)))
      (local.set $sum (i64.add (local.get $sum) (local.get $step)))
      (drop (call $clobber))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $loop (i32.lt_u (local.get $i) (i32.const 4))))
    (i64.store offset=1 (local.get $addr) (local.get $sum))
    (local.get $sum))
  (func (export "run$gas") (param i64 i32) (result i64) (i64.const 0))
  (func (export "read") (result i64) (i64.load offset=1 (i32.const 65527))))

(assert_return (invoke "run" (i64.const 2500) (i32.const 65527)) (i64.const 17179869194))
(assert_return (invoke "read") (i64.const 17179869194))
(assert_return (invoke "run$gas" (i64.const 2500) (i32.const 65527)) (i64.const 0))
(assert_trap (invoke "run" (i64.const 2501) (i32.const 65527)) "out of gas")
(assert_trap (invoke "run$gas" (i64.const 2501) (i32.const 65527)) "0")
(assert_trap (invoke "run" (i64.const 1) (i32.const 65528)) "out of bounds memory access")
(assert_trap (invoke "run$gas" (i64.const 1) (i32.const 65528)) "9996")
(assert_trap (invoke "run" (i64.const 1) (i32.const -1)) "out of bounds memory access")
(assert_return (invoke "read") (i64.const 17179869194))
