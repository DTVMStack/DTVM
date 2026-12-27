;; Register-only countdown reductions. Use nonzero starting accumulators
;; and cross both signed and unsigned wraparound boundaries.
(module
  (func (export "sum") (param $n i32) (param $a i32) (result i32)
    (loop $again
      (local.set $a (i32.add (local.get $a) (local.get $n)))
      (br_if $again (local.tee $n (i32.sub (local.get $n) (i32.const 1)))))
    (local.get $a))
  (func (export "sub") (param $n i32) (param $a i32) (result i32)
    (loop $again
      (local.set $a (i32.sub (local.get $a) (local.get $n)))
      (br_if $again (local.tee $n (i32.sub (local.get $n) (i32.const 1)))))
    (local.get $a))
  (func (export "wide") (param $n i32) (param $a i64) (result i64)
    (loop $again
      (local.set $a (i64.add (local.get $a) (i64.extend_i32_u (local.get $n))))
      (br_if $again (local.tee $n (i32.sub (local.get $n) (i32.const 1)))))
    (local.get $a))
  (func (export "stride") (param $n i32) (param $a i64) (param $step i64) (result i64)
    (loop $again
      (local.set $a (i64.sub (local.get $a) (local.get $step)))
      (br_if $again (local.tee $n (i32.sub (local.get $n) (i32.const 1)))))
    (local.get $a))
  (func (export "double") (param $n i32) (param $a i32) (result i32)
    (loop $again
      (local.set $a (i32.add (local.get $a) (local.get $a)))
      (br_if $again (local.tee $n (i32.sub (local.get $n) (i32.const 1)))))
    (local.get $a)))

(assert_return (invoke "sum" (i32.const 1) (i32.const -1)) (i32.const 0))
(assert_return (invoke "sum" (i32.const 2) (i32.const 7)) (i32.const 10))
(assert_return (invoke "sum" (i32.const 65536) (i32.const 1)) (i32.const 0x80008001))
(assert_return (invoke "sum" (i32.const 131071) (i32.const 3)) (i32.const 0xffff0003))
(assert_return (invoke "sub" (i32.const 5) (i32.const 7)) (i32.const -8))
(assert_return (invoke "wide" (i32.const 131071) (i64.const 3)) (i64.const 0x1ffff0003))
(assert_return (invoke "wide" (i32.const 3) (i64.const -2)) (i64.const 4))
(assert_return (invoke "stride" (i32.const 3) (i64.const 5) (i64.const 0x8000000000000001)) (i64.const 0x8000000000000002))
(assert_return (invoke "double" (i32.const 7) (i32.const 3)) (i32.const 384))
