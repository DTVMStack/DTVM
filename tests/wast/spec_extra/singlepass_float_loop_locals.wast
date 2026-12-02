(module
  (type $returns-f64 (func (result f64)))
  (type $returns-f32 (func (result f32)))
  (memory 1 2)
  (table 2 funcref)
  (elem (i32.const 0) $callee $callee32)

  (func $callee (type $returns-f64)
    (local $value f64)
    (loop
      (local.set $value (f64.add (local.get $value) (f64.const 21))))
    (local.get $value))

  (func (export "across_calls") (result i64)
    (local $sum f64) (local $i i32)
    (block $exit
      (loop $next
        (local.set $sum (f64.add (local.get $sum) (call $callee)))
        (local.set $sum
          (f64.add (local.get $sum)
                   (call_indirect (type $returns-f64) (i32.const 0))))
        (br_if $exit (i32.eq (local.get $i) (i32.const 2)))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $next)))
    (i64.trunc_f64_s (local.get $sum)))

  (func (export "value_snapshot") (result i64)
    (local $value f64) (local $result f64)
    (loop
      (local.set $value (f64.const 10))
      (local.set $result
        (f64.sub (local.get $value)
                 (local.tee $value (f64.const 3)))))
    (i64.trunc_f64_s (f64.add (local.get $result) (local.get $value))))

  (func (export "preserve_bits") (result i64)
    (local $value f64)
    (loop
      (drop (local.get $value))
      (local.set $value (f64.const -0.0))
      (drop (memory.grow (i32.const 1))))
    (i64.reinterpret_f64 (local.get $value)))

  (func (export "memory_trap") (result f64)
    (local $value f64)
    (loop
      (local.set $value (f64.add (local.get $value) (f64.const 1)))
      (local.set $value (f64.load (i32.const -1))))
    (local.get $value))

  (func $callee32 (type $returns-f32)
    (local $a f32) (local $b f32) (local $c f32)
    (loop
      (local.set $a (f32.add (local.get $a) (f32.const 1)))
      (local.set $b (f32.add (local.get $b) (f32.const 2)))
      (local.set $c (f32.add (local.get $c) (f32.const 4))))
    (f32.add (f32.add (local.get $a) (local.get $b)) (local.get $c)))

  (func (export "f32_across_calls") (result f32)
    (local $sum f32) (local $signed_zero f32) (local $nan f32)
    (loop
      (local.set $sum (f32.const 5))
      (local.set $signed_zero (f32.const -0.0))
      (local.set $nan (f32.const nan:0x412345))
      (local.set $sum (f32.add (local.get $sum) (call $callee32)))
      (local.set $sum
        (f32.add (local.get $sum)
          (call_indirect (type $returns-f32) (i32.const 1))))
      (if (i32.ne (i32.reinterpret_f32 (local.get $signed_zero)) (i32.const 0x80000000))
        (then unreachable))
      (if (i32.ne (i32.reinterpret_f32 (local.get $nan)) (i32.const 0x7fc12345))
        (then unreachable)))
    (local.get $sum))

  (func (export "f32_value_snapshot") (result f32)
    (local $value f32) (local $result f32)
    (loop
      (local.set $value (f32.const 10))
      (local.set $result
        (f32.add (local.get $result)
          (f32.sub (local.get $value)
                   (local.tee $value (f32.const 3))))))
    (f32.add (local.get $result) (local.get $value)))

  (func $gas (export "__instrumented_use_gas") (param i64))
  (func (export "metered") (result f64)
    (local $sum f64)
    (loop
      (local.set $sum (f64.add (local.get $sum) (f64.const 1)))
      (call $gas (i64.const 17)))
    (local.get $sum))
  (func (export "metered$gas") (result i64) (i64.const 0)))

(assert_return (invoke "across_calls") (i64.const 126))
(assert_return (invoke "value_snapshot") (i64.const 10))
(assert_return (invoke "preserve_bits") (i64.const -9223372036854775808))
(assert_trap (invoke "memory_trap") "out of bounds memory access")
(assert_return (invoke "f32_across_calls") (f32.const 19))
(assert_return (invoke "f32_value_snapshot") (f32.const 10))
(assert_return (invoke "metered") (f64.const 1))
(assert_return (invoke "metered$gas") (i64.const 9983))
