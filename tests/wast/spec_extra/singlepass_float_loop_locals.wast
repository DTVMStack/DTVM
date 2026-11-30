(module
  (type $returns-f64 (func (result f64)))
  (memory 1 2)
  (table 1 funcref)
  (elem (i32.const 0) $callee)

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
(assert_return (invoke "metered") (f64.const 1))
(assert_return (invoke "metered$gas") (i64.const 9983))
