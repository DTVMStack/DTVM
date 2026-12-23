(module
  (type $i32_ret (func (result i32)))
  (memory 1 3)
  (table 2 funcref)
  (elem (i32.const 0) $inner_callee)

  ;; Helper that grows memory and also has a depth-2 integer loop local (r12).
  (func $inner_callee (type $i32_ret)
    (local $outer i32)
    (local $acc i32)
    (local.set $acc (i32.const 3))
    (loop $o
      (loop $i
        (local.set $acc (i32.add (local.get $acc) (i32.const 1)))
        (br_if $i (i32.lt_u (local.get $acc) (i32.const 10))))
      (local.set $outer (i32.add (local.get $outer) (i32.const 1)))
      (br_if $o (i32.lt_u (local.get $outer) (i32.const 2))))
    (drop (memory.grow (i32.const 1)))
    (local.get $acc))

  ;; Depth-2 i64 loop local read-before-write (matches fib_iter_dev structure).
  (func (export "fib_depth2_i64") (param $outer_n i32) (param $inner_n i32) (result i64)
    (local $a i64)
    (local $b i64)
    (local $i i64)
    (local $o i32)
    (loop $outer
      (local.set $a (i64.const 1))
      (local.set $b (i64.const 0))
      (local.set $i (i64.const 0))
      (loop $inner
        (local.set $a (i64.add (local.get $a) (local.get $b)))
        (local.set $b (i64.sub (local.get $a) (local.get $b)))
        (local.set $i (i64.add (local.get $i) (i64.const 1)))
        (br_if $inner (i64.lt_u (local.get $i) (i64.extend_i32_u (local.get $inner_n)))))
      (local.set $o (i32.add (local.get $o) (i32.const 1)))
      (br_if $outer (i32.lt_u (local.get $o) (local.get $outer_n))))
    (local.get $a))

  ;; Depth-2 i32 loop local preserved across direct and indirect calls plus memory.grow/size.
  (func (export "depth2_i32_calls_and_grow") (result i32)
    (local $j i32)
    (local $sum i32)
    (local $o i32)
    (loop $outer
      (local.set $j (i32.const 0))
      (loop $inner
        (local.set $j (i32.add (local.get $j) (i32.const 2)))
        (if (i32.eq (local.get $j) (i32.const 2))
          (then
            (local.set $sum (i32.add (local.get $sum) (call $inner_callee)))))
        (if (i32.eq (local.get $j) (i32.const 4))
          (then
            (local.set $sum
              (i32.add (local.get $sum)
                (call_indirect (type $i32_ret) (i32.const 0))))))
        (br_if $inner (i32.lt_u (local.get $j) (i32.const 6))))
      (local.set $sum (i32.add (local.get $sum) (local.get $j)))
      (local.set $o (i32.add (local.get $o) (i32.const 1)))
      (br_if $outer (i32.lt_u (local.get $o) (i32.const 2))))
    (i32.add (i32.mul (local.get $sum) (i32.const 10)) (memory.size)))

  ;; Depth-1 i32 and i64 loops (must remain correct whether homed or stack-allocated).
  (func (export "depth1_i32_sum") (param $n i32) (result i32)
    (local $i i32)
    (local $sum i32)
    (loop $l
      (local.set $sum (i32.add (local.get $sum) (local.get $i)))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $l (i32.lt_u (local.get $i) (local.get $n))))
    (local.get $sum))

  (func (export "depth1_i64_xor") (param $n i64) (result i64)
    (local $i i64)
    (local $acc i64)
    (loop $l
      (local.set $acc (i64.xor (local.get $acc) (local.get $i)))
      (local.set $i (i64.add (local.get $i) (i64.const 1)))
      (br_if $l (i64.lt_u (local.get $i) (local.get $n))))
    (local.get $acc))

  ;; Depth-2 i32 loop local coexisting with an f64 loop local (r12 + xmm10).
  (func (export "depth2_int_and_f64") (param $n i32) (result i32)
    (local $o i32)
    (local $j i32)
    (local $acc f64)
    (loop $outer
      (local.set $j (i32.const 0))
      (loop $inner
        (local.set $acc (f64.add (local.get $acc) (f64.convert_i32_u (local.get $j))))
        (local.set $j (i32.add (local.get $j) (i32.const 1)))
        (br_if $inner (i32.lt_u (local.get $j) (local.get $n))))
      (local.set $o (i32.add (local.get $o) (i32.const 1)))
      (br_if $outer (i32.lt_u (local.get $o) (i32.const 2))))
    (i32.add (i32.trunc_f64_s (local.get $acc)) (local.get $j)))

  ;; Trap inside a depth-2 loop must propagate cleanly and leave subsequent calls intact.
  (func (export "depth2_trap") (param $addr i32) (result i32)
    (local $o i32)
    (local $j i32)
    (local $v i32)
    (loop $outer
      (loop $inner
        (local.set $v (i32.load (local.get $addr)))
        (local.set $j (i32.add (local.get $j) (i32.const 1)))
        (br_if $inner (i32.lt_u (local.get $j) (i32.const 2))))
      (local.set $o (i32.add (local.get $o) (i32.const 1)))
      (br_if $outer (i32.lt_u (local.get $o) (i32.const 2))))
    (local.get $v)))

(assert_return (invoke "fib_depth2_i64" (i32.const 3) (i32.const 10)) (i64.const 89))
(assert_return (invoke "depth2_i32_calls_and_grow") (i32.const 563))
(assert_return (invoke "depth1_i32_sum" (i32.const 10)) (i32.const 45))
(assert_return (invoke "depth1_i64_xor" (i64.const 10)) (i64.const 1))
(assert_return (invoke "depth2_int_and_f64" (i32.const 5)) (i32.const 25))
(assert_trap (invoke "depth2_trap" (i32.const 655360)) "out of bounds memory access")
(assert_return (invoke "depth2_trap" (i32.const 0)) (i32.const 0))
