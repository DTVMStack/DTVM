;; Realistic gas-metered dWasm benchmark: 64-bit iterative Fibonacci loop.
;; Top-tested i64 IV (i <u 4096, step +1, cost 11/iter) with 4 loop-carried i64
;; locals repeated across outer rounds.
(module
  (func $gas (export "__instrumented_use_gas") (param i64))

  (func (export "bench") (param $rounds i32) (result i64)
    (local $r i32)
    (local $i i64)
    (local $a i64)
    (local $b i64)
    (local $tmp i64)
    (local $acc i64)

    (block $outer_done
      (loop $outer
        (br_if $outer_done (i32.ge_u (local.get $r) (local.get $rounds)))
        (call $gas (i64.const 5))
        (local.set $i (i64.const 0))
        (local.set $a (i64.const 0))
        (local.set $b (i64.const 1))
        (block $inner_done
          (loop $inner
            (call $gas (i64.const 11))
            (br_if $inner_done (i64.ge_u (local.get $i) (i64.const 4096)))
            (local.set $tmp (i64.add (local.get $a) (local.get $b)))
            (local.set $a (local.get $b))
            (local.set $b (local.get $tmp))
            (local.set $i (i64.add (local.get $i) (i64.const 1)))
            (br $inner)))
        (local.set $acc (i64.xor (local.get $acc) (local.get $b)))
        (local.set $r (i32.add (local.get $r) (i32.const 1)))
        (br $outer)))
    (local.get $acc))
)
