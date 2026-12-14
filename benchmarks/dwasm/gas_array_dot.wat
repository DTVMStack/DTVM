;; Realistic gas-metered dWasm benchmark: indexed i32 array dot-product.
;; Top-tested inner loop with two base+(i<<2) memory loads and gas cost 23/iter.
(module
  (memory 1 1)
  (func $gas (export "__instrumented_use_gas") (param i64))

  (func (export "bench") (param $rounds i32) (result i64)
    (local $r i32)
    (local $i i32)
    (local $n i32)
    (local $base_a i32)
    (local $base_b i32)
    (local $sum i64)
    (local.set $n (i32.const 4096))
    (local.set $base_a (i32.const 0))
    (local.set $base_b (i32.const 16384))

    ;; Initialize both 4096-element i32 arrays deterministically.
    (local.set $i (i32.const 0))
    (block $init_done
      (loop $init
        (br_if $init_done (i32.ge_u (local.get $i) (local.get $n)))
        (call $gas (i64.const 15))
        (i32.store
          (i32.add (local.get $base_a) (i32.shl (local.get $i) (i32.const 2)))
          (i32.add (i32.mul (local.get $i) (i32.const 3)) (i32.const 1)))
        (i32.store
          (i32.add (local.get $base_b) (i32.shl (local.get $i) (i32.const 2)))
          (i32.xor (local.get $i) (i32.const 0x55aa)))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $init)))

    ;; Repeated gas-metered dot-product passes.
    (block $outer_done
      (loop $outer
        (br_if $outer_done (i32.ge_u (local.get $r) (local.get $rounds)))
        (call $gas (i64.const 5))
        (local.set $i (i32.const 0))
        (block $inner_done
          (loop $inner
            (call $gas (i64.const 23))
            (br_if $inner_done (i32.ge_u (local.get $i) (local.get $n)))
            (local.set $sum
              (i64.add
                (local.get $sum)
                (i64.mul
                  (i64.extend_i32_s
                    (i32.load
                      (i32.add (local.get $base_a)
                               (i32.shl (local.get $i) (i32.const 2)))))
                  (i64.extend_i32_s
                    (i32.load
                      (i32.add (local.get $base_b)
                               (i32.shl (local.get $i) (i32.const 2))))))))
            (local.set $i (i32.add (local.get $i) (i32.const 1)))
            (br $inner)))
        (local.set $r (i32.add (local.get $r) (i32.const 1)))
        (br $outer)))
    (local.get $sum))
)
