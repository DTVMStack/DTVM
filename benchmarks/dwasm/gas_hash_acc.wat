;; Realistic gas-metered dWasm benchmark: counted hash/mixing accumulator loop.
;; Bottom-tested i32 loop (i <u n, step +1, constant gas cost 17/iter).
(module
  (func $gas (export "__instrumented_use_gas") (param i64))

  (func (export "bench") (param $n i32) (result i32)
    (local $i i32)
    (local $acc i32)
    (local.set $acc (i32.const 0x12345678))
    (if (i32.gt_u (local.get $n) (i32.const 0))
      (then
        (loop $L
          (call $gas (i64.const 17))
          (local.set $acc
            (i32.add
              (i32.rotl
                (i32.xor (local.get $acc)
                         (i32.mul (local.get $i) (i32.const -1640531535)))
                (i32.const 7))
              (i32.const 0x9e3779b9)))
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br_if $L (i32.lt_u (local.get $i) (local.get $n))))))
    (local.get $acc))
)
