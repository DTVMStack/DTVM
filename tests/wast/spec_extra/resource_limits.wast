;; Also exercised under tighter host limits by WasmQuotas.
(module
  (table 2 8 funcref)
  (memory 1 4)
  (func (export "retry") (result i32)
    (local $remaining i32)
    (local.set $remaining (i32.const 100))
    (loop $again
      (drop (memory.grow (i32.const 1)))
      (br_if $again (local.tee $remaining
        (i32.sub (local.get $remaining) (i32.const 1)))))
    (memory.size))
  (func (export "grow") (result i32) (memory.grow (i32.const 1))))
(assert_return (invoke "retry") (i32.const 4))
(assert_return (invoke "grow") (i32.const -1))
