(module
  (memory 1 2)
  (data (i32.const 16) "\03\00\00\00\00\00\00\00")

  (func $grow (param $pages i32) (result i32)
    (memory.grow (local.get $pages)))

  (func (export "grow_during_loop") (result i32) (local $i i32)
    (loop
      (loop
        (loop
          (local.tee $i (i32.add (local.get $i) (i32.const 1)))
          (if (i32.eq (i32.const 1))
            (then (drop (call $grow (i32.const 1)))))
          (br_if 0 (i32.lt_u (local.get $i) (i32.const 3))))))
    (i32.add (i32.mul (local.get $i) (i32.const 100)) (memory.size)))

  (func (export "tee_load") (param $addr i32) (result i32) (local $base i32)
    (loop (result i32)
      (local.tee $base (local.get $addr))
      (i32.load (local.get $base))
      i32.add))

  (func (export "load_add_i64") (param $addr i32) (result i64)
    (loop (result i64)
      (i64.add (i64.const -5) (i64.load offset=16 (local.get $addr)))))

  (func (export "large_offset") (param $addr i32) (result i32)
    (loop (result i32)
      (i32.add (i32.const 7) (i32.load offset=2147483648 (local.get $addr))))))

(assert_return (invoke "tee_load" (i32.const 16)) (i32.const 19))
(assert_return (invoke "load_add_i64" (i32.const 0)) (i64.const -2))
(assert_trap (invoke "tee_load" (i32.const 65533)) "out of bounds memory access")
(assert_trap (invoke "large_offset" (i32.const 0)) "out of bounds memory access")
(assert_return (invoke "grow_during_loop") (i32.const 302))
(assert_return (invoke "grow_during_loop") (i32.const 302))
