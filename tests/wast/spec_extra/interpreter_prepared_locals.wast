(module
  (memory 1)
  (data (i32.const 8) "\01\02\03\04\05\06\07\08")
  (data (i32.const 300) "\01\02\03\04\05\06\07\08")

  (func (export "add_locals") (param i32 i32) (result i32)
    loop (result i32)
      local.get 0
      local.get 1
      i32.add
      i32.const -10001
      i32.add
    end)

  (func (export "add_immediate") (param i32) (result i32)
    loop (result i32)
      local.get 0
      i32.const -10001
      i32.add
    end)

  (func (export "load_or_add") (param $load i32) (param $addr i32) (result i64)
    (local $saved i64)
    loop (result i64)
      i64.const 77
      local.set $saved
      local.get $load
      if (result i64)
        local.get $addr
        i64.load offset=300 align=1
        local.tee $saved
      else
        local.get $addr
        local.get $addr
        i32.add
        i64.extend_i32_u
        local.get $saved
        i64.add
      end
    end)

  (func (export "keep_float_bits") (param $addr i32) (result i32)
    (local $bits f32)
    loop (result i32)
      local.get $addr
      f32.load offset=8
      local.set $bits
      local.get $bits
      i32.reinterpret_f32
    end)

  (func (export "wide_offset") (result i32)
    (local i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64)
    (local i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64)
    (local i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64)
    (local i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64)
    (local $late i32)
    loop (result i32)
      i32.const 17
      local.tee $late
      drop
      local.get $late
    end))

(assert_return (invoke "add_locals" (i32.const -1) (i32.const 2)) (i32.const -10000))
(assert_return (invoke "add_immediate" (i32.const 10006)) (i32.const 5))
(assert_return (invoke "load_or_add" (i32.const 1) (i32.const 0)) (i64.const 0x0807060504030201))
(assert_return (invoke "load_or_add" (i32.const 0) (i32.const 5)) (i64.const 87))
(assert_trap (invoke "load_or_add" (i32.const 1) (i32.const 65535)) "out of bounds memory access")
(assert_return (invoke "keep_float_bits" (i32.const 0)) (i32.const 0x04030201))
(assert_return (invoke "wide_offset") (i32.const 17))
