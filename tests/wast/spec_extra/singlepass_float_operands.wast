;; Copyright (C) 2021-2023 the DTVM authors. All Rights Reserved.
;; SPDX-License-Identifier: Apache-2.0

(module
  (memory 1)
  (data (i32.const 4) "\00\00\c0\3f")
  (data (i32.const 12) "\00\00\00\00\00\00\00\40")

  (func (export "literal_signs") (result i64)
    (i64.or
      (i64.extend_i32_u (i32.reinterpret_f32 (f32.const -0.0)))
      (i64.reinterpret_f64 (f64.const -0.0))))

  (func (export "literal_nan32") (result i32)
    (i32.reinterpret_f32 (f32.const -nan:0x412345)))

  (func (export "literal_nan64") (result i64)
    (i64.reinterpret_f64 (f64.const -nan:0x8123456789abc)))

  (func $identity (param f32) (result f32) (local.get 0))

  (func (export "literal_widths") (result i64)
    (i64.or
      (i64.shl
        (i64.extend_i32_u (i32.reinterpret_f32 (f32.const 0x1p-149)))
        (i64.const 32))
      (i64.xor
        (i64.reinterpret_f64 (f64.const 0x1p-1074))
        (i64.extend_i32_u
          (i32.reinterpret_f32 (call $identity (f32.const 0x1p-148)))))))

  (func (export "literal_across_call") (result i64)
    (f64.const -nan:0x832123456789a)
    (drop (call $identity (f32.const 1)))
    i64.reinterpret_f64)

  (func (export "literal_after_pool_full") (param $wide i32) (result i64)
    (drop (f64.const 1))
    (drop (f64.const 2))
    (drop (f64.const 3))
    (drop (f64.const 4))
    (drop (f64.const 5))
    (drop (f64.const 6))
    (drop (f64.const 7))
    (drop (f64.const 8))
    (if (result i64) (local.get $wide)
      (then
        (f64.const -nan:0x832123456789a)
        (drop (call $identity (f32.const 1)))
        i64.reinterpret_f64)
      (else
        (i64.extend_i32_u (i32.reinterpret_f32 (f32.const -0.0))))))

  (func (export "sub32") (param $addr i32) (result f32)
    (f32.sub (f32.const 10) (f32.load offset=4 align=1 (local.get $addr))))

  (func (export "mul64") (param $n f64) (result f64)
    (f64.mul (local.get $n) (f64.load offset=12 align=1 (i32.const 0))))

  (func (export "add64") (param $addr i32) (result f64)
    (f64.add (f64.const -1.5) (f64.load align=1 (local.get $addr))))

  (func (export "large_offset") (param $addr i32) (result f64)
    (f64.add (f64.const 1) (f64.load offset=2147483648 (local.get $addr))))

  (func $gas (export "__instrumented_use_gas") (param i64))
  (func (export "metered") (param $addr i32) (result f32)
    (call $gas (i64.const 17))
    (f32.mul (f32.const 2) (f32.load offset=4 (local.get $addr))))
  (func (export "metered$gas") (param i32) (result i64) (i64.const 0))
)

(assert_return (invoke "literal_signs") (i64.const 0x8000000080000000))
(assert_return (invoke "literal_nan32") (i32.const 0xffc12345))
(assert_return (invoke "literal_nan64") (i64.const 0xfff8123456789abc))
(assert_return (invoke "literal_widths") (i64.const 0x0000000100000003))
(assert_return (invoke "literal_across_call") (i64.const 0xfff832123456789a))
(assert_return (invoke "literal_after_pool_full" (i32.const 1)) (i64.const 0xfff832123456789a))
(assert_return (invoke "literal_after_pool_full" (i32.const 0)) (i64.const 0x80000000))
(assert_return (invoke "sub32" (i32.const 0)) (f32.const 8.5))
(assert_return (invoke "mul64" (f64.const -2)) (f64.const -4))
(assert_return (invoke "add64" (i32.const 12)) (f64.const 0.5))
(assert_trap (invoke "sub32" (i32.const 65529)) "out of bounds memory access")
(assert_trap (invoke "add64" (i32.const -1)) "out of bounds memory access")
(assert_trap (invoke "large_offset" (i32.const 0)) "out of bounds memory access")
(assert_return (invoke "metered" (i32.const 0)) (f32.const 3))
(assert_return (invoke "metered$gas" (i32.const 0)) (i64.const 9983))
(assert_trap (invoke "metered$gas" (i32.const -8)) "9983")
