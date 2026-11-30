;; Copyright (C) 2021-2023 the DTVM authors. All Rights Reserved.
;; SPDX-License-Identifier: Apache-2.0

(module
  (memory 1)
  (global $counter (mut i32) (i32.const 0))

  (func (export "value") (param $index i32) (result i32)
    (block $outer (result i32)
      (block $inner (result i32)
        (br_table $inner $outer $inner $outer $inner $outer $inner
          $outer $outer
          (i32.const 17) (local.get $index)))
      (i32.const 4)
      (i32.add)))

  (func (export "loop") (result i32)
    (local $i i32)
    (block $done
      (loop $again
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br_table $done $again $again $again
          (i32.lt_u (local.get $i) (i32.const 7)))))
    (local.get $i))

  (func (export "two_tables") (param $index i32) (result i32)
    (block $outer
      (block $first
        (br_table $first $outer $first $outer (local.get $index)))
      (block $second
        (br_table $second $outer $second $outer (local.get $index)))
      (return (i32.const 7)))
    (i32.const 5))

  (func $record (result i32)
    (global.set $counter (i32.add (global.get $counter) (i32.const 1)))
    (i32.const 1))

  (func (export "selector_effect") (result i32)
    (block $done
      (br_table $done $done $done $done (call $record)))
    (global.get $counter))

  (func (export "selector_load")
    (block $done
      (br_table $done $done $done (i32.load (i32.const 65536)))))

  (func (export "selector_div") (param $divisor i32)
    (block $done
      (br_table $done $done $done
        (i32.div_s (i32.const 1) (local.get $divisor)))))

  (func $gas (export "__instrumented_use_gas") (param i64))

  (func (export "metered") (param $index i32)
    (block $outer
      (block $inner
        (call $gas (i64.const 10))
        (br_table $inner $outer $inner $outer $outer (local.get $index)))
      (call $gas (i64.const 25)))
    (call $gas (i64.const 5)))
  (func (export "metered$gas") (param i32) (result i64) (i64.const 0))
)

(assert_return (invoke "value" (i32.const 0)) (i32.const 21))
(assert_return (invoke "value" (i32.const 1)) (i32.const 17))
(assert_return (invoke "value" (i32.const 2)) (i32.const 21))
(assert_return (invoke "value" (i32.const 3)) (i32.const 17))
(assert_return (invoke "value" (i32.const 6)) (i32.const 21))
(assert_return (invoke "value" (i32.const 7)) (i32.const 17))
(assert_return (invoke "value" (i32.const -1)) (i32.const 17))
(assert_return (invoke "loop") (i32.const 7))
(assert_return (invoke "two_tables" (i32.const 2)) (i32.const 7))
(assert_return (invoke "two_tables" (i32.const 1)) (i32.const 5))
(assert_return (invoke "two_tables" (i32.const -1)) (i32.const 5))
(assert_return (invoke "selector_effect") (i32.const 1))
(assert_return (invoke "selector_effect") (i32.const 2))
(assert_trap (invoke "selector_load") "out of bounds memory access")
(assert_trap (invoke "selector_div" (i32.const 0)) "integer divide by zero")
(assert_return (invoke "metered$gas" (i32.const 2)) (i64.const 9960))
(assert_return (invoke "metered$gas" (i32.const 3)) (i64.const 9985))
(assert_return (invoke "metered$gas" (i32.const -1)) (i64.const 9985))
