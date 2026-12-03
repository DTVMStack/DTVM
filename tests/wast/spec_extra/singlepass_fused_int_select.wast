(module
  (memory 1)

  (func (export "signed32") (param $a i32) (param $b i32) (result i32)
    (select (local.get $a) (local.get $b)
      (i32.lt_s (local.get $a) (local.get $b))))

  (func (export "exchanged_unsigned32") (param $x i32) (result i32)
    (select (local.get $x) (i32.const -19)
      (i32.lt_u (i32.const 0x80000000) (local.get $x))))

  (func (export "signed64") (param $x i64) (param $a i64) (result i64)
    (select (i64.const -10) (local.get $a)
      (i64.ge_s (local.get $x) (i64.const 0))))

  (func (export "equal64") (param $x i64) (param $y i64) (result i64)
    (select (i64.const 0xf23456789abcdef0) (i64.const 0x0123456789abcdef)
      (i64.eq (local.get $x) (local.get $y))))

  (func (export "neq32") (param $x i32) (result i64)
    (select (i64.const -20) (i64.const 21)
      (i32.ne (local.get $x) (i32.const -1))))

  (func (export "zero64") (param $x i64) (result i32)
    (select (i32.const -22) (i32.const 23) (i64.eqz (local.get $x))))

  (func (export "spilled_select") (param $x i64) (param $key i64)
    (param $a i64) (param $b i64) (result i64)
    ;; Keep eight values live across both select operands and the comparison.
    local.get $x
    local.get $x
    local.get $x
    local.get $x
    local.get $x
    local.get $x
    local.get $x
    local.get $x
    local.get $a
    local.get $b
    i64.const 1
    local.get $key
    i64.lt_u
    select
    i64.add
    i64.add
    i64.add
    i64.add
    i64.add
    i64.add
    i64.add
    i64.add)

  (func (export "trap_first") (param $x i32) (result i32)
    (select (i32.load (i32.const 65536)) (i32.const 7)
      (i32.eqz (local.get $x))))

  (func (export "trap_second") (param $x i32) (result i64)
    (select (i64.const 9) (i64.load (i32.const 65536))
      (i32.eqz (local.get $x)))))

(assert_return (invoke "signed32" (i32.const -2) (i32.const 1)) (i32.const -2))
(assert_return (invoke "signed32" (i32.const 1) (i32.const -2)) (i32.const -2))
(assert_return (invoke "exchanged_unsigned32" (i32.const -1)) (i32.const -1))
(assert_return (invoke "exchanged_unsigned32" (i32.const 0x80000000)) (i32.const -19))
(assert_return (invoke "exchanged_unsigned32" (i32.const 1)) (i32.const -19))
(assert_return (invoke "signed64" (i64.const 0) (i64.const 0x8000000000000001)) (i64.const -10))
(assert_return (invoke "signed64" (i64.const -1) (i64.const 0x8000000000000001)) (i64.const 0x8000000000000001))
(assert_return (invoke "equal64" (i64.const -1) (i64.const -1)) (i64.const 0xf23456789abcdef0))
(assert_return (invoke "equal64" (i64.const -1) (i64.const 1)) (i64.const 0x0123456789abcdef))
(assert_return (invoke "neq32" (i32.const 1)) (i64.const -20))
(assert_return (invoke "neq32" (i32.const -1)) (i64.const 21))
(assert_return (invoke "zero64" (i64.const 0)) (i32.const -22))
(assert_return (invoke "zero64" (i64.const 0x100000000)) (i32.const 23))
(assert_return
  (invoke "spilled_select" (i64.const 17) (i64.const 2)
    (i64.const 0x8000000000000000) (i64.const 0x7ffffffffffffff0))
  (i64.const 0x8000000000000088))
(assert_return
  (invoke "spilled_select" (i64.const 17) (i64.const 1)
    (i64.const 0x8000000000000000) (i64.const 0x7ffffffffffffff0))
  (i64.const 0x8000000000000078))
(assert_trap (invoke "trap_first" (i32.const 1)) "out of bounds memory access")
(assert_trap (invoke "trap_second" (i32.const 0)) "out of bounds memory access")
