;; Spread two sets of bits into adjacent pairs. Only the low set uses
;; the second parameter in the masked wrapper.
(module
  (func $spread (param $x i32) (param $y i32) (result i32)
    (local $t i32)
    local.get $x local.get $y i32.xor local.set $x
    local.get $x i32.const 0x55 i32.and
    local.get $x i32.const 0x55 i32.and i32.const 1 i32.shl
    i32.xor local.set $t
    local.get $t i32.const 0x3000 i32.xor local.get $t
    local.get $x i32.const 8 i32.shr_u i32.const 1 i32.and select local.set $t
    local.get $t i32.const 0xc000 i32.xor local.get $t
    local.get $x i32.const 10 i32.shr_u i32.const 1 i32.and select local.set $t
    local.get $t i32.const 0x30000 i32.xor local.get $t
    local.get $x i32.const 12 i32.shr_u i32.const 1 i32.and select local.set $t
    local.get $t i32.const 0xc0000 i32.xor local.get $t
    local.get $x i32.const 14 i32.shr_u i32.const 1 i32.and select local.set $t
    local.get $t i32.const 0x300000 i32.xor local.get $t
    local.get $x i32.const 16 i32.shr_u i32.const 1 i32.and select local.set $t
    local.get $t i32.const 0xc00000 i32.xor local.get $t
    local.get $x i32.const 18 i32.shr_u i32.const 1 i32.and select local.set $t
    local.get $t i32.const 0x3000000 i32.xor local.get $t
    local.get $x i32.const 20 i32.shr_u i32.const 1 i32.and select)
  (func (export "masked") (param i32 i32) (result i32)
    local.get 0 local.get 1 i32.const 255 i32.and call $spread)
  (func (export "both") (param i32 i32) (result i32)
    local.get 0 local.get 1 call $spread))
(assert_return (invoke "masked" (i32.const 0) (i32.const -1)) (i32.const 255))
(assert_return (invoke "masked" (i32.const 0x5555) (i32.const -1)) (i32.const 0xff000))
(assert_return (invoke "both" (i32.const 0x5555) (i32.const 0xffff)) (i32.const 0))
(assert_return (invoke "both" (i32.const 0x100) (i32.const 4)) (i32.const 0x300c))
