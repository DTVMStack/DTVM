;; The last comparison has a one-bit input only when the caller constrains k.
;; The low nine bits of v are toggled by k with its ninth bit inverted.
(module
  (func $toggle (param $k i32) (param $v i32) (result i32)
    local.get $v i32.const 1 i32.xor local.get $v
    local.get $k i32.const 1 i32.and select local.set $v
    local.get $v i32.const 2 i32.xor local.get $v
    local.get $k i32.const 1 i32.shr_u i32.const 1 i32.and select local.set $v
    local.get $v i32.const 4 i32.xor local.get $v
    local.get $k i32.const 2 i32.shr_u i32.const 1 i32.and select local.set $v
    local.get $v i32.const 8 i32.xor local.get $v
    local.get $k i32.const 3 i32.shr_u i32.const 1 i32.and select local.set $v
    local.get $v i32.const 16 i32.xor local.get $v
    local.get $k i32.const 4 i32.shr_u i32.const 1 i32.and select local.set $v
    local.get $v i32.const 32 i32.xor local.get $v
    local.get $k i32.const 5 i32.shr_u i32.const 1 i32.and select local.set $v
    local.get $v i32.const 64 i32.xor local.get $v
    local.get $k i32.const 6 i32.shr_u i32.const 1 i32.and select local.set $v
    local.get $v i32.const 128 i32.xor local.get $v
    local.get $k i32.const 7 i32.shr_u i32.const 1 i32.and select local.set $v
    local.get $v i32.const 256 i32.xor local.get $v
    local.get $k i32.const 8 i32.shr_u i32.const 0 i32.eq select)
  (func (export "both") (param i32 i32) (result i32)
    local.get 0 i32.const 23 i32.shr_u
    local.get 0 i32.const 511 i32.and local.get 1 call $toggle
    call $toggle)
  (func (export "literal") (param i32) (result i32)
    i32.const 13 local.get 0 call $toggle)
  ;; Without a mask, high bits must participate in the comparison.
  (func (export "wide") (param i32 i32) (result i32)
    local.get 0 local.get 1 call $toggle)
  ;; A third call and a trapping suffix must preserve ordinary semantics.
  (func (export "three") (param i32) (result i32)
    i32.const 2 i32.const 7 i32.const 5 local.get 0
    call $toggle call $toggle call $toggle)
  (func (export "trap") (param i32) (result i32)
    i32.const 1 local.get 0 call $toggle local.get 0 i32.div_u))

(assert_return (invoke "both" (i32.const 0xf0000005) (i32.const 0x80000001)) (i32.const 0x800001e4))
(assert_return (invoke "both" (i32.const -1) (i32.const 42)) (i32.const 42))
(assert_return (invoke "literal" (i32.const -1)) (i32.const -270))
(assert_return (invoke "wide" (i32.const 512) (i32.const 0)) (i32.const 0))
(assert_return (invoke "wide" (i32.const 7) (i32.const 0)) (i32.const 263))
(assert_return (invoke "three" (i32.const 99)) (i32.const 355))
(assert_trap (invoke "trap" (i32.const 0)) "integer divide by zero")
