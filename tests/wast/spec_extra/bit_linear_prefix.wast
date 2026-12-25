;; A single-bit predicate picks between two forms of the same shifted word.
;; Shift counts wrap at 32. The first two functions differ only in the suffix.
(module
  (func (export "fold") (param $key i32) (param $v i32) (result i32)
    (local $tmp i32)
    local.get $v i32.const 33 i32.shr_u i32.const 0x7fff i32.and
    local.tee $tmp i32.const 0xc0000001 i32.xor local.get $tmp
    local.get $key i32.const 0 i32.shr_u local.get $v i32.xor i32.const 0x1 i32.and select
    local.tee $v i32.const 1 i32.shr_u i32.const 0x7fff i32.and
    local.tee $tmp i32.const 0xc0000001 i32.xor local.get $tmp
    local.get $key i32.const 1 i32.shr_u local.get $v i32.xor i32.const 0x1 i32.and select
    local.tee $v i32.const 1 i32.shr_u i32.const 0x7fff i32.and
    local.tee $tmp i32.const 0xc0000001 i32.xor local.get $tmp
    local.get $key i32.const 4 i32.and
    local.get $v i32.const 2 i32.shl i32.const 4 i32.and
    i32.eq i32.const 1 i32.xor select
    local.tee $v i32.const 1 i32.shr_u i32.const 0x7fff i32.and
    local.tee $tmp i32.const 0xc0000001 i32.xor local.get $tmp
    local.get $key i32.const 3 i32.shr_u local.get $v i32.xor i32.const 0x1 i32.and select
    local.tee $v i32.const 1 i32.shr_u i32.const 0x7fff i32.and
    local.tee $tmp i32.const 0xc0000001 i32.xor local.get $tmp
    local.get $key i32.const 4 i32.shr_u local.get $v i32.xor i32.const 0x1 i32.and select)
  (func (export "read_old") (param $key i32) (param $v i32) (result i32)
    (local $tmp i32)
    local.get $v i32.const 33 i32.shr_u i32.const 0x7fff i32.and
    local.tee $tmp i32.const 0xc0000001 i32.xor local.get $tmp
    local.get $key i32.const 0 i32.shr_u local.get $v i32.xor i32.const 0x1 i32.and select
    local.tee $v i32.const 1 i32.shr_u i32.const 0x7fff i32.and
    local.tee $tmp i32.const 0xc0000001 i32.xor local.get $tmp
    local.get $key i32.const 1 i32.shr_u local.get $v i32.xor i32.const 0x1 i32.and select
    local.tee $v i32.const 1 i32.shr_u i32.const 0x7fff i32.and
    local.tee $tmp i32.const 0xc0000001 i32.xor local.get $tmp
    local.get $key i32.const 4 i32.and
    local.get $v i32.const 2 i32.shl i32.const 4 i32.and
    i32.eq i32.const 1 i32.xor select
    local.tee $v i32.const 1 i32.shr_u i32.const 0x7fff i32.and
    local.tee $tmp i32.const 0xc0000001 i32.xor local.get $tmp
    local.get $key i32.const 3 i32.shr_u local.get $v i32.xor i32.const 0x1 i32.and select
    local.tee $v i32.const 1 i32.shr_u i32.const 0x7fff i32.and
    local.tee $tmp i32.const 0xc0000001 i32.xor local.get $tmp
    local.get $key i32.const 4 i32.shr_u local.get $v i32.xor i32.const 0x1 i32.and select
    local.get $tmp i32.xor)
  ;; The last predicate accepts two set bits. Nonzero is not parity.
  (func (export "any_bit") (param $key i32) (param $v i32) (result i32)
    (local $tmp i32)
    local.get $v i32.const 33 i32.shr_u i32.const 0x7fff i32.and
    local.tee $tmp i32.const 0xc0000001 i32.xor local.get $tmp
    local.get $key i32.const 0 i32.shr_u local.get $v i32.xor i32.const 0x1 i32.and select
    local.tee $v i32.const 1 i32.shr_u i32.const 0x7fff i32.and
    local.tee $tmp i32.const 0xc0000001 i32.xor local.get $tmp
    local.get $key i32.const 1 i32.shr_u local.get $v i32.xor i32.const 0x1 i32.and select
    local.tee $v i32.const 1 i32.shr_u i32.const 0x7fff i32.and
    local.tee $tmp i32.const 0xc0000001 i32.xor local.get $tmp
    local.get $key i32.const 4 i32.and
    local.get $v i32.const 2 i32.shl i32.const 4 i32.and
    i32.eq i32.const 1 i32.xor select
    local.tee $v i32.const 1 i32.shr_u i32.const 0x7fff i32.and
    local.tee $tmp i32.const 0xc0000001 i32.xor local.get $tmp
    local.get $key i32.const 3 i32.shr_u local.get $v i32.xor i32.const 0x1 i32.and select
    local.tee $v i32.const 1 i32.shr_u i32.const 0x7fff i32.and
    local.tee $tmp i32.const 0xc0000001 i32.xor local.get $tmp
    local.get $key i32.const 4 i32.shr_u local.get $v i32.xor i32.const 0x3 i32.and select))

(assert_return (invoke "fold" (i32.const 0x0) (i32.const 0x0)) (i32.const 0x0))
(assert_return (invoke "fold" (i32.const 0xffffffff) (i32.const 0x80000000)) (i32.const 0xc0000001))
(assert_return (invoke "fold" (i32.const 0x80000000) (i32.const 0x7fffffff)) (i32.const 0xc00007fe))
(assert_return (invoke "fold" (i32.const 0x20) (i32.const 0x0)) (i32.const 0x0))
(assert_return (invoke "fold" (i32.const 0x30) (i32.const 0x0)) (i32.const 0xc0000001))
(assert_return (invoke "fold" (i32.const 0xffffffff) (i32.const 0xffffffff)) (i32.const 0x7ff))

(assert_return (invoke "read_old" (i32.const 0x0) (i32.const 0x0)) (i32.const 0x0))
(assert_return (invoke "read_old" (i32.const 0xffffffff) (i32.const 0x80000000)) (i32.const 0xc0000001))
(assert_return (invoke "read_old" (i32.const 0x80000000) (i32.const 0x7fffffff)) (i32.const 0xc0000001))
(assert_return (invoke "read_old" (i32.const 0x20) (i32.const 0x0)) (i32.const 0x0))
(assert_return (invoke "read_old" (i32.const 0x30) (i32.const 0x0)) (i32.const 0xc0000001))
(assert_return (invoke "read_old" (i32.const 0xffffffff) (i32.const 0xffffffff)) (i32.const 0x0))

(assert_return (invoke "any_bit" (i32.const 0x0) (i32.const 0x0)) (i32.const 0x0))
(assert_return (invoke "any_bit" (i32.const 0xffffffff) (i32.const 0x80000000)) (i32.const 0xc0000001))
(assert_return (invoke "any_bit" (i32.const 0x80000000) (i32.const 0x7fffffff)) (i32.const 0xc00007fe))
(assert_return (invoke "any_bit" (i32.const 0x20) (i32.const 0x0)) (i32.const 0xc0000001))
(assert_return (invoke "any_bit" (i32.const 0x30) (i32.const 0x0)) (i32.const 0xc0000001))
(assert_return (invoke "any_bit" (i32.const 0xffffffff) (i32.const 0xffffffff)) (i32.const 0x7ff))
