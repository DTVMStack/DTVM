(module $provider
  (global (export "constant") v128 (v128.const i64x2 3 4))
  (global $v (export "v") (mut v128) (v128.const i64x2 1 2))
  (func (export "read") (result v128) (global.get $v))
  (func (export "write") (param v128) (global.set $v (local.get 0))))
(assert_unlinkable
  (module (import "vectors" "v" (global (mut v128)))) "unknown import")
(register "vectors" $provider)
(module $consumer
  (import "vectors" "constant" (global $c v128))
  (import "vectors" "v" (global $v (mut v128)))
  (global $copy v128 (global.get $c))
  (export "alias" (global $v))
  (func (export "init") (result v128) (global.get $copy))
  (func (export "read") (result v128) (global.get $v))
  (func (export "write") (param v128) (global.set $v (local.get 0))))
(assert_return (invoke "init") (v128.const i64x2 3 4))
(assert_return (invoke "read") (v128.const i64x2 1 2))
(invoke "write" (v128.const i64x2 5 6))
(assert_return (invoke $provider "read") (v128.const i64x2 5 6))
(invoke $provider "write" (v128.const i64x2 7 8))
(assert_return (invoke $consumer "read") (v128.const i64x2 7 8))
(register "relay")
(module
  (import "relay" "alias" (global $v (mut v128)))
  (func (export "read") (result v128) (global.get $v)))
(invoke $provider "write" (v128.const i64x2 9 10))
(assert_return (invoke "read") (v128.const i64x2 9 10))
(assert_unlinkable
  (module (import "vectors" "v" (global v128))) "incompatible import type")
(assert_unlinkable
  (module (import "vectors" "v" (global (mut i64)))) "incompatible import type")
