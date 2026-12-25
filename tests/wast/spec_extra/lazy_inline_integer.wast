(module
  (type $cb (func (param i32 i32) (result i32)))
  (table 1 funcref)
  (elem (i32.const 0) $callback)
  (global $counter (mut i32) (i32.const 0))

  (func $mix (param i32 i32) (result i32)
    local.get 1 local.get 0 i32.sub local.get 1 i32.xor)
  (func $wide (param i32 i64 i32) (result i64)
    local.get 1 i64.const 65 i64.rotl local.get 1 i64.add)
  (func $effect (param i32) (result i32)
    local.get 0 global.set $counter local.get 0)
  (func $divide (param i32 i32) (result i32)
    local.get 0 local.get 1 i32.div_u)
  (func $callback (type $cb)
    local.get 0 local.get 0 local.get 1 call $mix i32.add)
  (func (export "run") (param i32 i32) (result i32)
    local.get 0 local.get 1 i32.const 0 call_indirect (type $cb))
  (func (export "mixed") (param i64) (result i64)
    i32.const 7 local.get 0 i32.const 8 call $wide)
  (func (export "constant") (result i32)
    i32.const 7 i32.const 11 call $mix)
  (func (export "side") (result i32)
    i32.const 9 call $effect global.get $counter i32.add)
  (func (export "trap") (result i32)
    i32.const 1 i32.const 0 call $divide)
  (func (export "pressure") (param i32) (result i32)
    local.get 0 local.get 0 local.get 0 local.get 0
    local.get 0 local.get 0 local.get 0 local.get 0
    local.get 0 local.get 0 call $mix
    i32.add i32.add i32.add i32.add i32.add i32.add i32.add i32.add))
(assert_return (invoke "run" (i32.const 7) (i32.const 11)) (i32.const 22))
(assert_return (invoke "mixed" (i64.const 0x8000000000000003))
               (i64.const 0x800000000000000a))
(assert_return (invoke "constant") (i32.const 15))
(assert_return (invoke "side") (i32.const 18))
(assert_trap (invoke "trap") "integer divide by zero")
(assert_return (invoke "pressure" (i32.const 5)) (i32.const 45))

;; Each $step body is 24 bytes including end. Six sites exceed the 128-byte
;; caller budget. A two-byte signed constant also pushes $wide over the
;; individual limit. The live addend must survive either lowering.
(module
  (func $step (param i32) (result i32)
    local.get 0
    i32.const 1 i32.add i32.const 1 i32.add i32.const 1 i32.add
    i32.const 1 i32.add i32.const 1 i32.add i32.const 1 i32.add
    i32.const 1 i32.add)
  (func $wide (param i32) (result i32)
    local.get 0
    i32.const 64 i32.add i32.const 1 i32.add i32.const 1 i32.add
    i32.const 1 i32.add i32.const 1 i32.add i32.const 1 i32.add
    i32.const 1 i32.add)
  (func (export "budget") (param i32) (result i32)
    local.get 0 local.get 0
    call $step call $step call $step call $step call $step call $step
    call $wide i32.add))
(assert_return (invoke "budget" (i32.const 9)) (i32.const 130))
(assert_return (invoke "budget" (i32.const -1)) (i32.const 110))
