;; A final adjacent read must get its own snapshot before destructive
;; arithmetic. A later read requires the local's value to survive.
(module
  (func $leaf (param i32) (result i32) (local i32)
    local.get 0 i32.const 7 i32.add
    local.tee 1 local.get 1 i32.const 3 i32.mul i32.sub)
  (func $read_again (param i32) (result i32) (local i32)
    local.get 0 i32.const 7 i32.add
    local.tee 1 local.get 1 i32.const 3 i32.mul i32.sub
    local.get 1 i32.add)
  (func $wide (param i64 i64) (result i64)
    local.get 1
    local.get 0 i64.const 1 i64.add
    local.tee 1 local.get 1 i64.const 2 i64.mul i64.add
    i64.xor)
  (func $sub (param i32 i32) (result i32)
    local.get 0 local.get 1 i32.sub)
  (func $wrapper (param i32) (result i32) (local i32)
    local.get 0 i32.const 7 i32.add
    local.tee 1 local.get 1 i32.const 3 i32.mul call $sub)
  (func $repeat (param i32) (result i32) (local i32)
    (loop $loop
      local.get 1 i32.const 3 i32.add
      local.tee 1 local.get 1 i32.add drop
      local.get 0 i32.const 1 i32.sub local.tee 0 br_if $loop)
    local.get 1)
  (func (export "run") (param i32) (result i32)
    local.get 0 call $leaf
    local.get 0 call $read_again i32.add
    local.get 0 call $wrapper i32.add
    i32.const 4 call $repeat i32.add)
  (func (export "wide") (param i64 i64) (result i64)
    local.get 0 local.get 1 call $wide))

(assert_return (invoke "run" (i32.const 5)) (i32.const -48))
(assert_return (invoke "run" (i32.const -8)) (i32.const 17))
(assert_return (invoke "wide" (i64.const 0x100000001) (i64.const 3))
               (i64.const 0x300000005))
