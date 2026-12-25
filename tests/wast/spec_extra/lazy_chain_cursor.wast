;; Keep the cursor live across a back edge, an internal call and an exit.
(module
  (memory 1)
  (data (i32.const 8) "\10\00\00\00\00\00\00\00\18\00\00\00\00\00\00\00\20\00\00\00")
  (func $check (param i32) (result i32)
    local.get 0 i32.const 32 i32.ne)
  (func (export "walk") (param i32) (result i32) (local $p i32)
    local.get 0 local.set $p
    i32.const 5
    loop
      local.get $p i32.load local.tee $p
      call $check br_if 0
    end
    local.get $p i32.add)
  (func (export "offset") (param i32) (result i32) (local $p i32)
    local.get 0 local.set $p
    loop
      local.get $p i32.load offset=4 local.set $p
      local.get $p br_if 0
    end
    local.get $p))
(assert_return (invoke "walk" (i32.const 8)) (i32.const 37))
(assert_trap (invoke "walk" (i32.const 65534)) "out of bounds memory access")
(assert_return (invoke "offset" (i32.const 4)) (i32.const 0))
(assert_trap (invoke "offset" (i32.const -1)) "out of bounds memory access")
