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
(module
  (memory 1)
  (data (i32.const 8) "\10\00\00\00\06\00\00\00\00\00\00\00\07\00\00\00")
  (func $sum (param i32) (result i32) (local $p i32) (local $s i32)
    local.get 0 local.set $p
    loop
      local.get $s local.get $p i32.load offset=4 i32.add local.set $s
      local.get $p i32.load local.tee $p br_if 0
    end
    local.get $s)
  (func (export "run") (param i32) (result i32) local.get 0 call $sum))
(assert_return (invoke "run" (i32.const 8)) (i32.const 13))
(assert_trap (invoke "run" (i32.const 65532)) "out of bounds memory access")

;; A comparison key can change across blocks. Keep masked comparisons,
;; a call and a subsequent update live while the cursor advances.
(module
  (memory 1)
  (data (i32.const 8) "\10\00\00\00\04\00\00\00\00\00\00\00\06\00\00\00")
  (func $inc (param i32) (result i32) local.get 0 i32.const 1 i32.add)
  (func $find (param i32) (result i32) (local $key i32) (local $p i32)
    local.get 0 local.set $key
    i32.const 8 local.set $p
    block $found
      loop
        local.get $p i32.load offset=4 local.get $key i32.const 255 i32.and
        i32.eq br_if $found
        local.get $key call $inc local.set $key
        local.get $p i32.load local.tee $p br_if 0
      end
    end
    local.get $p)
  (func (export "find") (param i32) (result i32) local.get 0 call $find))
(assert_return (invoke "find" (i32.const 260)) (i32.const 8))
(assert_return (invoke "find" (i32.const 5)) (i32.const 16))
(assert_return (invoke "find" (i32.const 7)) (i32.const 0))
