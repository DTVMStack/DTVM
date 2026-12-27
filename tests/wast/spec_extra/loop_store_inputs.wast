;; The first load of each iteration may overwrite the previous store's
;; source register. Preserve both entry reads and replay the first after
;; recovering the narrow accumulator on the local backedge.
(module
  (memory 1)
  (data (i32.const 0) "\05\00\00\00\fa\03\00\80")
  (func (export "pair") (param $p i32) (param $n i32) (result i32)
    loop $again
      local.get $p
      local.get $p i32.load8_u
      local.get $p i32.load8_u offset=4 i32.add i32.store8 offset=4
      local.get $n i32.const 1 i32.sub local.tee $n br_if $again
    end
    local.get $p i32.load8_u offset=4)
  (func (export "sub") (param $p i32) (param $v i32) (param $n i32) (result i32)
    (local $last i32)
    loop $again
      local.get $p
      local.get $v local.get $p i32.load8_s i32.sub
      local.tee $last i32.store8
      local.get $n i32.const 1 i32.sub local.tee $n br_if $again
    end
    local.get $last)
  (func (export "mul") (param $p i32) (param $v i32) (param $n i32) (result i32)
    loop $again
      local.get $p
      local.get $p i32.load16_s local.get $v i32.mul i32.store16
      local.get $n i32.const 1 i32.sub local.tee $n br_if $again
    end
    local.get $p i32.load16_u)
  (func (export "read") (param i32) (result i32)
    local.get 0 i32.load8_u))

(assert_return (invoke "pair" (i32.const 0) (i32.const 3)) (i32.const 9))
(assert_return (invoke "read" (i32.const 0)) (i32.const 5))
(assert_return (invoke "sub" (i32.const 5) (i32.const 250) (i32.const 2)) (i32.const 259))
(assert_return (invoke "read" (i32.const 5)) (i32.const 3))
(assert_return (invoke "mul" (i32.const 5) (i32.const 257) (i32.const 3)) (i32.const 2307))
(assert_trap (invoke "pair" (i32.const 65532) (i32.const 1)) "out of bounds memory access")
(assert_return (invoke "read" (i32.const 65532)) (i32.const 0))
