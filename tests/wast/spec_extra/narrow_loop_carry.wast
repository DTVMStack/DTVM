;; Only the next load narrows the value. A live arithmetic result after
;; the loop must retain all 32 bits, regardless of the stored field width.
(module
  (memory 1)
  (func (export "byte") (param $p i32) (param $d i32) (param $n i32) (result i32)
    (local $last i32)
    loop $again
      local.get $p local.get $p i32.load8_s local.get $d i32.add
      local.tee $last i32.store8
      local.get $n i32.const 1 i32.sub local.tee $n br_if $again
    end
    local.get $last)
  (func (export "word") (param $p i32) (param $d i32) (param $n i32) (result i32)
    (local $last i32)
    loop $again
      local.get $p local.get $p i32.load16_u local.get $d i32.add
      local.tee $last i32.store16
      local.get $n i32.const 1 i32.sub local.tee $n br_if $again
    end
    local.get $last)
  (func (export "alias") (param $p i32) (param $d i32) (param $n i32) (result i32)
    loop $again
      local.get $p local.get $p i32.load16_s local.get $d i32.add i32.store16
      local.get $p local.get $n i32.store8
      local.get $n i32.const 1 i32.sub local.tee $n br_if $again
    end
    local.get $p i32.load16_u)
  (func (export "read") (param i32) (result i32) local.get 0 i32.load8_u))

(assert_return (invoke "byte" (i32.const 65535) (i32.const 250) (i32.const 2)) (i32.const 244))
(assert_return (invoke "byte" (i32.const 0) (i32.const 300) (i32.const 2)) (i32.const 344))
(assert_return (invoke "word" (i32.const 3) (i32.const 65521) (i32.const 3)) (i32.const 131027))
(assert_return (invoke "alias" (i32.const 8) (i32.const 250) (i32.const 3)) (i32.const 1))
(assert_trap (invoke "word" (i32.const 65535) (i32.const 1) (i32.const 3)) "out of bounds memory access")
(assert_return (invoke "read" (i32.const 65535)) (i32.const 244))
