;; The source may alias the accumulator. Each iteration must publish its
;; result before the following input load, even when that load traps.
(module
  (memory 1)
  (func (export "sum") (param $p i32) (param $q i32) (param $n i32) (result i32)
    local.get $p i32.const 3 i32.store
    loop $again
      local.get $p local.get $p i32.load
      local.get $q i32.load i32.add i32.store
      local.get $q i32.const 4 i32.add local.set $q
      local.get $n i32.const 1 i32.sub local.tee $n br_if $again
    end
    local.get $p i32.load)
  (func (export "read") (param i32) (result i32) local.get 0 i32.load)
  (func (export "dot") (param $a i32) (param $b i32) (param $n i32) (result i32)
    (local $s i32)
    loop $next
      local.get $s
      local.get $a i32.load16_u
      local.get $b i32.load16_u
      i32.mul i32.add local.set $s
      local.get $a i32.const 2 i32.add local.set $a
      local.get $b i32.const 2 i32.add local.set $b
      local.get $n i32.const 1 i32.sub local.tee $n br_if $next
    end
    local.get $s)
  (data (i32.const 8) "\01\00\02\00\03\00\04\00\05\00")
  (data (i32.const 65532) "\02\00\03\00"))
(assert_return (invoke "sum" (i32.const 32) (i32.const 32) (i32.const 1)) (i32.const 6))
(assert_return (invoke "sum" (i32.const 12) (i32.const 8) (i32.const 2)) (i32.const 262152))
(assert_trap (invoke "sum" (i32.const 32) (i32.const 65532) (i32.const 2)) "out of bounds memory access")
(assert_return (invoke "read" (i32.const 32)) (i32.const 196613))
(assert_return (invoke "dot" (i32.const 8) (i32.const 8) (i32.const 1)) (i32.const 1))
(assert_return (invoke "dot" (i32.const 8) (i32.const 8) (i32.const 2)) (i32.const 5))
(assert_return (invoke "dot" (i32.const 8) (i32.const 8) (i32.const 3)) (i32.const 69))
(assert_return (invoke "dot" (i32.const 8) (i32.const 8) (i32.const 4)) (i32.const 85))
(assert_return (invoke "dot" (i32.const 8) (i32.const 8) (i32.const 5)) (i32.const 110))
(assert_trap (invoke "dot" (i32.const 65532) (i32.const 8) (i32.const 3)) "out of bounds memory access")
(assert_trap (invoke "dot" (i32.const 8) (i32.const 65534) (i32.const 2)) "out of bounds memory access")
