;; A second field can be disjoint from the accumulator but still alias
;; the source. Both stores must remain visible in their original order.
(module
  (memory 1)
  (data (i32.const 128) "\7f")
  (func (export "tick") (param $p i32) (param $q i32) (param $n i32) (result i64)
    local.get $p i64.const 3 i64.store
    loop $again
      local.get $p local.get $p i64.load local.get $q i64.load i64.add i64.store
      local.get $p local.get $n i32.store offset=8
      local.get $n i32.const 1 i32.sub local.tee $n br_if $again
    end
    local.get $p i64.load)
  (func (export "overlap") (param $p i32) (param $n i32) (result i64)
    local.get $p i64.const 3 i64.store
    loop $again
      local.get $p local.get $p i64.load i32.const 128 i64.load i64.add i64.store
      local.get $p local.get $n i32.store8
      local.get $n i32.const 1 i32.sub local.tee $n br_if $again
    end
    local.get $p i64.load)
  (func (export "read") (param i32) (result i64) local.get 0 i64.load))
(assert_return (invoke "tick" (i32.const 0) (i32.const 0) (i32.const 3)) (i64.const 24))
(assert_return (invoke "tick" (i32.const 32) (i32.const 40) (i32.const 3)) (i64.const 8))
(assert_return (invoke "overlap" (i32.const 64) (i32.const 3)) (i64.const 1))
(assert_trap (invoke "tick" (i32.const 65528) (i32.const 65528) (i32.const 2)) "out of bounds memory access")
(assert_return (invoke "read" (i32.const 65528)) (i64.const 6))
