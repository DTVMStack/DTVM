;; Two disjoint chains at 16-byte strides. The link and key occupy
;; offsets 0 and 4. Metadata at 8 and 12 may change the next query.
(module
  (memory 1)
  (func (export "reset") (param $initial i32)
    (local $i i32) (local $pos i32)
    i32.const 8 i32.const 1 i32.store
    i32.const 12 local.get $initial i32.store
    i32.const 40 i32.const 0 i32.store
    i32.const 1 local.set $i
    loop $init
      local.get $i i32.const 4 i32.shl local.tee $pos
      local.get $i i32.const 1 i32.add i32.const 0
      local.get $i i32.const 15 i32.and select i32.store
      local.get $pos local.get $i i32.const 1 i32.sub i32.const 15 i32.and
      i32.const 1 i32.add i32.store offset=4
      local.get $i i32.const 1 i32.add local.tee $i i32.const 33 i32.lt_u
      br_if $init
    end)
  (func (export "writes") (result i32)
    i32.const 40 i32.load)
  (func (export "scan") (param $count i32) (param $slot i32)
      (param $root i32) (param $query i32) (result i32)
    (local $node i32) (local $key i32) (local $sum i32) (local $pos i32)
    loop $outer
      i32.const 8 i32.load local.set $node
      i32.const 12 i32.load local.set $key
      block $found
        loop $scan
          local.get $node i32.const 4 i32.shl i32.load offset=4
          local.get $key i32.eq br_if $found
          local.get $node i32.const 4 i32.shl i32.load local.tee $node br_if $scan
        end
      end
      local.get $sum local.get $node i32.add local.set $sum
      local.get $count i32.const 64 i32.eq if
        i32.const 40 i32.const 40 i32.load i32.const 1 i32.add i32.store
        local.get $slot i32.const 4 i32.shl local.tee $pos
        local.get $root i32.store offset=8
        local.get $pos local.get $query i32.store offset=12
      end
      local.get $count i32.const 1 i32.sub local.tee $count br_if $outer
    end
    local.get $sum))

;; After 256 hits on slot 16, the remaining 63 requests return slot 32.
(invoke "reset" (i32.const 16))
(assert_return (invoke "scan" (i32.const 319) (i32.const 0) (i32.const 17) (i32.const 16)) (i32.const 6112))
(assert_return (invoke "writes") (i32.const 1))
;; A missing key becomes a hit on the same root.
(invoke "reset" (i32.const 17))
(assert_return (invoke "scan" (i32.const 319) (i32.const 0) (i32.const 1) (i32.const 15)) (i32.const 945))
;; Writing to another slot leaves the requests unchanged.
(invoke "reset" (i32.const 16))
(assert_return (invoke "scan" (i32.const 319) (i32.const 3) (i32.const 17) (i32.const 17)) (i32.const 5104))
(assert_return (invoke "writes") (i32.const 1))
;; The update may trap, or it may make the following lookup trap.
(invoke "reset" (i32.const 16))
(assert_trap (invoke "scan" (i32.const 319) (i32.const 4096) (i32.const 1) (i32.const 16)) "out of bounds memory access")
(assert_return (invoke "writes") (i32.const 1))
(invoke "reset" (i32.const 16))
(assert_trap (invoke "scan" (i32.const 319) (i32.const 0) (i32.const 4096) (i32.const 16)) "out of bounds memory access")
(assert_return (invoke "writes") (i32.const 1))
