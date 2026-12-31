;; Most requests start at 1. Every 32nd slot queries node 20, which
;; also belongs to the suffix reached through 1. Stores to that node
;; can therefore invalidate a proof learned through a different root.
(module
  (memory 1)
  (func (export "init") (param $next i32) (param $slot i32)
    (local $i i32)
    i32.const 40 local.set $i
    loop $nodes
      local.get $i i32.const 4 i32.shl
      local.get $i i32.const 1 i32.add
      i32.const 0 local.get $i i32.const 40 i32.lt_u select i32.store
      local.get $i i32.const 4 i32.shl i32.const 0 i32.store offset=4
      local.get $i i32.const 1 i32.sub local.tee $i br_if $nodes
    end
    i32.const 328 i32.const 21 local.get $next i32.xor i32.store
    i32.const 332 local.get $slot i32.store
    i32.const 660 i32.const 99 i32.store
    i32.const 256 local.set $i
    loop $requests
      local.get $i i32.const 8 i32.sub local.tee $i
      i32.const 1 i32.store offset=1024
      local.get $i i32.const 99 i32.store offset=1028
      local.get $i br_if $requests
    end
    i32.const 1048 i32.const 20 i32.store)

  (func (export "lookup") (param $count i32) (result i32)
    (local $sum i32) (local $cursor i32) (local $key i32)
    (local $addr i32) (local $index i32)
    loop $batch
      local.get $count i32.const 31 i32.and i32.const 3 i32.shl
      local.tee $index i32.load offset=1028 local.set $key
      local.get $index i32.load offset=1024 local.set $cursor
      block $exit
        loop $scan
          local.get $cursor i32.const 4 i32.shl i32.load offset=4
          local.get $key i32.eq br_if $exit
          local.get $cursor i32.const 4 i32.shl i32.load
          local.tee $cursor br_if $scan
        end
      end
      local.get $count i32.const 127 i32.and i32.const 3 i32.eq
      if
        local.get $index i32.load offset=1024 i32.const 4 i32.shl
        i32.load offset=12 i32.const 4 i32.shl
        local.get $key i32.store offset=4
        local.get $index i32.load offset=1024 i32.const 4 i32.shl
        local.tee $addr local.get $addr i32.load
        local.get $addr i32.load offset=8 i32.xor i32.store
      end
      local.get $sum local.get $cursor i32.add local.set $sum
      local.get $count i32.const 1 i32.sub local.tee $count br_if $batch
    end
    local.get $sum))

;; The update at 131 exposes node 41 until the update at 3 unlinks it.
(invoke "init" (i32.const 41) (i32.const 42))
(assert_return (invoke "lookup" (i32.const 256)) (i32.const 5248))
;; A complete key store aliases a tail node after the i32 shift wraps.
(invoke "init" (i32.const 21) (i32.const 0x1000001f))
(assert_return (invoke "lookup" (i32.const 256)) (i32.const 4030))
;; A newly reachable invalid address must still trap on demand.
(invoke "init" (i32.const 4096) (i32.const 42))
(assert_trap (invoke "lookup" (i32.const 256)) "out of bounds memory access")
