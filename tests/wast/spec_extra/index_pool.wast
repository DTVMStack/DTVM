;; Eight records at 64 + (slot << 3). Slot zero terminates the chain.
;; The result sums slot indices, including high bits lost in address arithmetic.
(module
  (memory 1)
  (func (export "put") (param i32 i32)
    local.get 0 local.get 1 i32.store)
  (func (export "reset")
    (local $slot i32) (local $addr i32)
    i32.const 1 local.set $slot
    loop $init
      local.get $slot i32.const 3 i32.shl local.tee $addr
      local.get $slot i32.const 1 i32.add i32.store offset=64
      local.get $addr local.get $slot i32.const 1 i32.shl i32.store offset=68
      local.get $slot i32.const 1 i32.add local.tee $slot i32.const 8 i32.le_u
      br_if $init
    end
    i32.const 128 i32.const 0 i32.store)

  (func (export "lookup") (param $head i32) (param $count i32)
      (param $base i32) (param $mask i32) (result i32)
    (local $node i32) (local $key i32) (local $sum i32)
    loop $outer
      local.get $head local.set $node
      local.get $count local.get $mask i32.and local.get $base i32.add local.set $key
      block $found
        loop $scan
          local.get $node i32.const 3 i32.shl i32.load offset=68
          local.get $key i32.eq br_if $found
          local.get $node i32.const 3 i32.shl i32.load offset=64 local.tee $node br_if $scan
        end
      end
      local.get $sum local.get $node i32.add local.set $sum
      local.get $count i32.const 1 i32.sub local.tee $count br_if $outer
    end
    local.get $sum)

  ;; The shifted address remains observable after both hit and miss.
  (func (export "address") (param $head i32) (param $count i32)
      (param $base i32) (param $mask i32) (result i32)
    (local $node i32) (local $key i32) (local $sum i32) (local $addr i32)
    loop $outer
      local.get $head local.set $node
      local.get $count local.get $mask i32.and local.get $base i32.add local.set $key
      block $found
        loop $scan
          local.get $node i32.const 3 i32.shl local.tee $addr i32.load offset=68
          local.get $key i32.eq br_if $found
          local.get $addr i32.load offset=64 local.tee $node br_if $scan
        end
      end
      local.get $sum local.get $addr i32.add local.set $sum
      local.get $count i32.const 1 i32.sub local.tee $count br_if $outer
    end
    local.get $sum)

  ;; Overwrite the second key every 64 queries.
  (func (export "change") (param $head i32) (param $count i32)
      (param $base i32) (param $mask i32) (result i32)
    (local $node i32) (local $key i32) (local $sum i32)
    loop $outer
      local.get $head local.set $node
      local.get $count local.get $mask i32.and local.get $base i32.add local.set $key
      block $found
        loop $scan
          local.get $node i32.const 3 i32.shl i32.load offset=68
          local.get $key i32.eq br_if $found
          local.get $node i32.const 3 i32.shl i32.load offset=64 local.tee $node br_if $scan
        end
      end
      local.get $sum local.get $node i32.add local.set $sum
      local.get $count i32.const 63 i32.and i32.eqz
      if
        i32.const 84 i32.const 1 i32.store
      end
      local.get $count i32.const 1 i32.sub local.tee $count br_if $outer
    end
    local.get $sum)

  ;; Relink slots 1,2,3,4 to 1,3,2,4 without touching keys.
  (func (export "reorder") (param $head i32) (param $count i32)
      (param $base i32) (param $mask i32) (result i32)
    (local $node i32) (local $key i32) (local $sum i32)
    loop $outer
      local.get $head local.set $node
      local.get $count local.get $mask i32.and local.get $base i32.add local.set $key
      block $found
        loop $scan
          local.get $node i32.const 3 i32.shl i32.load offset=68
          local.get $key i32.eq br_if $found
          local.get $node i32.const 3 i32.shl i32.load offset=64 local.tee $node br_if $scan
        end
      end
      local.get $sum local.get $node i32.add local.set $sum
      local.get $count i32.const 63 i32.and i32.eqz
      if
        i32.const 72 i32.const 3 i32.store
        i32.const 88 i32.const 2 i32.store
        i32.const 80 i32.const 4 i32.store
      end
      local.get $count i32.const 1 i32.sub local.tee $count br_if $outer
    end
    local.get $sum)

  ;; Unlink slot 2, change its key, then reinsert it after slot 3.
  (func (export "reuse") (param $head i32) (param $count i32)
      (param $base i32) (param $mask i32) (result i32)
    (local $node i32) (local $key i32) (local $sum i32)
    loop $outer
      local.get $head local.set $node
      local.get $count local.get $mask i32.and local.get $base i32.add local.set $key
      block $found
        loop $scan
          local.get $node i32.const 3 i32.shl i32.load offset=68
          local.get $key i32.eq br_if $found
          local.get $node i32.const 3 i32.shl i32.load offset=64 local.tee $node br_if $scan
        end
      end
      local.get $sum local.get $node i32.add local.set $sum
      local.get $count i32.const 63 i32.and i32.eqz
      if
        i32.const 72 i32.const 3 i32.store
        i32.const 84 i32.const 1 i32.store
        i32.const 80 i32.const 4 i32.store
        i32.const 88 i32.const 2 i32.store
      end
      local.get $count i32.const 1 i32.sub local.tee $count br_if $outer
    end
    local.get $sum))

(invoke "reset")
;; Keys 1..16 repeated 16 times. Only even keys match.
(assert_return (invoke "lookup" (i32.const 1) (i32.const 256) (i32.const 1) (i32.const 15)) (i32.const 576))
;; A full miss followed by a hit at the aliased root. The shift wraps in i32.
(assert_return (invoke "lookup" (i32.const 0x20000001) (i32.const 66) (i32.const 1) (i32.const 1)) (i32.const 0x20000021))
;; Alternate 32 misses (last address 64) and 32 head hits (address 8).
(assert_return (invoke "address" (i32.const 1) (i32.const 64) (i32.const 1) (i32.const 1)) (i32.const 2304))
;; Trap order matters. A hit at the last slot must not read the bad successor.
(invoke "put" (i32.const 128) (i32.const 8192))
(assert_return (invoke "lookup" (i32.const 1) (i32.const 64) (i32.const 16) (i32.const 0)) (i32.const 512))
(assert_trap (invoke "lookup" (i32.const 1) (i32.const 64) (i32.const 2) (i32.const 1)) "out of bounds memory access")
(invoke "reset")

;; At count 64, a write after the query leaves 63 iterations. Previously
;; absent odd key 1 now hits slot 2 in each of those remaining queries.
(assert_return (invoke "change" (i32.const 1) (i32.const 96) (i32.const 1) (i32.const 0)) (i32.const 126))
(invoke "reset")
(assert_return (invoke "reuse" (i32.const 1) (i32.const 96) (i32.const 1) (i32.const 0)) (i32.const 126))
(assert_return (invoke "lookup" (i32.const 1) (i32.const 32) (i32.const 4) (i32.const 0)) (i32.const 0))

;; Duplicated key 4. Sixteen hits at slot 2 before the change and 32 hits
;; at slot 3 afterwards. Key membership survives but first-match order changes.
(invoke "reset")
(invoke "put" (i32.const 92) (i32.const 4))
(assert_return (invoke "reorder" (i32.const 1) (i32.const 96) (i32.const 3) (i32.const 1)) (i32.const 128))
(assert_return (invoke "lookup" (i32.const 1) (i32.const 32) (i32.const 4) (i32.const 0)) (i32.const 96))
