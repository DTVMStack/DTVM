;; A tagged chain at 64 + (slot << 4), with the root in metadata at 72.
;; 1 -> 2 -> 3 has even keys. Slot 4 is a separate singleton with key 1.
(module
  (memory 1)
  (func (export "reset")
    i32.const 8 i32.const 0 i32.store
    i32.const 72 i32.const 1 i32.store
    i32.const 76 i32.const 1 i32.store
    i32.const 80 i32.const 2 i32.store
    i32.const 84 i32.const 2 i32.store
    i32.const 96 i32.const 3 i32.store
    i32.const 100 i32.const 4 i32.store
    i32.const 112 i32.const 0 i32.store
    i32.const 116 i32.const 6 i32.store
    i32.const 128 i32.const 0 i32.store
    i32.const 132 i32.const 1 i32.store)
  (func (export "get") (param i32) (result i32)
    local.get 0 i32.load)

  (func (export "scan") (param $count i32) (param $addr i32)
      (param $value i32) (param $mask i32) (result i32)
    (local $node i32) (local $key i32) (local $sum i32)
    loop $outer
      i32.const 72 i32.load local.set $node
      local.get $count local.get $mask i32.and i32.const 1 i32.add local.set $key
      block $found
        loop $scan
          local.get $node i32.const 4 i32.shl i32.load offset=68
          local.get $key i32.eq br_if $found
          local.get $node i32.const 4 i32.shl i32.load offset=64 local.tee $node br_if $scan
        end
      end
      local.get $sum local.get $node i32.add local.set $sum
      local.get $count i32.const 64 i32.eq if
        ;; An update executes exactly once, even when the final store
        ;; invalidates the witness or traps.
        i32.const 8 i32.const 8 i32.load i32.const 1 i32.add i32.store
        local.get $addr local.get $value i32.store offset=64
      end
      local.get $count i32.const 1 i32.sub local.tee $count br_if $outer
    end
    local.get $sum)

  ;; Both stores are field-disjoint. They can still change the next query.
  (func (export "output") (param $count i32) (param $root i32) (param $query i32) (result i32)
    (local $node i32) (local $key i32) (local $sum i32) (local $slot i32)
    loop $outer
      i32.const 72 i32.load local.set $node
      i32.const 76 i32.load local.set $key
      block $found
        loop $scan
          local.get $node i32.const 4 i32.shl i32.load offset=68
          local.get $key i32.eq br_if $found
          local.get $node i32.const 4 i32.shl i32.load offset=64 local.tee $node br_if $scan
        end
      end
      local.get $sum local.get $node i32.add local.set $sum
      local.get $count i32.const 3 i32.and i32.const 4 i32.shl local.tee $slot
      local.get $root i32.store offset=72
      local.get $slot local.get $query i32.store offset=76
      local.get $count i32.const 1 i32.sub local.tee $count br_if $outer
    end
    local.get $sum)

  ;; The second output can overlap a link or key.
  (func (export "overlap") (param $count i32) (param $addr i32) (param $value i32) (result i32)
    (local $node i32) (local $key i32) (local $sum i32) (local $slot i32)
    loop $outer
      i32.const 72 i32.load local.set $node
      i32.const 76 i32.load local.set $key
      block $found
        loop $scan
          local.get $node i32.const 4 i32.shl i32.load offset=68
          local.get $key i32.eq br_if $found
          local.get $node i32.const 4 i32.shl i32.load offset=64 local.tee $node br_if $scan
        end
      end
      local.get $sum local.get $node i32.add local.set $sum
      i32.const 88 local.get $count i32.store
      local.get $addr local.get $value i32.store offset=64
      local.get $count i32.const 1 i32.sub local.tee $count br_if $outer
    end
    local.get $sum)

  ;; The second output traps only on the last iteration.
  (func (export "fault") (param $count i32) (result i32)
    (local $node i32) (local $key i32) (local $sum i32) (local $slot i32)
    loop $outer
      i32.const 72 i32.load local.set $node
      i32.const 76 i32.load local.set $key
      block $found
        loop $scan
          local.get $node i32.const 4 i32.shl i32.load offset=68
          local.get $key i32.eq br_if $found
          local.get $node i32.const 4 i32.shl i32.load offset=64 local.tee $node br_if $scan
        end
      end
      local.get $sum local.get $node i32.add local.set $sum
      i32.const 4096 local.get $count i32.sub i32.const 4 i32.shl local.tee $slot
      local.get $count i32.store offset=8
      local.get $slot local.get $count i32.store offset=28
      local.get $count i32.const 1 i32.sub local.tee $count br_if $outer
    end
    local.get $sum))

(invoke "reset")
;; Store to slot 2 metadata. No key equals 1.
(assert_return (invoke "scan" (i32.const 128) (i32.const 40) (i32.const 7) (i32.const 0)) (i32.const 0))
(assert_return (invoke "get" (i32.const 104)) (i32.const 7))
(assert_return (invoke "get" (i32.const 8)) (i32.const 1))

(invoke "reset")
;; The first 65 queries miss. Replacing slot 2's key makes 63 hits.
(assert_return (invoke "scan" (i32.const 128) (i32.const 36) (i32.const 1) (i32.const 0)) (i32.const 126))
(assert_return (invoke "get" (i32.const 8)) (i32.const 1))

(invoke "reset")
;; Unaligned metadata straddles slot 2's link and redirects it to 4.
(assert_return (invoke "scan" (i32.const 128) (i32.const 29) (i32.const 0x04000000) (i32.const 0)) (i32.const 252))
(assert_return (invoke "get" (i32.const 96)) (i32.const 4))

(invoke "reset")
;; Even a field-disjoint write can select a new logical root.
(assert_return (invoke "scan" (i32.const 128) (i32.const 8) (i32.const 4) (i32.const 0)) (i32.const 252))

(invoke "reset")
;; The shifted cursor wraps to slot 4. Return the full logical index.
(assert_return (invoke "scan" (i32.const 128) (i32.const 32) (i32.const 0x10000004) (i32.const 0)) (i32.const 0xf00000fc))

(invoke "reset")
;; Reuse must stop before a previously undemanded invalid successor.
(assert_trap (invoke "scan" (i32.const 128) (i32.const 32) (i32.const 4096) (i32.const 0)) "out of bounds memory access")
(assert_return (invoke "get" (i32.const 8)) (i32.const 1))
(assert_return (invoke "get" (i32.const 96)) (i32.const 4096))

(invoke "reset")
;; A memarg offset does not wrap. Preserve the earlier store on trap.
(assert_trap (invoke "scan" (i32.const 128) (i32.const -56) (i32.const 99) (i32.const 0)) "out of bounds memory access")
(assert_return (invoke "get" (i32.const 8)) (i32.const 1))

;; Counts 127..124 all miss, then slot zero changes the root or key.
(invoke "reset")
(assert_return (invoke "output" (i32.const 127) (i32.const 4) (i32.const 1)) (i32.const 492))
(assert_return (invoke "get" (i32.const 120)) (i32.const 4))
(invoke "reset")
(assert_return (invoke "output" (i32.const 127) (i32.const 1) (i32.const 4)) (i32.const 246))
(assert_return (invoke "get" (i32.const 92)) (i32.const 4))

;; A later output aliasing the chain prevents unconditional retention.
(invoke "reset")
(assert_return (invoke "overlap" (i32.const 128) (i32.const 36) (i32.const 1)) (i32.const 254))
(invoke "reset")
(assert_return (invoke "overlap" (i32.const 128) (i32.const 29) (i32.const 0x04000000)) (i32.const 508))

;; The first store in the faulting iteration and both earlier outputs
;; must be visible after the trap.
(invoke "reset")
(assert_trap (invoke "fault" (i32.const 128)) "out of bounds memory access")
(assert_return (invoke "get" (i32.const 65528)) (i32.const 1))
(assert_return (invoke "get" (i32.const 65532)) (i32.const 2))
(assert_return (invoke "get" (i32.const 65512)) (i32.const 2))
