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

  ;; Doubly linked records at 64 + (slot << 4). The fields are next,
  ;; key and previous. Slot zero records the tail in its previous field.
  (func (export "init_lru")
    (local $slot i32) (local $addr i32)
    i32.const 1 local.set $slot
    loop $init
      local.get $slot i32.const 4 i32.shl local.tee $addr
      local.get $slot i32.const 1 i32.add i32.store offset=64
      local.get $addr local.get $slot i32.const 1 i32.shl i32.store offset=68
      local.get $addr local.get $slot i32.const 1 i32.sub i32.store offset=72
      local.get $slot i32.const 1 i32.add local.tee $slot i32.const 16 i32.le_u
      br_if $init
    end
    i32.const 320 i32.const 0 i32.store
    i32.const 72 i32.const 16 i32.store)

  (func (export "get") (param i32) (result i32)
    local.get 0 i32.load)

  ;; Move the first matching node to the front on a non-head hit.
  (func (export "touch") (param $head i32) (param $count i32)
      (param $base i32) (param $mask i32) (result i32)
    (local $node i32) (local $key i32) (local $sum i32) (local $prev i32) (local $next i32)
    loop $outer
      local.get $head local.set $node
      local.get $count local.get $mask i32.and local.get $base i32.add local.set $key
      block $found
        loop $scan
          local.get $node i32.const 4 i32.shl i32.load offset=68
          local.get $key i32.eq br_if $found
          local.get $node i32.const 4 i32.shl i32.load offset=64 local.tee $node br_if $scan
        end
      end
      local.get $sum local.get $node i32.add local.set $sum
      local.get $node local.get $head i32.ne local.get $node i32.eqz i32.eqz i32.and if
        local.get $node i32.const 4 i32.shl i32.load offset=72 local.set $prev
        local.get $node i32.const 4 i32.shl i32.load offset=64 local.set $next
        local.get $prev i32.const 4 i32.shl local.get $next i32.store offset=64
        local.get $next i32.const 4 i32.shl local.get $prev i32.store offset=72
        local.get $head i32.const 4 i32.shl local.get $node i32.store offset=72
        local.get $node i32.const 4 i32.shl local.get $head i32.store offset=64
        local.get $node i32.const 4 i32.shl i32.const 0 i32.store offset=72
        local.get $node local.set $head
      end
      local.get $count i32.const 1 i32.sub local.tee $count br_if $outer
    end
    local.get $sum)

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

  ;; Update the timestamp of every hit without modifying links or keys.
  (func (export "stamp") (param $head i32) (param $count i32)
      (param $base i32) (param $mask i32) (result i32)
    (local $node i32) (local $key i32) (local $sum i32)
    loop $outer
      local.get $head local.set $node
      local.get $count local.get $mask i32.and local.get $base i32.add local.set $key
      block $found
        loop $scan
          local.get $node i32.const 4 i32.shl i32.load offset=68
          local.get $key i32.eq br_if $found
          local.get $node i32.const 4 i32.shl i32.load offset=64 local.tee $node br_if $scan
        end
      end
      local.get $sum local.get $node i32.add local.set $sum
      local.get $node if
        local.get $node i32.const 4 i32.shl local.get $count i32.store offset=72
      end
      local.get $count i32.const 1 i32.sub local.tee $count br_if $outer
    end
    local.get $sum i32.const 104 i32.load i32.add)

  ;; Root indices at offsets 0 and 64 select different chains.
  (func (export "buckets") (param $count i32)
      (param $base i32) (param $mask i32) (result i32)
    (local $node i32) (local $key i32) (local $sum i32)
    loop $outer
      local.get $count i32.const 64 i32.and i32.load local.set $node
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

  ;; Visit four roots in descending table order, four requests at a time.
  (func (export "rotate") (param $count i32)
      (param $base i32) (param $mask i32) (result i32)
    (local $node i32) (local $key i32) (local $sum i32)
    loop $outer
      local.get $count i32.const 12 i32.and i32.load local.set $node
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

  ;; Alternate roots at 0 and 4 on every lookup. Only the last query
  ;; uses the root at 8. The first few queries can prime both chains.
  (func (export "alternate") (param $count i32) (result i32)
    (local $node i32) (local $key i32) (local $sum i32)
    loop $outer
      local.get $count i32.const 1 i32.and
      local.get $count i32.const 1 i32.eq i32.add
      i32.const 2 i32.shl i32.load local.set $node
      local.get $count i32.const 256 i32.and i32.const 12 i32.add local.set $key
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

  ;; Change a key in the inactive bucket just before switching back.
  (func (export "rewrite") (param $count i32)
      (param $base i32) (param $mask i32) (result i32)
    (local $node i32) (local $key i32) (local $sum i32)
    loop $outer
      local.get $count i32.const 64 i32.and i32.load local.set $node
      local.get $count local.get $mask i32.and local.get $base i32.add local.set $key
      block $found
        loop $scan
          local.get $node i32.const 4 i32.shl i32.load offset=68
          local.get $key i32.eq br_if $found
          local.get $node i32.const 4 i32.shl i32.load offset=64 local.tee $node br_if $scan
        end
      end
      local.get $sum local.get $node i32.add local.set $sum
      local.get $count i32.const 127 i32.and i32.const 64 i32.eq
      if
        i32.const 104 local.get $count i32.store
        i32.const 103 i32.const 1 i32.store
      end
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

;; Split after slot 4. The first 33 queries miss on the even-key chain.
;; The next 63 queries must see the first matching duplicate in bucket 0.
(invoke "reset")
(invoke "put" (i32.const 96) (i32.const 0))
(invoke "put" (i32.const 64) (i32.const 1))
(invoke "put" (i32.const 0) (i32.const 5))
(invoke "put" (i32.const 116) (i32.const 1))
(invoke "put" (i32.const 124) (i32.const 1))
(assert_return (invoke "buckets" (i32.const 96) (i32.const 1) (i32.const 0)) (i32.const 378))

;; Switching roots must neither hide an invalid successor nor read it early.
(invoke "put" (i32.const 104) (i32.const 8192))
(assert_trap (invoke "buckets" (i32.const 96) (i32.const 1) (i32.const 0)) "out of bounds memory access")
(invoke "put" (i32.const 108) (i32.const 1))
(assert_return (invoke "buckets" (i32.const 96) (i32.const 1) (i32.const 0)) (i32.const 315))

;; Reinterpret pairs of slots as a single 16-byte record. Visit roots
;; 1, 3, 1. Byte 104 is disjoint, but byte 103 overlaps the high byte
;; of key 8 at slot 2. The write in the other bucket must invalidate
;; the first miss proof and expose slot 2 on the final 63 queries.
(invoke "reset")
(invoke "put" (i32.const 80) (i32.const 2))
(invoke "put" (i32.const 96) (i32.const 0))
(invoke "put" (i32.const 112) (i32.const 4))
(invoke "put" (i32.const 0) (i32.const 1))
(invoke "put" (i32.const 64) (i32.const 3))
(assert_return (invoke "rewrite" (i32.const 160) (i32.const 0x01000008) (i32.const 0)) (i32.const 126))

;; The same overlapping write must also expire a retained, unchanged root.
(invoke "put" (i32.const 100) (i32.const 8))
(invoke "put" (i32.const 64) (i32.const 1))
(assert_return (invoke "rewrite" (i32.const 96) (i32.const 0x01000008) (i32.const 0)) (i32.const 126))

;; With two 16-byte records, 48 hits at slot 2 give a sum of 96.
;; The last hit writes timestamp 1 to offset 104.
(invoke "put" (i32.const 100) (i32.const 8))
(invoke "put" (i32.const 104) (i32.const 0))
(assert_return (invoke "stamp" (i32.const 1) (i32.const 96) (i32.const 7) (i32.const 1)) (i32.const 97))

;; Alternating runs of one- and two-node buckets. Bucket 0 is searched
;; 64 + 63 times and always matches slot 6. The other bucket misses.
(invoke "reset")
(invoke "put" (i32.const 0) (i32.const 5))
(invoke "put" (i32.const 64) (i32.const 1))
(invoke "put" (i32.const 72) (i32.const 0))
(invoke "put" (i32.const 112) (i32.const 0))
(invoke "put" (i32.const 116) (i32.const 1))
(assert_return (invoke "buckets" (i32.const 192) (i32.const 1) (i32.const 0)) (i32.const 762))

;; The first 64 requests hit slot 1 without reading its invalid link.
;; The next 63 start at 2. Test a singleton miss, a match after several
;; links, an earlier duplicate, then a newly demanded invalid suffix.
(invoke "reset")
(invoke "put" (i32.const 64) (i32.const 1))
(invoke "put" (i32.const 0) (i32.const 2))
(invoke "put" (i32.const 72) (i32.const 8192))
(invoke "put" (i32.const 80) (i32.const 0))
(assert_return (invoke "buckets" (i32.const 127) (i32.const 2) (i32.const 0)) (i32.const 64))
(invoke "put" (i32.const 80) (i32.const 3))
(invoke "put" (i32.const 132) (i32.const 2))
(invoke "put" (i32.const 128) (i32.const 8192))
(assert_return (invoke "buckets" (i32.const 127) (i32.const 2) (i32.const 0)) (i32.const 568))
(invoke "put" (i32.const 100) (i32.const 2))
(assert_return (invoke "buckets" (i32.const 127) (i32.const 2) (i32.const 0)) (i32.const 316))
(invoke "put" (i32.const 100) (i32.const 8))
(invoke "put" (i32.const 132) (i32.const 16))
(assert_trap (invoke "buckets" (i32.const 127) (i32.const 2) (i32.const 0)) "out of bounds memory access")

;; Switch after 64 queries from slots 1..2 to slots 3..8. Keys 2 and 4
;; share no bit that can reject 6. A run of full misses saves no work.
;; Key 6 then hits the last slot on all 63 remaining queries.
(invoke "reset")
(invoke "put" (i32.const 64) (i32.const 1))
(invoke "put" (i32.const 0) (i32.const 3))
(invoke "put" (i32.const 80) (i32.const 0))
(invoke "put" (i32.const 92) (i32.const 16))
(invoke "put" (i32.const 132) (i32.const 6))
(assert_return (invoke "buckets" (i32.const 127) (i32.const 6) (i32.const 0)) (i32.const 504))
;; Alternate rejects of 5 with scans for 6. Only the long bucket hits,
;; 32 times per visit. Exercise both directions of the root switch.
(assert_return (invoke "buckets" (i32.const 127) (i32.const 5) (i32.const 1)) (i32.const 256))
(assert_return (invoke "buckets" (i32.const 191) (i32.const 5) (i32.const 1)) (i32.const 512))
;; An invalid suffix is unread on tail hits. The old bucket's rejection
;; of 5 must not hide the trap on the second query in the new bucket.
(invoke "put" (i32.const 128) (i32.const 8192))
(assert_return (invoke "buckets" (i32.const 127) (i32.const 6) (i32.const 0)) (i32.const 504))
(assert_trap (invoke "buckets" (i32.const 127) (i32.const 5) (i32.const 1)) "out of bounds memory access")

;; The same repeated key has different first matches from the two roots.
;; Slot 6 is reached after five advances, then the next root starts at 7.
;; Test both hit-only queries and runs preceded by a complete miss on 44.
(invoke "reset")
(invoke "put" (i32.const 64) (i32.const 1))
(invoke "put" (i32.const 0) (i32.const 7))
(invoke "put" (i32.const 124) (i32.const 12))
(assert_return (invoke "buckets" (i32.const 127) (i32.const 12) (i32.const 0)) (i32.const 825))
(assert_return (invoke "buckets" (i32.const 127) (i32.const 12) (i32.const 32)) (i32.const 409))
;; A newly demanded different key must visit the previously unseen link.
(invoke "put" (i32.const 112) (i32.const 8192))
(assert_return (invoke "buckets" (i32.const 127) (i32.const 12) (i32.const 0)) (i32.const 825))
(assert_trap (invoke "buckets" (i32.const 127) (i32.const -20) (i32.const 32)) "out of bounds memory access")

;; Extend the chain to 11 slots. The first cold hit eligible for reuse
;; is slot 10. Slot 11 has the same key, and is its own bucket head.
(invoke "reset")
(invoke "put" (i32.const 64) (i32.const 1))
(invoke "put" (i32.const 0) (i32.const 11))
(invoke "put" (i32.const 128) (i32.const 9))
(invoke "put" (i32.const 136) (i32.const 10))
(invoke "put" (i32.const 140) (i32.const 18))
(invoke "put" (i32.const 144) (i32.const 11))
(invoke "put" (i32.const 148) (i32.const 20))
(invoke "put" (i32.const 152) (i32.const 0))
(invoke "put" (i32.const 156) (i32.const 20))
(assert_return (invoke "buckets" (i32.const 127) (i32.const 20) (i32.const 0)) (i32.const 1333))
(invoke "put" (i32.const 144) (i32.const 8192))
(assert_return (invoke "buckets" (i32.const 127) (i32.const 20) (i32.const 0)) (i32.const 1333))
(assert_trap (invoke "buckets" (i32.const 127) (i32.const -12) (i32.const 32)) "out of bounds memory access")

;; A (1..8), B (9..14) and C (7..8) have different first matches
;; for 12. Only A contains 10 and only B contains 11. Every complete
;; group starts with a miss on 13 before the three other queries.
(invoke "reset")
(invoke "put" (i32.const 124) (i32.const 12))
(invoke "put" (i32.const 136) (i32.const 10))
(invoke "put" (i32.const 140) (i32.const 18))
(invoke "put" (i32.const 144) (i32.const 11))
(invoke "put" (i32.const 148) (i32.const 20))
(invoke "put" (i32.const 152) (i32.const 12))
(invoke "put" (i32.const 156) (i32.const 22))
(invoke "put" (i32.const 160) (i32.const 13))
(invoke "put" (i32.const 164) (i32.const 24))
(invoke "put" (i32.const 168) (i32.const 14))
(invoke "put" (i32.const 172) (i32.const 11))
(invoke "put" (i32.const 176) (i32.const 0))
(invoke "put" (i32.const 180) (i32.const 12))
(invoke "put" (i32.const 12) (i32.const 1))
(invoke "put" (i32.const 8) (i32.const 9))
(invoke "put" (i32.const 4) (i32.const 7))
(invoke "put" (i32.const 0) (i32.const 9))
;; A, B, C, B contribute 11 + 27 + 7 + 27 per cycle.
(assert_return (invoke "rotate" (i32.const 63) (i32.const 10) (i32.const 3)) (i32.const 288))
(assert_return (invoke "rotate" (i32.const 127) (i32.const 10) (i32.const 3)) (i32.const 576))

;; Extend both chains with a common suffix. A and B now have 11 and
;; 9 nodes. Two rejected queries on either may displace a retained
;; proof. A root switch alone must not transfer any first match.
(invoke "put" (i32.const 128) (i32.const 16))
(invoke "put" (i32.const 176) (i32.const 16))
(invoke "put" (i32.const 192) (i32.const 17))
(invoke "put" (i32.const 196) (i32.const 26))
(invoke "put" (i32.const 200) (i32.const 18))
(invoke "put" (i32.const 204) (i32.const 28))
(invoke "put" (i32.const 208) (i32.const 0))
(invoke "put" (i32.const 212) (i32.const 30))
(assert_return (invoke "rotate" (i32.const 127) (i32.const 10) (i32.const 3)) (i32.const 576))
(assert_return (invoke "rotate" (i32.const 127) (i32.const 31) (i32.const 0)) (i32.const 0))
(assert_return (invoke "rotate" (i32.const 127) (i32.const 30) (i32.const 1)) (i32.const 1134))

;; Alternate A and B. Each pair of misses on 13 admits the new root.
;; A can reject 11 by parity, but B must return slot 13 on 15 queries.
(invoke "put" (i32.const 4) (i32.const 1))
(assert_return (invoke "rotate" (i32.const 63) (i32.const 11) (i32.const 2)) (i32.const 195))

;; Each group visits A and B four times each. The first 12 is in
;; slot 6 or 14, while 13 and 44 are absent from both chains.
;; Alternate hits with terminal misses, then switch in 32-query
;; bursts. Dropping the last B hit subtracts 14 from the total.
(assert_return (invoke "rotate" (i32.const 255) (i32.const 12) (i32.const 1)) (i32.const 1266))
(assert_return (invoke "rotate" (i32.const 511) (i32.const 12) (i32.const 1)) (i32.const 2546))
(assert_return (invoke "rotate" (i32.const 511) (i32.const 12) (i32.const 32)) (i32.const 2546))
(assert_return (invoke "rotate" (i32.const 512) (i32.const 12) (i32.const 32)) (i32.const 2560))
;; Alternate runs of 64 or 128 misses and repeated deep hits. Count
;; down through 1, so the last group lacks the B hit at count zero.
;; A and B have distinct first matches for 12 but share slot 18 for 30.
(assert_return (invoke "rotate" (i32.const 511) (i32.const 12) (i32.const 64)) (i32.const 2546))
(assert_return (invoke "rotate" (i32.const 511) (i32.const 12) (i32.const 128)) (i32.const 2546))
(assert_return (invoke "rotate" (i32.const 511) (i32.const 30) (i32.const 64)) (i32.const 4590))
(assert_return (invoke "rotate" (i32.const 511) (i32.const 30) (i32.const 128)) (i32.const 4590))
;; A hit must not follow the invalid link at the shared tail.
;; The next lookup for an absent key must demand it.
(invoke "put" (i32.const 208) (i32.const 8192))
(assert_return (invoke "rotate" (i32.const 512) (i32.const 12) (i32.const 0)) (i32.const 5120))
(assert_trap (invoke "rotate" (i32.const 512) (i32.const 12) (i32.const 1)) "out of bounds memory access")
(invoke "put" (i32.const 208) (i32.const 0))

;; Four misses on 268 observe the long chains. The remaining 255 queries
;; all ask for 12. Alternate deep hits at slots 6 and 14 for 127 pairs,
;; then hit slot zero. Each new root rules out reusing the last match.
(invoke "put" (i32.const 8) (i32.const 0))
(invoke "put" (i32.const 68) (i32.const 12))
(invoke "put" (i32.const 64) (i32.const 8192))
(assert_return (invoke "alternate" (i32.const 259)) (i32.const 2540))
;; Add an earlier duplicate to each chain. The same 127 pairs must
;; now return slots 3 and 10 even after the observation budget runs out.
(invoke "put" (i32.const 92) (i32.const 12))
(invoke "put" (i32.const 148) (i32.const 12))
(assert_return (invoke "alternate" (i32.const 259)) (i32.const 1651))
;; The same final load at slot zero must return its full logical index.
(invoke "put" (i32.const 8) (i32.const 0x20000000))
(assert_return (invoke "alternate" (i32.const 259)) (i32.const 0x20000673))
;; Changing only that key makes the last lookup demand the invalid link.
(invoke "put" (i32.const 68) (i32.const 11))
(assert_trap (invoke "alternate" (i32.const 259)) "out of bounds memory access")
(invoke "put" (i32.const 8) (i32.const 9))
(invoke "put" (i32.const 92) (i32.const 6))
(invoke "put" (i32.const 148) (i32.const 20))

;; Both B heads address slot 9 but have different logical results.
;; There are eight hits on 9 and seven on 0x20000009.
(invoke "put" (i32.const 0) (i32.const 0x20000009))
(assert_return (invoke "rotate" (i32.const 63) (i32.const 18) (i32.const 1)) (i32.const 0xe0000087))

;; The high and low signed maxima can come from different nodes.
;; Probe the extremes on A and B after a miss on the adjacent odd key.
(invoke "put" (i32.const 0) (i32.const 9))
(invoke "put" (i32.const 84) (i32.const 0x80007ffe))
(invoke "put" (i32.const 92) (i32.const 0x7fff8000))
(invoke "put" (i32.const 148) (i32.const 0x7fff8000))
(invoke "put" (i32.const 156) (i32.const 0x80007ffe))
(assert_return (invoke "rotate" (i32.const 63) (i32.const 0x80007ffe) (i32.const 1)) (i32.const 197))
(assert_return (invoke "rotate" (i32.const 63) (i32.const 0x7fff8000) (i32.const 1)) (i32.const 198))
(invoke "put" (i32.const 84) (i32.const 4))
(invoke "put" (i32.const 92) (i32.const 6))
(invoke "put" (i32.const 148) (i32.const 20))
(invoke "put" (i32.const 156) (i32.const 22))

;; The new C head matches 12. A hit must skip its invalid successor,
;; but neither A nor B can prove a miss on 13 for this third root.
(invoke "put" (i32.const 4) (i32.const 15))
(invoke "put" (i32.const 184) (i32.const 8192))
(invoke "put" (i32.const 188) (i32.const 12))
(assert_return (invoke "rotate" (i32.const 63) (i32.const 12) (i32.const 0)) (i32.const 770))
(assert_trap (invoke "rotate" (i32.const 63) (i32.const 10) (i32.const 3)) "out of bounds memory access")

;; A zero logical root still performs a first load at slot zero.
;; Its invalid successor must not be hidden by an empty witness tag.
(invoke "put" (i32.const 8) (i32.const 0))
(invoke "put" (i32.const 64) (i32.const 8192))
(invoke "put" (i32.const 68) (i32.const 12))
(assert_trap (invoke "rotate" (i32.const 63) (i32.const 10) (i32.const 3)) "out of bounds memory access")

;; The first 128 queries hit the head and exhaust observation. The
;; remaining 127 hit slot 6 before its invalid link. Changing the key
;; in that slot makes the very same link observable after expiration.
(invoke "reset")
(invoke "put" (i32.const 12) (i32.const 1))
(invoke "put" (i32.const 8) (i32.const 1))
(invoke "put" (i32.const 4) (i32.const 1))
(invoke "put" (i32.const 0) (i32.const 1))
(invoke "put" (i32.const 76) (i32.const 140))
(invoke "put" (i32.const 112) (i32.const 8192))
(assert_return (invoke "rotate" (i32.const 255) (i32.const 12) (i32.const 128)) (i32.const 890))
(invoke "put" (i32.const 116) (i32.const 42))
(assert_trap (invoke "rotate" (i32.const 255) (i32.const 12) (i32.const 128)) "out of bounds memory access")

;; Before and after observation expires, alternate second-node hits
;; on key 12 at logical slots 0x20000002 and 5. Both links are invalid.
;; Only the last request starts at 7 and can demand the link at 8.
(invoke "reset")
(invoke "put" (i32.const 0) (i32.const 1))
(invoke "put" (i32.const 4) (i32.const 4))
(invoke "put" (i32.const 8) (i32.const 7))
(invoke "put" (i32.const 72) (i32.const 0x20000002))
(invoke "put" (i32.const 84) (i32.const 12))
(invoke "put" (i32.const 80) (i32.const 8192))
(invoke "put" (i32.const 108) (i32.const 12))
(invoke "put" (i32.const 104) (i32.const 8192))
(invoke "put" (i32.const 128) (i32.const 8192))
(invoke "put" (i32.const 132) (i32.const 12))
(assert_return (invoke "alternate" (i32.const 32)) (i32.const 115))
(assert_return (invoke "alternate" (i32.const 65)) (i32.const 232))
(assert_return (invoke "alternate" (i32.const 255)) (i32.const 0xe0000381))
;; A null link terminates the last miss before the bad link at slot zero.
(invoke "put" (i32.const 64) (i32.const 8192))
(invoke "put" (i32.const 68) (i32.const 11))
(invoke "put" (i32.const 132) (i32.const 16))
(invoke "put" (i32.const 128) (i32.const 0))
(assert_return (invoke "alternate" (i32.const 255)) (i32.const 0xe0000379))
(invoke "put" (i32.const 128) (i32.const 8192))
(assert_trap (invoke "alternate" (i32.const 255)) "out of bounds memory access")

;; A first miss on 13 must include the second key in both the common
;; bits and the signed maxima. The 31 even requests must still hit 12.
(invoke "put" (i32.const 80) (i32.const 0))
(assert_return (invoke "buckets" (i32.const 63) (i32.const 12) (i32.const 1)) (i32.const 0xe000003e))

;; Both roots first reach 12 at slot 11. Between deep phases, 256
;; requests hit slot 2 on the first or second probe. Its successor
;; must still be taken in the deep phases. Only request 1 uses root 0.
(invoke "reset")
(invoke "put" (i32.const 0) (i32.const 1))
(invoke "put" (i32.const 4) (i32.const 2))
(invoke "put" (i32.const 8) (i32.const 0x20000000))
(invoke "put" (i32.const 64) (i32.const 8192))
(invoke "put" (i32.const 68) (i32.const 12))
(invoke "put" (i32.const 84) (i32.const 268))
(invoke "put" (i32.const 116) (i32.const 13))
(invoke "put" (i32.const 128) (i32.const 9))
(invoke "put" (i32.const 136) (i32.const 10))
(invoke "put" (i32.const 140) (i32.const 18))
(invoke "put" (i32.const 144) (i32.const 11))
(invoke "put" (i32.const 148) (i32.const 20))
(invoke "put" (i32.const 152) (i32.const 8192))
(invoke "put" (i32.const 156) (i32.const 12))
;; 510 * 11 + 256 * 2 + the full wrapped logical cursor.
(assert_return (invoke "alternate" (i32.const 767)) (i32.const 536877034))
(invoke "put" (i32.const 68) (i32.const 11))
(assert_trap (invoke "alternate" (i32.const 767)) "out of bounds memory access")

;; Keep the deep phases. In the middle, root 1 reaches the wrapped
;; slot 3 on its third probe, root 12 on its fourth. Only the latter
;; reuse skips a link. Slot 4 has a duplicate key and must never win.
(invoke "put" (i32.const 68) (i32.const 12))
(invoke "put" (i32.const 4) (i32.const 12))
(invoke "put" (i32.const 160) (i32.const 1))
(invoke "put" (i32.const 164) (i32.const 24))
(invoke "put" (i32.const 80) (i32.const 0x20000003))
(invoke "put" (i32.const 84) (i32.const 4))
(invoke "put" (i32.const 92) (i32.const 268))
(invoke "put" (i32.const 100) (i32.const 268))
;; 510 * 11 + 256 * 0x20000003 + 0x20000000, modulo 2^32.
(assert_return (invoke "alternate" (i32.const 767)) (i32.const 536877290))
;; With a constant query, neither depth may demand slot 3's bad link.
(invoke "put" (i32.const 64) (i32.const 12))
(invoke "put" (i32.const 88) (i32.const 8192))
(assert_return (invoke "buckets" (i32.const 513) (i32.const 268) (i32.const 0)) (i32.const 536872451))
(invoke "put" (i32.const 92) (i32.const 6))
(assert_trap (invoke "buckets" (i32.const 513) (i32.const 268) (i32.const 0)) "out of bounds memory access")

;; Eight rounds of hits at 16, 15, ..., 9 interleaved with odd misses.
;; Final order 9..16, 1..8. Check both directions and the new tail.
(invoke "init_lru")
(assert_return (invoke "touch" (i32.const 1) (i32.const 128) (i32.const 17) (i32.const 15)) (i32.const 800))
(assert_return (invoke "get" (i32.const 216)) (i32.const 0))
(assert_return (invoke "get" (i32.const 320)) (i32.const 1))
(assert_return (invoke "get" (i32.const 88)) (i32.const 16))
(assert_return (invoke "get" (i32.const 72)) (i32.const 8))

;; Duplicate key 32 at slots 15 and 16. Always move 15, never 16.
(invoke "init_lru")
(invoke "put" (i32.const 308) (i32.const 32))
(assert_return (invoke "touch" (i32.const 1) (i32.const 128) (i32.const 17) (i32.const 15)) (i32.const 672))
(assert_return (invoke "get" (i32.const 72)) (i32.const 16))

;; A stale previous pointer at slot 16 changes reachability. The first
;; update detaches slots 9..15, leaving only eight hits at slot 16.
(invoke "init_lru")
(invoke "put" (i32.const 328) (i32.const 8))
(assert_return (invoke "touch" (i32.const 1) (i32.const 128) (i32.const 17) (i32.const 15)) (i32.const 128))
(assert_return (invoke "get" (i32.const 192)) (i32.const 0))

;; The predecessor aliases slot 15 after the wrapping shift. Preserve its
;; full logical index in the tail field when moving slot 16 to the front.
(invoke "init_lru")
(invoke "put" (i32.const 328) (i32.const 0x1000000f))
(assert_return (invoke "touch" (i32.const 1) (i32.const 64) (i32.const 31) (i32.const 1)) (i32.const 512))
(assert_return (invoke "get" (i32.const 72)) (i32.const 0x1000000f))

;; The predecessor field is invalid, but the first full miss does not
;; dereference it. Only a later non-head hit can trap on the guest store.
(invoke "init_lru")
(invoke "put" (i32.const 328) (i32.const 4096))
(assert_return (invoke "touch" (i32.const 1) (i32.const 128) (i32.const 31) (i32.const 0)) (i32.const 0))
(assert_trap (invoke "touch" (i32.const 1) (i32.const 128) (i32.const 31) (i32.const 1)) "out of bounds memory access")
