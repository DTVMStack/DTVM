;; At stride 32 the link is at 64 + (index << 5) and the key at +4.
;; Chain 1 -> 2 -> 3 has even keys. Node 4 is a singleton with key 1.
(module
  (memory 1)
  (func (export "reset")
    i32.const 80 i32.const 1 i32.store
    i32.const 96 i32.const 2 i32.store
    i32.const 100 i32.const 2 i32.store
    i32.const 128 i32.const 3 i32.store
    i32.const 132 i32.const 4 i32.store
    i32.const 160 i32.const 0 i32.store
    i32.const 164 i32.const 6 i32.store
    i32.const 192 i32.const 0 i32.store
    i32.const 196 i32.const 1 i32.store)
  (func (export "get") (param i32) (result i32)
    local.get 0 i32.load)
  ;; Alternate 1/4, then 7/10. A write from a different root may
  ;; change the head or tail of the retained chain.
  (data (i32.const 512)
    "\01\00\00\00\04\00\00\00\01\00\00\00\04\00\00\00"
    "\01\00\00\00\04\00\00\00\01\00\00\00\04\00\00\00"
    "\07\00\00\00\0a\00\00\00\07\00\00\00\0a\00\00\00"
    "\07\00\00\00\0a\00\00\00\07\00\00\00\0a\00\00\00")
  (func (export "setup")
    (local $i i32)
    i32.const 12 local.set $i
    loop $init
      local.get $i i32.const 5 i32.shl
      local.get $i i32.const 1 i32.add i32.const 0
      local.get $i i32.const 3 i32.rem_u select i32.store offset=64
      local.get $i i32.const 5 i32.shl
      local.get $i i32.const 1 i32.shl i32.store offset=68
      local.get $i i32.const 1 i32.sub local.tee $i br_if $init
    end
    i32.const 480 i32.const 0 i32.store
    i32.const 484 i32.const 1 i32.store)
  (func (export "pairs") (param $count i32) (param $at i32)
      (param $value i32) (param $key i32) (result i32)
    (local $node i32) (local $addr i32) (local $sum i32)
    loop $queries
      local.get $count i32.const 15 i32.and i32.const 2 i32.shl
      i32.load offset=512 local.set $node
      block $found
        loop $scan
          local.get $node i32.const 5 i32.shl local.tee $addr i32.load offset=68
          local.get $key i32.eq br_if $found
          local.get $addr i32.load offset=64 local.tee $node br_if $scan
        end
      end
      local.get $sum local.get $node i32.add local.set $sum
      local.get $count i32.const 7 i32.and i32.const 3 i32.eq if
        local.get $at local.get $value i32.store offset=64
      end
      local.get $count i32.const 1 i32.sub local.tee $count br_if $queries
    end
    local.get $sum)
  ;; Write the queried key at the head, then replace its successor
  ;; during a run of shallow hits. Change the query for the final 32
  ;; iterations so the first full miss also performs a store.
  (func (export "resume") (param $head i32) (param $count i32)
      (param $slot i32) (param $value i32) (result i32)
    (local $node i32) (local $addr i32) (local $key i32) (local $sum i32)
    loop $outer
      local.get $head local.set $node
      local.get $value local.get $count i32.const 33 i32.lt_u
      i32.add local.set $key
      block $found
        loop $scan
          local.get $node i32.const 5 i32.shl local.tee $addr i32.load offset=68
          local.get $key i32.eq br_if $found
          local.get $addr i32.load offset=64 local.tee $node br_if $scan
        end
      end
      local.get $sum local.get $node i32.add local.set $sum
      local.get $count i32.const 31 i32.and i32.eqz if
        local.get $slot local.get $count i32.const 64 i32.gt_u
        i32.const 2 i32.shl i32.add local.get $key i32.store offset=64
      end
      local.get $count i32.const 1 i32.sub local.tee $count br_if $outer
    end
    local.get $sum local.get $addr i32.add)
  ;; An exact miss survives an unrelated key replacement. Introducing
  ;; the missing value must invalidate that fact before the next query.
  (func (export "replace") (param $count i32) (param $slot i32)
      (param $query i32) (param $base i32) (result i32)
    (local $node i32) (local $addr i32) (local $sum i32)
    loop $outer
      i32.const 80 i32.load local.set $node
      block $found
        loop $scan
          local.get $node i32.const 5 i32.shl local.tee $addr i32.load offset=68
          local.get $query i32.eq br_if $found
          local.get $addr i32.load offset=64 local.tee $node br_if $scan
        end
      end
      local.get $sum local.get $node i32.add local.set $sum
      local.get $count i32.const 31 i32.and i32.eqz if
        local.get $slot local.get $base local.get $count i32.const 64 i32.eq
        i32.const 1 i32.shl i32.add i32.store offset=64
      end
      local.get $count i32.const 1 i32.sub local.tee $count br_if $outer
    end
    local.get $sum local.get $addr i32.add)
  (func (export "scan") (param $count i32) (param $at i32)
      (param $step i32) (param $value i32) (param $key i32) (result i32)
    (local $node i32) (local $sum i32)
    loop $outer
      i32.const 80 i32.load local.set $node
      block $found
        loop $scan
          local.get $node i32.const 5 i32.shl i32.load offset=68
          local.get $key i32.eq br_if $found
          local.get $node i32.const 5 i32.shl i32.load offset=64 local.tee $node br_if $scan
        end
      end
      local.get $sum local.get $node i32.add local.set $sum
      local.get $count i32.const 31 i32.and i32.eqz if
        local.get $at local.get $step i32.add local.tee $at
        local.get $value i32.store offset=64
      end
      local.get $count i32.const 1 i32.sub local.tee $count br_if $outer
    end
    local.get $sum))

;; Two disjoint, unaligned writes at residues 17 and 9.
(invoke "reset")
(assert_return (invoke "scan" (i32.const 95) (i32.const 121) (i32.const -8) (i32.const 7) (i32.const 1)) (i32.const 0))
(assert_return (invoke "get" (i32.const 177)) (i32.const 7))
(assert_return (invoke "get" (i32.const 169)) (i32.const 7))
;; After a disjoint write, touch only the high byte of node 3's key.
;; All 31 remaining requests must see that node.
(invoke "reset")
(assert_return (invoke "scan" (i32.const 95) (i32.const 123) (i32.const -10) (i32.const 1) (i32.const 0x01000006)) (i32.const 93))
;; A store starting at the previous record's last byte links node 2 to 4.
(invoke "reset")
(assert_return (invoke "scan" (i32.const 95) (i32.const 83) (i32.const -10) (i32.const 0x400) (i32.const 1)) (i32.const 124))
;; The first write commits before the second one crosses the memory end.
(invoke "reset")
(assert_trap (invoke "scan" (i32.const 95) (i32.const 65437) (i32.const 16) (i32.const 11) (i32.const 1)) "out of bounds memory access")
(assert_return (invoke "get" (i32.const 65517)) (i32.const 11))
;; Replace the terminal key, then create an earlier duplicate. The first
;; 32 hits must return node 3 and the last 31 hits must return node 2.
(invoke "reset")
(assert_return (invoke "scan" (i32.const 95) (i32.const 132) (i32.const -32) (i32.const 1) (i32.const 1)) (i32.const 158))
(assert_return (invoke "get" (i32.const 164)) (i32.const 1))
;; Update node 2 first, then the head. This also checks that cached head
;; equality uses the new key rather than the old filter representative.
(invoke "reset")
(assert_return (invoke "scan" (i32.const 95) (i32.const 100) (i32.const -32) (i32.const 1) (i32.const 1)) (i32.const 95))
;; The write to the terminal key is followed by an overlapping link
;; write. Node 3 becomes unreachable and the final 31 queries hit 4.
(invoke "reset")
(assert_return (invoke "scan" (i32.const 95) (i32.const 136) (i32.const -36) (i32.const 4) (i32.const 1)) (i32.const 124))

;; Counts 128 and 96 write key 3. The 95 head hits at counts 127..33
;; include a write at 64 bypassing node 2. Key 4 therefore misses at 32
;; and links the head to node 4. The final address contributes 4 << 5.
(invoke "reset")
(assert_return (invoke "resume" (i32.const 1) (i32.const 159) (i32.const 32) (i32.const 3)) (i32.const 223))
(assert_return (invoke "get" (i32.const 96)) (i32.const 4))
(assert_return (invoke "get" (i32.const 100)) (i32.const 3))
;; A poisoned link stays unread on shallow hits. The first miss traps
;; before its store, leaving both earlier writes visible.
(invoke "reset")
(assert_trap (invoke "resume" (i32.const 1) (i32.const 159) (i32.const 32) (i32.const 4096)) "out of bounds memory access")
(assert_return (invoke "get" (i32.const 96)) (i32.const 4096))
(assert_return (invoke "get" (i32.const 100)) (i32.const 4096))

;; Count 91 first writes during a query at root 10. Exactly 22 later
;; queries visit root 7. Check its head, its tail and a new successor.
(invoke "setup")
(assert_return (invoke "pairs" (i32.const 95) (i32.const 228) (i32.const 1) (i32.const 1)) (i32.const 154))
(invoke "setup")
(assert_return (invoke "pairs" (i32.const 95) (i32.const 292) (i32.const 1) (i32.const 1)) (i32.const 198))
(invoke "setup")
(assert_return (invoke "pairs" (i32.const 95) (i32.const 224) (i32.const 13) (i32.const 1)) (i32.const 286))

;; At 96 install 1 and lose the low invariant bit. Key 3 still misses.
;; At 64 install 3, producing 32 hits. At 32 remove it. The last
;; negative must restore the terminal address, even after those writes.
(invoke "reset")
(assert_return (invoke "replace" (i32.const 127) (i32.const 68) (i32.const 3) (i32.const 1)) (i32.const 160))
(assert_return (invoke "get" (i32.const 132)) (i32.const 1))
;; Repeat with a high-bit value, changing the terminal key this time.
(invoke "reset")
(assert_return (invoke "replace" (i32.const 127) (i32.const 100) (i32.const 0x80000003) (i32.const 0x80000001)) (i32.const 192))
;; A misaligned write starts one byte before the key. Its value is
;; different from the query but the partial overwrite still installs 3.
(invoke "reset")
(assert_return (invoke "replace" (i32.const 127) (i32.const 67) (i32.const 3) (i32.const 768)) (i32.const 254))
;; Complementary keys 0 and -1 leave no common bits. A full miss can
;; still prove absence, until a later write installs the queried key.
(invoke "reset")
(assert_return (invoke "scan" (i32.const 32) (i32.const 36) (i32.const 0) (i32.const 0) (i32.const 3)) (i32.const 0))
(assert_return (invoke "scan" (i32.const 32) (i32.const 68) (i32.const 0) (i32.const -1) (i32.const 3)) (i32.const 0))
(assert_return (invoke "replace" (i32.const 127) (i32.const 100) (i32.const 3) (i32.const 1)) (i32.const 192))
