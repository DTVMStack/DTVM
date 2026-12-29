;; Eight independent 12-node chains. Each rank has the same key in
;; every chain. A cached position must still identify the exact root.
(module
  (memory 1)
  (func (export "put") (param i32 i32)
    local.get 0 local.get 1 i32.store)
  (func (export "init")
    (local $i i32) (local $rank i32)
    loop $fill
      local.get $i i32.const 12 i32.rem_u local.tee $rank i32.eqz
      if
        local.get $i i32.const 12 i32.div_u i32.const 2 i32.shl
        local.get $i i32.const 1 i32.add i32.store
      end
      local.get $i i32.const 3 i32.shl
      i32.const 0 local.get $i i32.const 2 i32.add
      local.get $rank i32.const 11 i32.eq select i32.store offset=72
      local.get $i i32.const 3 i32.shl
      local.get $rank i32.const 0x40004000 i32.add i32.store offset=76
      local.get $i i32.const 1 i32.add local.tee $i i32.const 96 i32.lt_u
      br_if $fill
    end)
  (func (export "cycle") (param $count i32) (param $shift i32)
      (param $mask i32) (param $miss i32) (result i32)
    (local $node i32) (local $key i32) (local $sum i32)
    loop $outer
      local.get $count local.get $shift i32.shr_u local.get $mask i32.and
      i32.const 2 i32.shl i32.load local.set $node
      local.get $count local.get $miss i32.and i32.const 0x4000400a i32.add local.set $key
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
  ;; Cycle one more root than the four positions in the history.
  (func (export "five") (param $count i32) (result i32)
    (local $node i32) (local $key i32) (local $sum i32)
    loop $outer
      local.get $count i32.const 5 i32.rem_u i32.const 2 i32.shl
      i32.load local.set $node
      local.get $count i32.const 3 i32.and i32.const 2 i32.shl
      i32.load offset=32 local.set $key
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
  ;; Two hits per root separated by proven misses. Key and root are
  ;; independent. The same key at the other root has a different cursor.
  (func (export "mixed") (param $count i32) (result i32)
    (local $node i32) (local $key i32) (local $sum i32)
    loop $outer
      local.get $count i32.const 3 i32.and i32.const 2 i32.shl
      i32.load offset=32 local.set $key
      local.get $count i32.const 4 i32.and i32.load local.set $node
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
  (func (export "pair") (param $count i32) (result i32)
    (local $node i32) (local $key i32) (local $sum i32)
    loop $outer
      local.get $count i32.const 3 i32.and i32.const 2 i32.shl
      i32.load offset=32 local.tee $key i32.const 1 i32.and
      i32.const 2 i32.shl i32.load local.set $node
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
    local.get $sum))

(invoke "init")
;; The first matches are 11, 23, ... 95. Repeat each root twice, then
;; rotate through eight roots, then cross 16 terminal misses repeatedly.
(assert_return (invoke "cycle" (i32.const 512) (i32.const 1) (i32.const 3) (i32.const 0)) (i32.const 14848))
(assert_return (invoke "cycle" (i32.const 512) (i32.const 0) (i32.const 7) (i32.const 0)) (i32.const 27136))
(assert_return (invoke "cycle" (i32.const 512) (i32.const 1) (i32.const 3) (i32.const 16)) (i32.const 7424))
;; Every group of five contributes 11 + 23 + 35 + 47 + 59.
(invoke "put" (i32.const 32) (i32.const 0x4000400a))
(invoke "put" (i32.const 36) (i32.const 0x4000400a))
(invoke "put" (i32.const 40) (i32.const 0x4000400a))
(invoke "put" (i32.const 44) (i32.const 0x4000400a))
(assert_return (invoke "five" (i32.const 500)) (i32.const 17500))
(invoke "put" (i32.const 36) (i32.const 0x70007000))
(invoke "put" (i32.const 44) (i32.const 0x70007000))
;; Each group of eight contributes 2 * (11 + 23).
(assert_return (invoke "mixed" (i32.const 512)) (i32.const 4352))
;; Remove key 10 from A. Its bits and magnitude still fit A, and the
;; same query on B must find cursor 23. Key 5 hits both roots.
(invoke "put" (i32.const 156) (i32.const 0x40004007))
(invoke "put" (i32.const 36) (i32.const 0x40004005))
(invoke "put" (i32.const 44) (i32.const 0x40004005))
(assert_return (invoke "mixed" (i32.const 512)) (i32.const 6016))
;; B now lacks key 5. Neither absent key applies to the other root.
(invoke "put" (i32.const 212) (i32.const 0x40004007))
(assert_return (invoke "mixed" (i32.const 512)) (i32.const 3712))
(invoke "put" (i32.const 212) (i32.const 0x40004005))
(invoke "put" (i32.const 156) (i32.const 0x4000400a))
(invoke "put" (i32.const 36) (i32.const 0x70007000))
(invoke "put" (i32.const 44) (i32.const 0x70007000))
;; A zero logical root is valid. Repeating the query after adding an
;; earlier duplicate must observe position 4, not the previous 11.
(invoke "put" (i32.const 0) (i32.const 0))
(invoke "put" (i32.const 64) (i32.const 2))
(invoke "put" (i32.const 68) (i32.const 0x40004000))
(invoke "put" (i32.const 100) (i32.const 0x4000400a))
(assert_return (invoke "mixed" (i32.const 512)) (i32.const 3456))
;; Key zero must not reuse an empty position.
(invoke "put" (i32.const 32) (i32.const 0))
(assert_return (invoke "mixed" (i32.const 512)) (i32.const 1728))
(invoke "init")
(invoke "put" (i32.const 32) (i32.const 0x4000400a))
;; Signed lower bounds in either half must not hide real matches.
(invoke "put" (i32.const 36) (i32.const 0x4000400b))
(invoke "put" (i32.const 40) (i32.const 0x40008000))
(invoke "put" (i32.const 44) (i32.const 0x80004001))
(assert_return (invoke "pair" (i32.const 512)) (i32.const 4480))
;; Replace both heads with the minima. The next call has fresh proofs.
(invoke "put" (i32.const 76) (i32.const 0x40008000))
(invoke "put" (i32.const 172) (i32.const 0x80004001))
(assert_return (invoke "pair" (i32.const 512)) (i32.const 6272))
;; Trap only if the invalid successor of node 11 is demanded.
(invoke "put" (i32.const 152) (i32.const 8192))
(assert_return (invoke "cycle" (i32.const 512) (i32.const 0) (i32.const 7) (i32.const 0)) (i32.const 27136))
(assert_trap (invoke "cycle" (i32.const 512) (i32.const 0) (i32.const 7) (i32.const 16)) "out of bounds memory access")
;; A new invocation must demand the link again before trusting a miss.
(assert_trap (invoke "mixed" (i32.const 512)) "out of bounds memory access")
