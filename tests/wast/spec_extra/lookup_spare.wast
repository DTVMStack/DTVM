;; Four chains A..D at 8-byte strides. Each contains both 0 and -1, so
;; no key bit is invariant. A starts at logical root 0, or (wrapped)
;; ends at logical cursor 2^29 whose shifted address is 0.
(module
  (memory 1)
  (func (export "init") (param $wrap i32)
    (local $i i32) (local $pos i32) (local $root i32) (local $key i32)
    loop $nodes
      local.get $i i32.const 3 i32.shl local.tee $pos
      i32.const 0 local.get $i i32.const 1 i32.add
      local.get $i i32.const 15 i32.and i32.const 15 i32.eq select i32.store
      local.get $pos i32.const -1 i32.const 0 local.get $i
      local.get $i i32.const 15 i32.and i32.const 2 i32.eq select
      local.get $i i32.const 15 i32.and i32.const 1 i32.eq select i32.store offset=4
      local.get $i i32.const 1 i32.add local.tee $i i32.const 64 i32.lt_u br_if $nodes
    end
    local.get $wrap if
      i32.const 112 i32.const 0x20000000 i32.store
      i32.const 0 i32.const 0 i32.store
      i32.const 4 i32.const 15 i32.store
    end
    ;; Alternate A/B for 128 queries, C/D for 128, then return to A/B.
    ;; Per 16 requests, probe the other chain's tail 14 times and the
    ;; current chain's tail twice. Store requests in countdown order.
    i32.const 0 local.set $i
    loop $queries
      local.get $i i32.const 1 i32.and i32.const 4 i32.shl
      local.get $i i32.const 128 i32.and i32.const 2 i32.shr_u i32.add local.set $root
      local.get $root i32.const 15 i32.add
      i32.const 16 i32.const 0
      local.get $i i32.const 15 i32.and i32.const 14 i32.lt_u select i32.xor local.set $key
      i32.const 272 local.get $i i32.sub i32.const 3 i32.shl local.tee $pos
      local.get $root local.get $wrap local.get $root i32.eqz i32.and i32.add i32.store offset=1024
      local.get $pos local.get $key i32.store offset=1028
      local.get $i i32.const 1 i32.add local.tee $i i32.const 272 i32.lt_u br_if $queries
    end)
  (func (export "scan") (param $count i32) (result i32)
    (local $node i32) (local $key i32) (local $sum i32) (local $pos i32)
    loop $outer
      local.get $count i32.const 3 i32.shl local.tee $pos i32.load offset=1028 local.set $key
      local.get $pos i32.load offset=1024 local.set $node
      block $found
        loop $scan
          local.get $node i32.const 3 i32.shl local.tee $pos i32.load offset=4
          local.get $key i32.eq br_if $found
          local.get $pos i32.load local.tee $node br_if $scan
        end
      end
      local.get $sum local.get $node i32.add local.get $pos i32.add local.set $sum
      local.get $count i32.const 1 i32.sub local.tee $count br_if $outer
    end
    local.get $sum))

;; Every query contributes the last address. Hits also contribute the
;; logical cursor, nine times for A/B and eight times for C/D.
(invoke "init" (i32.const 0))
(assert_return (invoke "scan" (i32.const 272)) (i32.const 84110))
(invoke "init" (i32.const 1))
(assert_return (invoke "scan" (i32.const 272)) (i32.const 536946247))
