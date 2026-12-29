;; Each request increments an observable counter exactly once. Neither
;; switching to a plain scan nor rebuilding a proof may replay the latch.
(module
  (memory 1)
  (func $init (export "init") (param $last i32)
    (local $i i32) (local $pos i32) (local $root i32) (local $key i32)
    i32.const 8 i32.const 0 i32.store
    ;; Five chains of 16 nodes. Key 13 matches at 13, 29, 45, 61, 77.
    i32.const 1 local.set $i
    loop $nodes
      local.get $i i32.const 4 i32.shl local.tee $pos
      local.get $i i32.const 1 i32.add i32.const 0
      local.get $i i32.const 15 i32.and select i32.store
      local.get $pos local.get $i i32.const 15 i32.and i32.store offset=4
      local.get $i i32.const 1 i32.add local.tee $i i32.const 81 i32.lt_u
      br_if $nodes
    end
    ;; A separate root used only by the last request.
    i32.const 1296 i32.const 4096 i32.store
    i32.const 1300 i32.const 13 i32.store
    ;; Ordered phases of 160 requests each. The queries run backwards.
    i32.const 640 local.set $i
    loop $requests
      local.get $i i32.const 3 i32.and local.set $root
      i32.const 13 local.set $key
      local.get $i i32.const 480 i32.le_u local.get $i i32.const 320 i32.gt_u i32.and
      if
        local.get $i i32.const 5 i32.rem_u local.set $root
      end
      local.get $i i32.const 320 i32.le_u local.get $i i32.const 160 i32.gt_u i32.and
      if
        local.get $i i32.const 3 i32.shr_u i32.const 3 i32.and local.set $root
        i32.const 17 i32.const 13 local.get $i i32.const 7 i32.and select local.set $key
      end
      local.get $i i32.const 3 i32.shl local.tee $pos
      local.get $root i32.const 4 i32.shl i32.const 1 i32.add i32.store offset=2048
      local.get $pos local.get $key i32.store offset=2052
      local.get $i i32.const 1 i32.sub local.tee $i br_if $requests
    end
    i32.const 2056 i32.const 81 i32.store
    i32.const 2060 local.get $last i32.store)
  (func (export "completed") (result i32)
    i32.const 8 i32.load)
  (func $batch (export "batch") (param $count i32) (result i32)
    (local $node i32) (local $key i32) (local $sum i32) (local $pos i32)
    loop $outer
      local.get $count i32.const 3 i32.shl local.tee $pos i32.load offset=2052 local.set $key
      local.get $pos i32.load offset=2048 local.set $node
      block $found
        loop $scan
          local.get $node i32.const 4 i32.shl i32.load offset=4
          local.get $key i32.eq br_if $found
          local.get $node i32.const 4 i32.shl i32.load local.tee $node br_if $scan
        end
      end
      local.get $sum local.get $node i32.add local.set $sum
      i32.const 8 i32.const 8 i32.load i32.const 1 i32.add i32.store
      local.get $count i32.const 1 i32.sub local.tee $count br_if $outer
    end
    local.get $sum))

;; Four roots, five roots, sparse hits, then four roots again. The last
;; request returns 81 instead of 29 and must not follow its invalid link.
(invoke "init" (i32.const 13))
(assert_return (invoke "batch" (i32.const 640)) (i32.const 19832))
(assert_return (invoke "completed") (i32.const 640))
;; Missing that key must follow the link, before the final counter update.
(invoke "init" (i32.const 17))
(assert_trap (invoke "batch" (i32.const 640)) "out of bounds memory access")
(assert_return (invoke "completed") (i32.const 639))
