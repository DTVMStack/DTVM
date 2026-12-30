;; A full first trial with distinct misses puts the search into sampling.
;; The four repeating requests then exercise both outputs on old hits.
(module
  (memory 1)
  (func (export "init") (param $last i32)
    (local $n i32) (local $p i32) (local $key i32)
    ;; Unaligned, 64 words long. The key 13 occurs in two adjacent lanes.
    i32.const 65283 i32.const 13 i32.store
    i32.const 65287 i32.const 13 i32.store
    i32.const 65291 i32.const 17 i32.store
    i32.const 65527 i32.const 19 i32.store
    i32.const 65531 i32.const 23 i32.store
    i32.const 255 local.set $n
    loop $fill
      local.get $n i32.const 3 i32.shl local.set $p
      local.get $p i32.const 65279 i32.store
      local.get $n local.set $key
      local.get $n i32.const 160 i32.le_u
      if
        local.get $n i32.const 3 i32.and local.set $key
        local.get $key i32.eqz
        if
          local.get $p i32.const 65287 i32.store
          i32.const 13 local.set $key
        end
        local.get $key i32.const 1 i32.eq
        if i32.const 13 local.set $key end
        local.get $key i32.const 2 i32.eq
        if i32.const 19 local.set $key end
      end
      local.get $p local.get $key i32.store offset=4
      local.get $n i32.const 1 i32.sub local.tee $n br_if $fill
    end
    i32.const 8 local.get $last i32.store)

  (func (export "shallow")
    (local $n i32)
    ;; A run of 95 first-word hits followed by deep and repeated keys.
    i32.const 255 local.set $n
    loop $fill
      local.get $n i32.const 3 i32.shl i32.const 0 i32.store offset=4
      local.get $n i32.const 1 i32.sub local.tee $n i32.const 160 i32.gt_u
      br_if $fill
    end)
  (func (export "run") (param $n i32) (result i32)
    (local $sum i32) (local $pos i32) (local $key i32)
    (local $word i32) (local $i i32)
    loop $batch
      local.get $n i32.const 255 i32.and i32.const 3 i32.shl local.tee $i
      i32.load offset=4 local.set $key
      local.get $i i32.load local.set $pos
      block $done
        loop $scan
          local.get $pos i32.load local.tee $word
          local.get $key i32.eq br_if $done
          local.get $pos i32.const 4 i32.add local.tee $pos
          i32.const 65535 i32.ne br_if $scan
        end
      end
      local.get $sum i32.const 31 i32.mul local.get $word i32.add
      local.get $pos i32.add local.set $sum
      local.get $n i32.const 1 i32.sub local.tee $n br_if $batch
    end
    local.get $sum))

(invoke "init" (i32.const 65279))
(assert_return (invoke "run" (i32.const 31)) (i32.const 3866315732))
(assert_return (invoke "run" (i32.const 32)) (i32.const 2581031488))
(assert_return (invoke "run" (i32.const 33)) (i32.const 1536698704))
(assert_return (invoke "run" (i32.const 64)) (i32.const 3782595712))
(assert_return (invoke "run" (i32.const 128)) (i32.const 168274176))
(assert_return (invoke "run" (i32.const 159)) (i32.const 1256830164))
(assert_return (invoke "run" (i32.const 192)) (i32.const 4120952640))
(assert_return (invoke "run" (i32.const 193)) (i32.const 159297366))
(assert_return (invoke "run" (i32.const 223)) (i32.const 906812950))
(assert_return (invoke "run" (i32.const 224)) (i32.const 3600182080))
(assert_return (invoke "run" (i32.const 255)) (i32.const 3781276182))
;; A new start must still trap after a successful sampled lookup.
(invoke "init" (i32.const 65533))
(assert_trap (invoke "run" (i32.const 255)) "out of bounds memory access")

(invoke "init" (i32.const 65279))
(invoke "shallow")
(assert_return (invoke "run" (i32.const 192)) (i32.const 566808896))
(assert_return (invoke "run" (i32.const 193)) (i32.const 3378735167))
(assert_return (invoke "run" (i32.const 255)) (i32.const 1408157727))
(invoke "init" (i32.const 65533))
(invoke "shallow")
(assert_trap (invoke "run" (i32.const 255)) "out of bounds memory access")
