;; One slot in a batch of distinct misses changes per assertion. Slot 15
;; runs outside the four sampled requests after the initial 32 observations.
(module
  (memory 1)
  (func (export "init")
    (local $i i32)
    ;; Twelve occupied slots, a zero, then another occurrence of 101.
    i32.const 12 local.set $i
    loop $fill
      local.get $i i32.const 1 i32.sub i32.const 4 i32.mul
      local.get $i i32.const 100 i32.add i32.store
      local.get $i i32.const 1 i32.sub local.tee $i br_if $fill
    end
    i32.const 52 i32.const 101 i32.store
    i32.const 1020 i32.const 99 i32.store
    i32.const 128 local.set $i
    loop $requests
      local.get $i i32.const 3 i32.shl
      local.get $i i32.const 1000 i32.add i32.store offset=8196
      local.get $i i32.const 1 i32.sub local.tee $i br_if $requests
    end)
  (func (export "set") (param i32 i32)
    i32.const 8312 local.get 0 i32.store
    i32.const 8316 local.get 1 i32.store)
  (func (export "run") (param $count i32) (result i32)
    (local $sum i32) (local $cursor i32) (local $key i32)
    (local $value i32) (local $index i32)
    loop $batch
      local.get $count i32.const 1023 i32.and i32.const 3 i32.shl local.tee $index
      i32.load offset=8196 local.set $key
      local.get $index i32.load offset=8192 local.set $cursor
      block $exit
        loop $scan
          local.get $cursor i32.load local.tee $value
          local.get $key i32.eq br_if $exit
          local.get $value i32.eqz br_if $exit
          local.get $cursor i32.const 4 i32.add i32.const 1023 i32.and
          local.tee $cursor i32.const 0 i32.ne br_if $scan
        end
      end
      local.get $sum local.get $cursor i32.add local.get $value i32.add local.set $sum
      local.get $count i32.const 1 i32.sub local.tee $count br_if $batch
    end
    local.get $sum)
)
(invoke "init")
;; Other requests contribute 127 * (48 + 0) = 6096.
(invoke "set" (i32.const 0) (i32.const 101))
(assert_return (invoke "run" (i32.const 128)) (i32.const 6197))
(invoke "set" (i32.const 0) (i32.const 108))
(assert_return (invoke "run" (i32.const 128)) (i32.const 6232))
(invoke "set" (i32.const 0) (i32.const 109))
(assert_return (invoke "run" (i32.const 128)) (i32.const 6237))
(invoke "set" (i32.const 0) (i32.const 112))
(assert_return (invoke "run" (i32.const 128)) (i32.const 6252))
(invoke "set" (i32.const 4) (i32.const 101))
(assert_return (invoke "run" (i32.const 128)) (i32.const 6144))
(invoke "set" (i32.const 4) (i32.const 0))
(assert_return (invoke "run" (i32.const 128)) (i32.const 6144))
(invoke "set" (i32.const 52) (i32.const 101))
(assert_return (invoke "run" (i32.const 128)) (i32.const 6249))
(invoke "set" (i32.const 1020) (i32.const 101))
(assert_return (invoke "run" (i32.const 128)) (i32.const 6195))
(invoke "set" (i32.const 0) (i32.const 0))
(assert_return (invoke "run" (i32.const 128)) (i32.const 6144))
(invoke "set" (i32.const 65534) (i32.const 101))
(assert_trap (invoke "run" (i32.const 128)) "out of bounds memory access")

;; Two disjoint 16-node chains. The second has keys two greater than
;; the first. Only the chosen request can contribute a nonzero cursor.
(module
  (memory 1)
  (func (export "init")
    (local $i i32) (local $p i32)
    i32.const 32 local.set $i
    loop $nodes
      local.get $i i32.const 3 i32.shl local.tee $p
      local.get $i i32.const 1 i32.add i32.const 0
      local.get $i i32.const 15 i32.and select i32.store
      local.get $p
      local.get $i i32.const 16 i32.gt_u
      if (result i32)
        local.get $i i32.const 16 i32.sub i32.const 22 i32.mul i32.const 2 i32.add
      else
        local.get $i i32.const 22 i32.mul
      end
      i32.store offset=4
      local.get $i i32.const 1 i32.sub local.tee $i br_if $nodes
    end
    i32.const 128 local.set $i
    loop $requests
      local.get $i i32.const 3 i32.shl local.tee $p
      i32.const 1 i32.const 17 local.get $i i32.const 1 i32.and select
      i32.store offset=8192
      local.get $p i32.const 20 i32.store offset=8196
      local.get $i i32.const 1 i32.sub local.tee $i br_if $requests
    end)
  (func (export "set") (param i32 i32)
    i32.const 8312 local.get 0 i32.store
    i32.const 8316 local.get 1 i32.store)
  (func (export "duplicate")
    i32.const 28 i32.const 352 i32.store)
  (func (export "run") (param $count i32) (result i32)
    (local $sum i32) (local $cursor i32) (local $key i32)
    (local $value i32) (local $index i32)
    loop $batch
      local.get $count i32.const 1023 i32.and i32.const 3 i32.shl local.tee $index
      i32.load offset=8196 local.set $key
      local.get $index i32.load offset=8192 local.set $cursor
      block $exit
        loop $scan
          local.get $cursor i32.const 3 i32.shl i32.load offset=4
          local.get $key i32.eq br_if $exit
          local.get $cursor i32.const 3 i32.shl i32.load
          local.tee $cursor i32.const 0 i32.ne br_if $scan
        end
      end
      local.get $sum local.get $cursor i32.add local.set $sum
      local.get $count i32.const 1 i32.sub local.tee $count br_if $batch
    end
    local.get $sum)
)
(invoke "init")
;; 254 and 110 have the same high product byte (251).
(invoke "set" (i32.const 1) (i32.const 254))
(assert_return (invoke "run" (i32.const 128)) (i32.const 0))
(invoke "set" (i32.const 1) (i32.const 110))
(assert_return (invoke "run" (i32.const 128)) (i32.const 5))
(invoke "set" (i32.const 17) (i32.const 110))
(assert_return (invoke "run" (i32.const 128)) (i32.const 0))
(invoke "set" (i32.const 17) (i32.const 112))
(assert_return (invoke "run" (i32.const 128)) (i32.const 21))
(invoke "set" (i32.const 1) (i32.const 44))
(assert_return (invoke "run" (i32.const 128)) (i32.const 2))
(invoke "set" (i32.const 1) (i32.const 88))
(assert_return (invoke "run" (i32.const 128)) (i32.const 4))
(invoke "set" (i32.const 1) (i32.const 352))
(assert_return (invoke "run" (i32.const 128)) (i32.const 16))
(invoke "set" (i32.const 17) (i32.const 354))
(assert_return (invoke "run" (i32.const 128)) (i32.const 32))
(invoke "set" (i32.const 1) (i32.const 0))
(assert_return (invoke "run" (i32.const 128)) (i32.const 0))
(invoke "set" (i32.const 17) (i32.const 0))
(assert_return (invoke "run" (i32.const 128)) (i32.const 0))
;; A known terminal key proves presence, not its first position.
(invoke "duplicate")
(invoke "set" (i32.const 1) (i32.const 352))
(assert_return (invoke "run" (i32.const 128)) (i32.const 3))
