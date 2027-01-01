;; Two independent ranges. Repeated edits of link 20 must not hide
;; a change to the independently learned suffix through link 120.
(module
  (memory 1)
  (func (export "init") (param $new i32)
    (local $i i32)
    i32.const 164 local.set $i
    loop $nodes
      local.get $i i32.const 4 i32.shl
      local.get $i i32.const 1 i32.add i32.store
      local.get $i i32.const 1 i32.sub local.tee $i br_if $nodes
    end
    i32.const 1024 i32.const 0 i32.store
    i32.const 2624 i32.const 0 i32.store
    i32.const 328 i32.const 21 i32.store
    i32.const 1928 i32.const 121 local.get $new i32.xor i32.store
    i32.const 3204 i32.const 99 i32.store
    i32.const 2048 local.set $i
    loop $requests
      local.get $i i32.const 8 i32.sub local.tee $i
      i32.const 100 i32.store offset=4096
      local.get $i i32.const 99 i32.store offset=4100
      local.get $i br_if $requests
    end
    i32.const 6136 i32.const 1 i32.store
    i32.const 6924 i32.const 20 i32.store
    i32.const 6668 i32.const 20 i32.store
    i32.const 6412 i32.const 120 i32.store
    i32.const 6156 i32.const 120 i32.store)

  ;; Start a 256-query batch with two second-node hits. The rest
  ;; must still observe the edits in the deep scan.
  (func (export "shallow_prefix")
    i32.const 1620 i32.const 77 i32.store
    i32.const 4100 i32.const 77 i32.store
    i32.const 6136 i32.const 100 i32.store
    i32.const 6140 i32.const 77 i32.store)

  (func (export "lookup") (param $count i32) (result i32)
    (local $sum i32) (local $cursor i32) (local $key i32)
    (local $addr i32) (local $index i32)
    loop $batch
      local.get $count i32.const 255 i32.and i32.const 3 i32.shl
      local.tee $index i32.load offset=4100 local.set $key
      local.get $index i32.load offset=4096 local.set $cursor
      block $exit
        loop $scan
          local.get $cursor i32.const 4 i32.shl i32.load offset=4
          local.get $key i32.eq br_if $exit
          local.get $cursor i32.const 4 i32.shl i32.load
          local.tee $cursor br_if $scan
        end
      end
      local.get $count i32.const 63 i32.and i32.const 3 i32.eq
      if
        local.get $index i32.const 1 i32.shr_u i32.load offset=6144
        i32.const 4 i32.shl
        local.tee $addr local.get $addr i32.load
        local.get $addr i32.load offset=8 i32.xor i32.store
      end
      local.get $sum local.get $cursor i32.add local.set $sum
      local.get $count i32.const 1 i32.sub local.tee $count br_if $batch
    end
    local.get $sum))

(invoke "init" (i32.const 200))
;; At counts 195 and 131, unlink and restore the first tail. At 67
;; expose node 200 for 64 lookups, then unlink it after lookup 3.
(assert_return (invoke "lookup" (i32.const 256)) (i32.const 12800))
(invoke "init" (i32.const 4096))
(assert_trap (invoke "lookup" (i32.const 256)) "out of bounds memory access")

;; Same mutable loop, two identical functions and one different exit.
;; Keep the lookup bytes identical so only the final add distinguishes it.
(module
  (memory 1)
  ;; The warm-up query misses after visiting nodes 0, 1 and 2.
  (data (i32.const 0) "\01")
  (data (i32.const 16) "\02")
  (data (i32.const 4108) "\01")
  (func (export "first") (param $count i32) (result i32)
    (local $sum i32) (local $cursor i32) (local $key i32)
    (local $addr i32) (local $index i32)
    loop $batch
      local.get $count i32.const 255 i32.and i32.const 3 i32.shl
      local.tee $index i32.load offset=4100 local.set $key
      local.get $index i32.load offset=4096 local.set $cursor
      block $exit
        loop $scan
          local.get $cursor i32.const 4 i32.shl i32.load offset=4
          local.get $key i32.eq br_if $exit
          local.get $cursor i32.const 4 i32.shl i32.load
          local.tee $cursor br_if $scan
        end
      end
      local.get $count i32.const 63 i32.and i32.const 3 i32.eq
      if
        local.get $index i32.const 1 i32.shr_u i32.load offset=6144
        i32.const 4 i32.shl
        local.tee $addr local.get $addr i32.load
        local.get $addr i32.load offset=8 i32.xor i32.store
      end
      local.get $sum local.get $cursor i32.add local.set $sum
      local.get $count i32.const 1 i32.sub local.tee $count br_if $batch
    end
    local.get $sum i32.const 11 i32.add)
  (func (export "same") (param $count i32) (result i32)
    (local $sum i32) (local $cursor i32) (local $key i32)
    (local $addr i32) (local $index i32)
    loop $batch
      local.get $count i32.const 255 i32.and i32.const 3 i32.shl
      local.tee $index i32.load offset=4100 local.set $key
      local.get $index i32.load offset=4096 local.set $cursor
      block $exit
        loop $scan
          local.get $cursor i32.const 4 i32.shl i32.load offset=4
          local.get $key i32.eq br_if $exit
          local.get $cursor i32.const 4 i32.shl i32.load
          local.tee $cursor br_if $scan
        end
      end
      local.get $count i32.const 63 i32.and i32.const 3 i32.eq
      if
        local.get $index i32.const 1 i32.shr_u i32.load offset=6144
        i32.const 4 i32.shl
        local.tee $addr local.get $addr i32.load
        local.get $addr i32.load offset=8 i32.xor i32.store
      end
      local.get $sum local.get $cursor i32.add local.set $sum
      local.get $count i32.const 1 i32.sub local.tee $count br_if $batch
    end
    local.get $sum i32.const 11 i32.add)
  (func (export "other") (param $count i32) (result i32)
    (local $sum i32) (local $cursor i32) (local $key i32)
    (local $addr i32) (local $index i32)
    loop $batch
      local.get $count i32.const 255 i32.and i32.const 3 i32.shl
      local.tee $index i32.load offset=4100 local.set $key
      local.get $index i32.load offset=4096 local.set $cursor
      block $exit
        loop $scan
          local.get $cursor i32.const 4 i32.shl i32.load offset=4
          local.get $key i32.eq br_if $exit
          local.get $cursor i32.const 4 i32.shl i32.load
          local.tee $cursor br_if $scan
        end
      end
      local.get $count i32.const 63 i32.and i32.const 3 i32.eq
      if
        local.get $index i32.const 1 i32.shr_u i32.load offset=6144
        i32.const 4 i32.shl
        local.tee $addr local.get $addr i32.load
        local.get $addr i32.load offset=8 i32.xor i32.store
      end
      local.get $sum local.get $cursor i32.add local.set $sum
      local.get $count i32.const 1 i32.sub local.tee $count br_if $batch
    end
    local.get $sum i32.const 17 i32.add)
)
(assert_return (invoke "first" (i32.const 1)) (i32.const 11))
(assert_return (invoke "same" (i32.const 1)) (i32.const 11))
(assert_return (invoke "other" (i32.const 1)) (i32.const 17))
(assert_return (invoke "first" (i32.const 1024)) (i32.const 11))
(assert_return (invoke "same" (i32.const 1024)) (i32.const 11))
(assert_return (invoke "other" (i32.const 1024)) (i32.const 17))
