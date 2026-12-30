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
