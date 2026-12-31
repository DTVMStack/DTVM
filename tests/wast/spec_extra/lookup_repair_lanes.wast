;; A fixed root and four rotating absent keys. The store can insert
;; a cached negative at the head, in the middle, or at the tail.
(module
  (memory 1)
  (func (export "reset")
    (local $i i32)
    i32.const 1 local.set $i
    loop $init
      local.get $i i32.const 5 i32.shl
      local.get $i i32.const 1 i32.add
      i32.const 0 local.get $i i32.const 32 i32.lt_u select
      i32.store offset=64
      local.get $i i32.const 5 i32.shl
      local.get $i i32.const 1 i32.shl i32.store offset=68
      local.get $i i32.const 1 i32.add local.tee $i
      i32.const 32 i32.le_u br_if $init
    end)
  (func (export "run") (param $head i32) (param $count i32)
        (param $base i32) (param $mask i32) (param $slot i32) (param $value i32)
        (result i32)
    (local $node i32) (local $addr i32) (local $key i32) (local $sum i32)
    loop $outer
      local.get $head local.set $node
      local.get $count local.get $mask i32.and local.get $base i32.add local.set $key
      block $found
        loop $scan
          local.get $node i32.const 5 i32.shl local.tee $addr i32.load offset=68
          local.get $key i32.eq br_if $found
          local.get $addr i32.load offset=64 local.tee $node br_if $scan
        end
      end
      local.get $sum i32.const 31 i32.mul local.get $node i32.add local.set $sum
      local.get $count i32.const 7 i32.and i32.const 3 i32.eq if
        local.get $slot local.get $value i32.store offset=64
      end
      local.get $count i32.const 1 i32.sub local.tee $count br_if $outer
    end
    local.get $sum local.get $slot i32.load offset=64 i32.add local.get $addr i32.xor))

(invoke "reset")
(assert_return
  (invoke "run" (i32.const 1) (i32.const 256) (i32.const 1) (i32.const 6)
                (i32.const 36) (i32.const 1))
  (i32.const 0x1cde0002))

(invoke "reset")
(assert_return
  (invoke "run" (i32.const 1) (i32.const 256) (i32.const 1) (i32.const 6)
                (i32.const 548) (i32.const 7))
  (i32.const 0xb0980e27))

(invoke "reset")
(assert_return
  (invoke "run" (i32.const 1) (i32.const 256) (i32.const 1) (i32.const 6)
                (i32.const 1028) (i32.const 5))
  (i32.const 0x64620005))

(invoke "reset")
(assert_return
  (invoke "run" (i32.const 1) (i32.const 256) (i32.const 1) (i32.const 6)
                (i32.const 612) (i32.const 3))
  (i32.const 0xeab94db0))

(invoke "reset")
(assert_return
  (invoke "run" (i32.const 1) (i32.const 256) (i32.const 0) (i32.const 0)
                (i32.const 68) (i32.const 0))
  (i32.const 0x5f39bf00))
