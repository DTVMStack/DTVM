;; Both paths consume the masked value. The high sign bit of the byte
;; alone must not affect the unsigned range test.
(module
  (memory 1)
  (func (export "classify") (param $ch i32) (result i32)
    (local $digit i32)
    local.get $ch i32.const 58 i32.sub i32.const 255 i32.and local.tee $digit
    i32.const 246 i32.lt_u
    if
      i32.const 0 local.get $digit i32.store
      local.get $digit i32.const 256 i32.add return
    end
    local.get $digit)
  (func (export "rejected") (result i32) (i32.load (i32.const 0))))
(assert_return (invoke "classify" (i32.const 47)) (i32.const 501))
(assert_return (invoke "classify" (i32.const 48)) (i32.const 246))
(assert_return (invoke "classify" (i32.const 57)) (i32.const 255))
(assert_return (invoke "rejected") (i32.const 245))
(assert_return (invoke "classify" (i32.const 58)) (i32.const 256))
(assert_return (invoke "classify" (i32.const 186)) (i32.const 384))
(assert_return (invoke "classify" (i32.const 0x80000030)) (i32.const 246))
(assert_return (invoke "rejected") (i32.const 128))
