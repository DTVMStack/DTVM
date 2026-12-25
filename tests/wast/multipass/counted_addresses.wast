;; An address computed in i32 wraps before memory indexing. The loads must
;; retain their order and the loop counter is live at exit.
(module
  (memory 1)
  (data (i32.const 0) "\01\00\00\00\02\00\00\00\03\00\00\00\04\00\00\00")
  (data (i32.const 64) "\03")
  (data (i32.const 80) "\05")
  (data (i32.const 96) "\07")
  (data (i32.const 112) "\09")
  (func (export "dot") (param $r i32) (param $c i32) (result i32)
    (local $i i32) (local $acc i32)
    (loop $inner
      (local.set $acc
        (i32.add (local.get $acc)
          (i32.mul
            (i32.load (i32.shl (i32.add (local.get $r) (local.get $i)) (i32.const 2)))
            (i32.load (i32.add (i32.const 64)
              (i32.shl (i32.add (i32.shl (local.get $i) (i32.const 2)) (local.get $c)) (i32.const 2)))))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $inner (i32.lt_u (local.get $i) (i32.const 4))))
    (i32.add (local.get $acc) (local.get $i))))
(assert_return (invoke "dot" (i32.const 0) (i32.const 0)) (i32.const 74))
(assert_return (invoke "dot" (i32.const 1073741824) (i32.const -1073741824)) (i32.const 74))
(assert_return (invoke "dot" (i32.const 1) (i32.const 0)) (i32.const 53))
(assert_trap (invoke "dot" (i32.const 16381) (i32.const 0)) "out of bounds memory access")
(assert_trap (invoke "dot" (i32.const 0) (i32.const 16356)) "out of bounds memory access")
