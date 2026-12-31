;; A tee result may remain on the evaluation stack after both the
;; comparison input and the assigned local have been overwritten.
(module
  (func (export "run") (param i32) (result i32) (local i32)
    i32.const 41 i32.const 42
    local.get 0 i32.const 5 i32.lt_u local.tee 1
    i32.const 9 local.set 0
    i32.const 8 local.set 1
    select)

  ;; The read can also be nested inside a shared comparison tree.
  (func (export "nested") (param i32) (result i32) (local i32)
    i32.const 41 i32.const 42
    local.get 0 i32.const 1 i32.add i32.const 5 i32.gt_u local.tee 1
    i32.const 0 local.set 0
    i32.const 0 local.set 1
    select))

(assert_return (invoke "run" (i32.const 4)) (i32.const 41))
(assert_return (invoke "run" (i32.const 5)) (i32.const 42))
(assert_return (invoke "nested" (i32.const 5)) (i32.const 41))
(assert_return (invoke "nested" (i32.const 4)) (i32.const 42))
