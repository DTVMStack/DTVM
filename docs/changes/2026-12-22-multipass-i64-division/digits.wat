(module (func (export "run") (result i32) (local $x i64) (local $i i32) (local $sum i32)
 (local.set $i (i32.const 500000))
 (loop $outer
  (local.set $x (i64.mul (i64.extend_i32_u (local.get $i)) (i64.const -6108450298541)))
  (loop $inner
   (local.set $sum (i32.add (local.get $sum) (i32.const 1)))
   (br_if $inner (i64.ne (local.tee $x (i64.div_u (local.get $x) (i64.const 10))) (i64.const 0))))
  (br_if $outer (local.tee $i (i32.sub (local.get $i) (i32.const 1)))))
 (local.get $sum)))