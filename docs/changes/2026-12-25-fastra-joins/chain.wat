;; Each intermediate result feeds both branches at the next stage.
(module
  (func $work (export "work") (param $i i32) (result i64)
    (local $x i64) (local $a i64) (local $b i64) (local $c i64)
    (local.set $x (i64.const 177))
    (loop $again
      (local.set $a
        (if (result i64) (i32.and (local.get $i) (i32.const 1))
          (then (i64.add (local.get $x) (i64.const 17)))
          (else (i64.xor (local.get $x) (i64.const 29)))))
      (local.set $b
        (if (result i64) (i32.and (local.get $i) (i32.const 2))
          (then (i64.add (local.get $a) (i64.const 18)))
          (else (i64.xor (local.get $a) (i64.const 30)))))
      (local.set $c
        (if (result i64) (i32.and (local.get $i) (i32.const 4))
          (then (i64.add (local.get $b) (i64.const 19)))
          (else (i64.xor (local.get $b) (i64.const 31)))))
      (local.set $x
        (if (result i64) (i32.and (local.get $i) (i32.const 8))
          (then (i64.add (local.get $c) (i64.const 20)))
          (else (i64.xor (local.get $c) (i64.const 32)))))
      (br_if $again (local.tee $i (i32.sub (local.get $i) (i32.const 1)))))
    (local.get $x))
  (func (export "run") (result i64) (call $work (i32.const 6000000))))
