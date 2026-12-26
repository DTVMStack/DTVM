;; The disjoint path can accumulate in a register. Overlap, including a
;; one-byte displacement, must still see the preceding iteration's store.
(module
  (memory 1)
  (func (export "run") (param $n i32) (param $p i32) (param $q i32) (result i64)
    (i64.store (i32.const 24) (i64.const 3))
    (i64.store (i32.const 32) (i64.const 2))
    (loop $again
      (i64.store (local.get $p)
        (i64.add (i64.load (local.get $p)) (i64.load (local.get $q))))
      (br_if $again (local.tee $n (i32.sub (local.get $n) (i32.const 1)))))
    (i64.load (local.get $p)))
  (func (export "read") (result i64) (i64.load (i32.const 24))))

(assert_return (invoke "run" (i32.const 1) (i32.const 24) (i32.const 32)) (i64.const 5))
(assert_return (invoke "run" (i32.const 65537) (i32.const 24) (i32.const 32)) (i64.const 131077))
(assert_return (invoke "run" (i32.const 3) (i32.const 24) (i32.const 24)) (i64.const 24))
(assert_return (invoke "run" (i32.const 2) (i32.const 24) (i32.const 25)) (i64.const 0x0402000000000003))
(assert_trap (invoke "run" (i32.const 9) (i32.const 24) (i32.const 65529)) "out of bounds memory access")
(assert_return (invoke "read") (i64.const 3))
