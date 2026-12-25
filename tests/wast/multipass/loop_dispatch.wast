;; Case zero aliases the default. Keep the original selector indices.
(module
  (func (export "dispatch") (param $x i32) (result i32)
    (block $other
      (block $one
        (block $two
          (block $three
            (block $four
              (br_table $other $one $two $three $four $other (local.get $x)))
            (return (i32.const 44)))
          (return (i32.const 33)))
        (return (i32.const 22)))
      (return (i32.const 11)))
    (i32.const 99)))
(assert_return (invoke "dispatch" (i32.const 0)) (i32.const 99))
(assert_return (invoke "dispatch" (i32.const 1)) (i32.const 11))
(assert_return (invoke "dispatch" (i32.const 2)) (i32.const 22))
(assert_return (invoke "dispatch" (i32.const 3)) (i32.const 33))
(assert_return (invoke "dispatch" (i32.const 4)) (i32.const 44))
(assert_return (invoke "dispatch" (i32.const 5)) (i32.const 99))
(assert_return (invoke "dispatch" (i32.const -1)) (i32.const 99))

;; The shared latch performs an observable operation on every iteration.
(module
  (func (export "sum") (param $n i32) (result i32) (local $acc i32)
    (block $exit
      (loop $header
        (br_if $exit (i32.eqz (local.get $n)))
        (local.set $n (i32.sub (local.get $n) (i32.const 1)))
        (block $latch
          (block $a
            (block $b
              (block $c
                (block $d
                  (br_table $a $b $c $d $latch (i32.and (local.get $n) (i32.const 7))))
                (local.set $acc (i32.add (local.get $acc) (i32.const 4)))
                (br $latch))
              (local.set $acc (i32.add (local.get $acc) (i32.const 3)))
              (br $latch))
            (local.set $acc (i32.add (local.get $acc) (i32.const 2)))
            (br $latch))
          (local.set $acc (i32.add (local.get $acc) (i32.const 1))))
        (local.set $acc (i32.add (local.get $acc) (i32.const 10)))
        (br $header)))
    (local.get $acc)))
(assert_return (invoke "sum" (i32.const 0)) (i32.const 0))
(assert_return (invoke "sum" (i32.const 16)) (i32.const 180))

;; An interior default alias must not renumber later cases. Repeated
;; non-default targets must also retain the branch result.
(module
  (func (export "interior") (param $x i32) (result i32)
    (block $default (result i32)
      (block $one (result i32)
        (block $two (result i32)
          (br_table $one $default $two $one $default
            (i32.const 40) (local.get $x)))
        (return (i32.add (i32.const 2))))
      (return (i32.add (i32.const 1))))))
(assert_return (invoke "interior" (i32.const 0)) (i32.const 41))
(assert_return (invoke "interior" (i32.const 1)) (i32.const 40))
(assert_return (invoke "interior" (i32.const 2)) (i32.const 42))
(assert_return (invoke "interior" (i32.const 3)) (i32.const 41))
(assert_return (invoke "interior" (i32.const -1)) (i32.const 40))
