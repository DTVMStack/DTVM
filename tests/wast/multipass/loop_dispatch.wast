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

;; Each iteration reads one byte before dispatch. State 1 shares a latch
;; with a state change. A second table handles unrecognized states.
(module
  (memory 1)
  (data (i32.const 65530) "\01\01\02\03\04\05")
  (func (export "walk") (param $s i32) (param $p i32) (param $end i32)
      (result i32) (local $v i32)
    (block $done
      (loop $head
        (br_if $done (i32.ge_u (local.get $p) (local.get $end)))
        (local.set $v (i32.load8_u (local.get $p)))
        (local.set $p (i32.add (local.get $p) (i32.const 1)))
        (block $default
          (block $one
            (block $two
              (block $three
                (br_table $default $one $two $three $default (local.get $s)))
              (br_if $head (i32.eq (local.get $v) (i32.const 3)))
              (local.set $s (i32.const 1))
              (br $head))
            (br_if $head (i32.eq (local.get $v) (i32.const 2)))
            (local.set $s (i32.const 3))
            (br $head))
          (block $join
            (br_if $join (i32.eq (local.get $v) (i32.const 1)))
            (local.set $s (i32.const 2)))
          (br $head))
        (block $a
          (block $b
            (br_table $a $b $a $b $a $b $a (local.get $v)))
          (local.set $s (i32.const 1))
          (br $head))
        (local.set $s (i32.const 3))
        (br $head)))
    (local.get $s)))
(assert_return (invoke "walk" (i32.const 1) (i32.const 65530) (i32.const 65532)) (i32.const 1))
(assert_return (invoke "walk" (i32.const 1) (i32.const 65530) (i32.const 65533)) (i32.const 2))
(assert_return (invoke "walk" (i32.const 1) (i32.const 65530) (i32.const 65534)) (i32.const 3))
(assert_return (invoke "walk" (i32.const -1) (i32.const 65530) (i32.const 65536)) (i32.const 2))
(assert_return (invoke "walk" (i32.const 2) (i32.const 65536) (i32.const 65536)) (i32.const 2))
(assert_trap (invoke "walk" (i32.const 1) (i32.const 65535) (i32.const 65537)) "out of bounds memory access")

;; An eight-way state switch with an interior default alias.
;; Observe the next state after a second dispatch and preserve repeated targets.
(module
  (func (export "advance") (param $state i32) (param $steps i32) (result i32)
    (loop $next
      (block $done
        (block $default
          (block $zero
            (block $two
              (block $three
                (block $six
                  (br_table $zero $default $two $three $zero $two $six
                    $three $default (local.get $state)))
                (local.set $state (i32.const 0))
                (br $done))
              (local.set $state (i32.const 6))
              (br $done))
            (local.set $state (i32.const 3))
            (br $done))
          (local.set $state (i32.const 2))
          (br $done))
        (local.set $state (i32.const 99)))
      (br_if $next (local.tee $steps (i32.sub (local.get $steps) (i32.const 1)))))
    (local.get $state)))
(assert_return (invoke "advance" (i32.const 0) (i32.const 2)) (i32.const 3))
(assert_return (invoke "advance" (i32.const 1) (i32.const 2)) (i32.const 99))
(assert_return (invoke "advance" (i32.const 2) (i32.const 2)) (i32.const 6))
(assert_return (invoke "advance" (i32.const 3) (i32.const 2)) (i32.const 0))
(assert_return (invoke "advance" (i32.const 4) (i32.const 2)) (i32.const 3))
(assert_return (invoke "advance" (i32.const 5) (i32.const 2)) (i32.const 6))
(assert_return (invoke "advance" (i32.const 6) (i32.const 2)) (i32.const 2))
(assert_return (invoke "advance" (i32.const 7) (i32.const 2)) (i32.const 0))
(assert_return (invoke "advance" (i32.const 8) (i32.const 2)) (i32.const 99))
(assert_return (invoke "advance" (i32.const -1) (i32.const 2)) (i32.const 99))
(assert_return (invoke "advance" (i32.const 6) (i32.const 10000)) (i32.const 6))
