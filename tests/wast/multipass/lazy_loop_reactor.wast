;; Deliberately keep an unused function to check lazy publication.
(module
  (func $unused unreachable)
  (func $step (param $x i32) (result i32)
    (local $n i32)
    (local.set $n (i32.const 3))
    (loop $bits
      (if (i32.and (local.get $x) (i32.const 4))
        (then (local.set $x (i32.xor (i32.shl (local.get $x) (i32.const 1)) (i32.const 7))))
        (else (local.set $x (i32.shl (local.get $x) (i32.const 1)))))
      (br_if $bits (local.tee $n (i32.sub (local.get $n) (i32.const 1)))))
    (local.get $x))
  (func (export "mix") (param i32) (result i32)
    (loop (loop (local.set 0 (call $step (local.get 0)))))
    (local.get 0)))
(assert_return (invoke "mix" (i32.const 0)) (i32.const 0))
(assert_return (invoke "mix" (i32.const 1)) (i32.const 15))
(assert_return (invoke "mix" (i32.const 4)) (i32.const 50))

;; A single loop around a helper keeps the background path.
(module
  (func $step (param i32) (result i32) (loop nop) (local.get 0))
  (func (export "mix") (param i32) (result i32)
    (loop (local.set 0 (call $step (local.get 0))))
    (local.get 0)))
(assert_return (invoke "mix" (i32.const 1)) (i32.const 1))

;; Do not execute a trapping expression in the untaken arm.
(module
  (func (export "choose") (param $x i32) (result i32)
    (loop
      (if (i32.and (local.get $x) (i32.const 1))
        (then (local.set $x (i32.div_u (i32.const 1) (i32.const 0))))
        (else (local.set $x (i32.shl (local.get $x) (i32.const 1))))))
    (local.get $x)))
(assert_return (invoke "choose" (i32.const 2)) (i32.const 4))
(assert_trap (invoke "choose" (i32.const 1)) "integer divide by zero")

;; Two loops in the private body trigger a single Tier 0 probe.
(module
  (func $step (param i32) (result i32)
    (loop (local.set 0 (i32.add (local.get 0) (i32.const 3))))
    (loop (local.set 0 (i32.mul (local.get 0) (i32.const 5))))
    (local.get 0))
  (func (export "mix") (param i32) (result i32)
    (loop (loop (local.set 0 (call $step (local.get 0)))))
    (local.get 0)))
(assert_return (invoke "mix" (i32.const 1)) (i32.const 20))
(assert_return (invoke "mix" (i32.const 2)) (i32.const 25))
(assert_return (invoke "mix" (i32.const 3)) (i32.const 30))
