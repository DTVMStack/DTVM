;; Reverse from a non-null cursor. Each link must be read before it is
;; rewritten, and each rewrite must precede the next possibly faulting read.
(module
  (memory 1)
  (data (i32.const 4) "\08\00\00\00\0c\00\00\00\10\00\00\00\14\00\00\00")
  (data (i32.const 24) "\1c\00\00\00\18\00\00\00")
  (data (i32.const 32) "\24\00\00\00\28\00\00\00\2c\00\00\00\ff\ff\00\00")
  (data (i32.const 48) "\30\00\00\00")
  (data (i32.const 52) "\38\00\00\00\3c\00\00\00")
  (data (i32.const 64) "\44\00\00\00")
  (func (export "reverse") (param $p i32) (result i32)
    (local $save i32) (local $prev i32)
    loop $next
      local.get $p local.tee $save i32.load local.set $p
      local.get $save local.get $prev i32.store
      local.get $save local.set $prev
      local.get $p br_if $next
    end
    local.get $save)
  (func (export "read") (param i32) (result i32) local.get 0 i32.load))
(assert_return (invoke "reverse" (i32.const 20)) (i32.const 20))
(assert_return (invoke "reverse" (i32.const 4)) (i32.const 20))
(assert_return (invoke "read" (i32.const 4)) (i32.const 0))
(assert_return (invoke "read" (i32.const 20)) (i32.const 16))
(assert_return (invoke "reverse" (i32.const 20)) (i32.const 4))
(assert_return (invoke "reverse" (i32.const 64)) (i32.const 68))
(assert_return (invoke "reverse" (i32.const 52)) (i32.const 60))
;; Self-loop and cycle re-read a link after rewriting it.
(assert_return (invoke "reverse" (i32.const 48)) (i32.const 48))
(assert_return (invoke "read" (i32.const 48)) (i32.const 48))
(assert_return (invoke "reverse" (i32.const 24)) (i32.const 24))
(assert_return (invoke "read" (i32.const 24)) (i32.const 28))
(assert_trap (invoke "reverse" (i32.const 32)) "out of bounds memory access")
(assert_return (invoke "read" (i32.const 32)) (i32.const 0))
(assert_return (invoke "read" (i32.const 44)) (i32.const 40))
