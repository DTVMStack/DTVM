;; Reusing base/size must never imply that a call preserves guest data.
(module
  (memory 1 3)
  ;; The loop keeps this call out of the straight-line inliner.
  (func $increment
    (loop
      (i32.store (i32.const 0)
        (i32.add (i32.load (i32.const 0)) (i32.const 1)))))
  (func $nested (call $increment))
  (func (export "mutate") (result i32) (local $n i32)
    (loop $again
      (call $nested)
      (local.set $n (i32.add (local.get $n) (i32.const 1)))
      (if (i32.ne (i32.load (i32.const 0)) (local.get $n))
        (then unreachable))
      (br_if $again (i32.lt_u (local.get $n) (i32.const 100000))))
    (local.get $n))

  ;; A transitive memory.grow invalidates both the size and possibly the base.
  (func $grow (drop (memory.grow (i32.const 1))))
  (func $wrapper (call $grow))
  (func (export "grow") (result i32) (local $n i32)
    (loop $again
      (local.set $n (i32.add (local.get $n) (i32.const 1)))
      (call $wrapper)
      (i32.store (i32.shl (local.get $n) (i32.const 16)) (memory.size))
      (br_if $again (i32.lt_u (local.get $n) (i32.const 2))))
    (i32.load (i32.const 131072))))
(assert_return (invoke "mutate") (i32.const 100000))
(assert_return (invoke "grow") (i32.const 3))

;; Enter a straight-line Tier-0 caller through the table. The direct callee
;; dispatches indirectly, so a leaf summary cannot be assumed at that call.
(module
  (type $op (func))
  (type $run (func (result i32)))
  (memory 1 2)
  (table 2 funcref)
  (elem (i32.const 0) $try_grow $caller)
  (func $try_grow (drop (memory.grow (i32.const 1))))
  (func $dispatch (call_indirect (type $op) (i32.const 0)))
  (func $caller (result i32)
    (call $dispatch)
    (i32.store (i32.const 65536) (memory.size))
    (i32.load (i32.const 65536)))
  (func (export "run") (result i32)
    (call_indirect (type $run) (i32.const 1))))
(assert_return (invoke "run") (i32.const 2))
;; A failed grow must keep the same bounds.
(assert_return (invoke "run") (i32.const 2))
