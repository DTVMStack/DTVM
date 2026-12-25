;; An arithmetic wrapper does not use memory itself. The caller still has to
;; observe growth and retain its global base after a nested indirect call.
(module
  (type $fn (func (param i32) (result i32)))
  (memory 1 2)
  (global $g (mut i32) (i32.const 5))
  (table 1 funcref)
  (elem (i32.const 0) $grow)
  (func $grow (type $fn)
    (global.set $g (i32.add (global.get $g) (local.get 0)))
    (memory.grow (i32.const 1)))
  (func $wrapper (type $fn)
    (call_indirect (type $fn) (local.get 0) (i32.const 0)))
  (func (export "run") (type $fn) (local $old i32)
    (local.set $old (call $wrapper (local.get 0)))
    (i32.store (i32.const 65536) (global.get $g))
    (i32.add (i32.load (i32.const 65536)) (local.get $old))))
(assert_return (invoke "run" (i32.const 11)) (i32.const 17))
(assert_return (invoke "run" (i32.const 2)) (i32.const 17))
