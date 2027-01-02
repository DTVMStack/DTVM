(component
  (core module $m
    (func (export "run") (result i32) i32.const 21 i32.const 2 i32.mul))
  (core instance $i (instantiate $m))
  (alias core export $i "run" (core func $run))
  (func $lift (result u32) (canon lift (core func $run)))
  (component $inner
    (import "input" (func $in (result u32)))
    (export "out" (func $in)))
  (instance $forward (instantiate $inner (with "input" (func $lift))))
  (alias export $forward "out" (func $out))
  (export "run" (func $out)))
