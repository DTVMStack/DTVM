(component
  (import "wasi:io/poll@0.2.0" (instance $poll
    (export "pollable" (type $p (sub resource)))
    (export "[method]pollable.ready" (func (param "self" (borrow $p)) (result bool)))
    (export "[method]pollable.block" (func (param "self" (borrow $p))))))
  (alias export $poll "pollable" (type $p))
  (import "wasi:clocks/monotonic-clock@0.2.0" (instance $clock
    (export "subscribe-duration" (func (param "when" u64) (result (own $p))))))
  (alias export $clock "subscribe-duration" (func $timer))
  (alias export $poll "[method]pollable.block" (func $block))
  (alias export $poll "[method]pollable.ready" (func $ready))
  (core func $timer (canon lower (func $timer)))
  (core func $block (canon lower (func $block)))
  (core func $ready (canon lower (func $ready)))
  (core func $drop (canon resource.drop $p))
  (core module $guest
    (import "host" "timer" (func $new (param i64) (result i32)))
    (import "host" "block" (func $wait (param i32)))
    (import "host" "ready" (func $test (param i32) (result i32)))
    (import "host" "drop" (func $release (param i32)))
    (func (export "run") (result i32) (local $handle i32)
      i64.const 1000 call $new local.tee $handle call $wait
      local.get $handle call $test i32.eqz
      local.get $handle call $release))
  (core instance $g (instantiate $guest (with "host" (instance
    (export "timer" (func $timer)) (export "block" (func $block))
    (export "ready" (func $ready)) (export "drop" (func $drop))))))
  (alias core export $g "run" (core func $run))
  (func $run (result (result)) (canon lift (core func $run)))
  (instance $cmd (export "run" (func $run)))
  (export "wasi:cli/run@0.2.0" (instance $cmd)))
