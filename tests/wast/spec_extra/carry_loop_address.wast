;; The i32 addition wraps before the load. Keep both the counter and the
;; address of the final load observable after the equality-terminated loop.
(module
  (memory 1)
  ;; f32 values 7, 9 and 13. The second stream reads zeroes.
  (data (i32.const 0) "\00\00\e0\40\00\00\10\41\00\00\50\41")
  (func (export "forward") (param $base i32) (param $i i32) (result i32)
    (local $addr i32) (local $sum f32) (local $other i32)
    (local.set $other (i32.const 16384))
    (loop $loop
      (local.set $sum (f32.add
        (f32.add
          (f32.load (local.tee $addr (i32.add (local.get $base) (local.get $i))))
          (f32.load (local.get $other)))
        (local.get $sum)))
      (local.set $other (i32.add (local.get $other) (i32.const 4)))
      (br_if $loop (i32.ne
        (local.tee $i (i32.add (local.get $i) (i32.const 4))) (i32.const 8192))))
    (i32.add (i32.add (i32.trunc_f32_s (local.get $sum)) (local.get $addr)) (local.get $i)))
  (func (export "backward") (param $base i32) (param $i i32) (result i32)
    (local $addr i32) (local $sum f32) (local $other i32)
    (local.set $other (i32.const 16384))
    (loop $loop
      (local.set $sum (f32.add
        (f32.add
          (f32.load (local.tee $addr (i32.add (local.get $base) (local.get $i))))
          (f32.load (local.get $other)))
        (local.get $sum)))
      (local.set $other (i32.add (local.get $other) (i32.const 4)))
      (br_if $loop (i32.ne
        (local.tee $i (i32.sub (local.get $i) (i32.const 4))) (i32.const 8196))))
    (i32.add (i32.add (i32.trunc_f32_s (local.get $sum)) (local.get $addr)) (local.get $i))))

(assert_return (invoke "forward" (i32.const -8188) (i32.const 8188)) (i32.const 8199))
(assert_return (invoke "forward" (i32.const -8180) (i32.const 8180)) (i32.const 8229))
(assert_return (invoke "forward" (i32.const 4) (i32.const -4)) (i32.const 16413))
(assert_return (invoke "forward" (i32.const 57344) (i32.const 8188)) (i32.const 73724))
(assert_return (invoke "forward" (i32.const -8184) (i32.const 8184)) (i32.const 8212))
(assert_return (invoke "backward" (i32.const -8200) (i32.const 8208)) (i32.const 8225))
(assert_return (invoke "backward" (i32.const -8200) (i32.const 8204)) (i32.const 8212))
(assert_trap (invoke "forward" (i32.const 57345) (i32.const 8188)) "out of bounds memory access")
;; Initially equal still executes and eventually traps.
(assert_trap (invoke "forward" (i32.const 0) (i32.const 8192)) "out of bounds memory access")
(assert_trap (invoke "backward" (i32.const -8204) (i32.const 8204)) "out of bounds memory access")

;; Publish the second input of each dot-product iteration. A trap on the
;; first input of the next iteration must leave that last store visible.
(module
  (memory 1)
  (data (i32.const 0) "\00\00\00\00\00\00\00\40\00\00\00\00\00\00\08\40")
  (data (i32.const 128) "\00\00\00\00\00\00\10\40\00\00\00\00\00\00\14\40")
  (func (export "last") (result f64) (f64.load (i32.const 256)))
  (func (export "dot") (param $base i32) (param $i i32) (result f64)
    (local $sum f64) (local $tmp f64) (local $other i32)
    (local.set $other (i32.const 128))
    (loop $loop
      local.get $sum
      local.get $base local.get $i i32.add f64.load
      local.get $other f64.load local.tee $tmp
      i32.const 256 local.get $tmp f64.store
      f64.mul f64.add local.set $sum
      local.get $other i32.const 8 i32.add local.set $other
      local.get $i i32.const 8 i32.add local.tee $i i32.const 16384 i32.ne br_if $loop)
    local.get $sum))

(assert_return (invoke "dot" (i32.const -16376) (i32.const 16376)) (f64.const 8))
(assert_return (invoke "last") (f64.const 4))
(assert_return (invoke "dot" (i32.const -16368) (i32.const 16368)) (f64.const 23))
(assert_return (invoke "last") (f64.const 5))
(assert_trap (invoke "dot" (i32.const 49160) (i32.const 16368)) "out of bounds memory access")
(assert_return (invoke "last") (f64.const 4))
