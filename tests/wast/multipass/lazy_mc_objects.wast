(module
  (func $scale (param i32) (result i32)
    (i32.mul (local.get 0) (i32.const 7)))

  (func $first (param i32) (result i32)
    (block $default
      (block $four
        (block $three
          (block $two
            (block $one
              (block $zero
                (br_table $zero $one $two $three $four $default (local.get 0)))
              (return (call $scale (i32.const 10))))
            (return (call $scale (i32.const 11))))
          (return (call $scale (i32.const 12))))
        (return (call $scale (i32.const 13))))
      (return (call $scale (i32.const 14))))
    (call $scale (i32.const 15)))

  (func $second (param i32) (result i32)
    (block $default
      (block $four
        (block $three
          (block $two
            (block $one
              (block $zero
                (br_table $zero $one $two $three $four $default (local.get 0)))
              (return (call $scale (i32.const 20))))
            (return (call $scale (i32.const 21))))
          (return (call $scale (i32.const 22))))
        (return (call $scale (i32.const 23))))
      (return (call $scale (i32.const 24))))
    (call $scale (i32.const 25)))

  (func (export "run") (param i32) (result i32)
    (i32.add (call $first (local.get 0)) (call $second (local.get 0)))))

(assert_return (invoke "run" (i32.const 0)) (i32.const 210))
(assert_return (invoke "run" (i32.const 1)) (i32.const 224))
(assert_return (invoke "run" (i32.const 2)) (i32.const 238))
(assert_return (invoke "run" (i32.const 3)) (i32.const 252))
(assert_return (invoke "run" (i32.const 4)) (i32.const 266))
(assert_return (invoke "run" (i32.const 5)) (i32.const 280))
(assert_return (invoke "run" (i32.const -1)) (i32.const 280))
