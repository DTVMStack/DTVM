(module
  ;; The instance occupies x0. Spill adjacent i32 values, then an aligned i64.
  (func (export "spills") (param i32 i32 i32 i32 i32 i32 i32 i32 i32 i64)
    (result i32)
    (i32.add (local.get 6)
      (i32.add (local.get 7)
        (i32.add (local.get 8) (i32.wrap_i64 (local.get 9))))))
  (func (export "dense") (param i32) (result i32)
    (block $default (block $one (block $zero
      (br_table $zero $one $default (local.get 0)))
      (return (i32.const 13)))
      (return (i32.const 23)))
    (i32.const 37))
  (func (export "quiet") (param i32) (result i32)
    (i32.reinterpret_f32 (f32.sub (f32.reinterpret_i32 (local.get 0)) (f32.const 0)))))
