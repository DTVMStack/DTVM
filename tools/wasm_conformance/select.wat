(module
  (global $a i32 (i32.add (i32.const 40) (i32.const 2)))
  (func $pair (result i32 i32) global.get $a i32.const 77)
  (func (export "run") (result i32)
    call $pair f32.const 1.9 i32.trunc_sat_f32_s select (result i32)))
