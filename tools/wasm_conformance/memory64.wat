(module
  (memory i64 1)
  (func (export "run") (result i32)
    i64.const 3 i32.const 42 i64.const 16 memory.fill
    i64.const 4 i64.const 3 i64.const 16 memory.copy
    i64.const 4 v128.load i8x16.extract_lane_u 15))
