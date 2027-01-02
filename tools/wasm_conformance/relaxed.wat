(module
  (memory 1)
  (func (export "run") (result i32)
    i32.const 0 i32.const 21 i32.const 16 memory.fill
    i32.const 0 v128.load i32.const 7 i8x16.splat i8x16.relaxed_swizzle
    i32.const 21 i8x16.splat i8x16.add i8x16.extract_lane_u 3))
