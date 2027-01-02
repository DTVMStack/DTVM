(component
  (core module $m
    (memory 1)
    (func (export "run") (result i32)
      i32.const 0 i32.const 42 i32.const 16 memory.fill
      i32.const 0 v128.load i8x16.extract_lane_u 15))
  (core instance $i (instantiate $m))
  (alias core export $i "run" (core func $run))
  (func (export "run") (result u32) (canon lift (core func $run))))
