(module
  (memory 1)
  (data $bytes "\2a\12")
  (func (export "run") (result i32)
    i32.const 0 i32.const 0 i32.const 2 memory.init $bytes
    data.drop $bytes
    i32.const 1 i32.const 0 i32.const 2 memory.copy
    i32.const 1 i32.load8_u))
