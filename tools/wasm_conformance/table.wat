(module
  (type $pair (func (result i32 i32)))
  (table 2 funcref)
  (func $values (type $pair) i32.const 11 i32.const 31)
  (elem (i32.const 0) $values)
  (func (export "run") (result i32)
    i32.const 1 i32.const 0 table.get 0 table.set 0
    i32.const 1 call_indirect (type $pair) i32.add))
