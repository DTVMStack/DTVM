;; A successful comparison must not evaluate the following link load.
(module
  (memory 1)
  (data (i32.const 8) "\20\00\00\00\10\00\00\00")
  (data (i32.const 16) "\21\00\00\00\18\00\00\00")
  (data (i32.const 24) "\22\00\00\00\28\00\00\00")
  (data (i32.const 32) "\01\02\03\04\05")
  (data (i32.const 40) "\23\00\00\00\30\00\00\00")
  (data (i32.const 48) "\24\00\00\00\00\00\00\00")
  ;; At this node the key pointer is valid but the link is out of bounds.
  (data (i32.const 65532) "\20\00\00\00")
  (func (export "find") (param $node i32) (param $key i32) (result i32)
    block $found
      loop $scan
        local.get $node i32.load i32.load8_u
        local.get $key i32.eq br_if $found
        local.get $node i32.load offset=4 local.tee $node br_if $scan
      end
    end
    local.get $node))
(assert_return (invoke "find" (i32.const 8) (i32.const 1)) (i32.const 8))
(assert_return (invoke "find" (i32.const 8) (i32.const 2)) (i32.const 16))
(assert_return (invoke "find" (i32.const 8) (i32.const 3)) (i32.const 24))
(assert_return (invoke "find" (i32.const 8) (i32.const 4)) (i32.const 40))
(assert_return (invoke "find" (i32.const 8) (i32.const 5)) (i32.const 48))
(assert_return (invoke "find" (i32.const 8) (i32.const 6)) (i32.const 0))
(assert_return (invoke "find" (i32.const 16) (i32.const 6)) (i32.const 0))
(assert_return (invoke "find" (i32.const 65532) (i32.const 1)) (i32.const 65532))
(assert_trap (invoke "find" (i32.const 65532) (i32.const 4)) "out of bounds memory access")
