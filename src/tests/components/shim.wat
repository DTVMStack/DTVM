(component
  (import "wasi:cli/environment@0.2.0" (instance $env
    (export "get-environment" (func (result (list (tuple string string)))))))
  (core module $guest
    (import "env" "get" (func $get (param i32)))
    (memory (export "memory") 1)
    (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
      unreachable)
    (func (export "run") (result i32)
      i32.const 4 i32.const 1 i32.store
      i32.const 0 call $get
      i32.const 4 i32.load))
  (core module $shim
    (type $t (func (param i32)))
    (func (export "0") (type $t)
      local.get 0 i32.const 0 call_indirect (type $t))
    (table (export "$imports") 1 1 funcref))
  (core module $fixup
    (import "" "0" (func $get (param i32)))
    (import "" "$imports" (table 1 1 funcref))
    (elem (i32.const 0) $get))
  (core instance $s (instantiate $shim))
  (alias core export $s "0" (core func $slot))
  (core instance $g (instantiate $guest (with "env" (instance (export "get" (func $slot))))))
  (alias core export $g "memory" (core memory $mem))
  (alias core export $s "$imports" (core table $table))
  (alias export $env "get-environment" (func $get))
  (alias core export $g "cabi_realloc" (core func $alloc))
  (core func $lower (canon lower (func $get) (memory $mem) (realloc $alloc) string-encoding=utf8))
  (core instance (instantiate $fixup (with "" (instance
    (export "$imports" (table $table)) (export "0" (func $lower))))))
  (alias core export $g "run" (core func $run))
  (func $run (result (result)) (canon lift (core func $run)))
  (instance $command (export "run" (func $run)))
  (export "wasi:cli/run@0.2.0" (instance $command)))
