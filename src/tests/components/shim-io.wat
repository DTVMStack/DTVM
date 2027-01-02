(component
  (import "wasi:io/error@0.2.0" (instance $error
    (export "error" (type (sub resource)))))
  (alias export $error "error" (type $error))
  (import "wasi:io/streams@0.2.0" (instance $streams
    (export "input-stream" (type $i (sub resource)))
    (type $err (variant (case "last-operation-failed" (own $error)) (case "closed")))
    (export "stream-error" (type $e (eq $err)))
    (export "[method]input-stream.read" (func (param "self" (borrow $i)) (param "len" u64)
      (result (result (list u8) (error $e)))))))
  (alias export $streams "input-stream" (type $input))
  (import "wasi:cli/stdin@0.2.0" (instance $stdin
    (export "get-stdin" (func (result (own $input))))))
  (import "wasi:cli/environment@0.2.0" (instance $env
    (export "get-arguments" (func (result (list string))))))
  (core module $guest
    (import "io" "in" (func $in (result i32)))
    (import "io" "read" (func $read (param i32 i64 i32)))
    (import "io" "args" (func $args (param i32)))
    (memory (export "memory") 1 5)
    ;; Force relocation in a runtime without memory mapping.
    (func (export "cabi_realloc") (param i32 i32 i32 i32) (result i32)
      i32.const 1 memory.grow i32.const 16 i32.shl)
    (func (export "run") (result i32)
      i32.const 0 call $args
      i32.const 4 i32.load i32.const 2 i32.ne
      i32.const 0 i32.load i32.load i32.load8_u i32.const 65 i32.ne i32.or
      i32.const 0 i32.load i32.load offset=12 i32.or
      call $in i64.const 4294967296 i32.const 8 call $read
      i32.const 8 i32.load8_u i32.or
      i32.const 16 i32.load i32.const 1 i32.ne i32.or
      i32.const 12 i32.load i32.load8_u i32.const 66 i32.ne i32.or))
  (core module $shim
    (type $read (func (param i32 i64 i32)))
    (type $args (func (param i32)))
    (func (export "0") (type $read)
      local.get 0 local.get 1 local.get 2 i32.const 0 call_indirect (type $read))
    (func (export "1") (type $args)
      local.get 0 i32.const 1 call_indirect (type $args))
    (table (export "$imports") 2 2 funcref))
  (core module $fixup
    (import "" "0" (func $read (param i32 i64 i32)))
    (import "" "1" (func $args (param i32)))
    (import "" "$imports" (table 2 2 funcref))
    (elem (i32.const 0) $read $args))
  (core instance $s (instantiate $shim))
  (alias export $stdin "get-stdin" (func $in))
  (core func $in (canon lower (func $in)))
  (alias core export $s "0" (core func $read))
  (alias core export $s "1" (core func $args))
  (core instance $g (instantiate $guest (with "io" (instance
    (export "in" (func $in)) (export "read" (func $read)) (export "args" (func $args))))))
  (alias core export $g "memory" (core memory $mem))
  (alias core export $s "$imports" (core table $table))
  (alias core export $g "cabi_realloc" (core func $alloc))
  (alias export $streams "[method]input-stream.read" (func $read))
  (core func $lower-read (canon lower (func $read) (memory $mem) (realloc $alloc)))
  (alias export $env "get-arguments" (func $args))
  (core func $lower-args (canon lower (func $args) (memory $mem) (realloc $alloc) string-encoding=utf8))
  (core instance (instantiate $fixup (with "" (instance
    (export "$imports" (table $table))
    (export "0" (func $lower-read)) (export "1" (func $lower-args))))))
  (alias core export $g "run" (core func $run))
  (func $run (result (result)) (canon lift (core func $run)))
  (instance $command (export "run" (func $run)))
  (export "wasi:cli/run@0.2.0" (instance $command)))
