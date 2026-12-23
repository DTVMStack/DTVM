;; WebAssembly mutable-globals proposal tests (gated by WasmFeatures::MutableGlobals).
;; Note: DTVM does not yet perform cross-module runtime global linking or allow
;; global.get/global.set of imported globals inside function bodies; those stay
;; rejected with UnsupportedImport. This suite covers mutable global exports,
;; mutable global import loading, immutable-imported-global const-expr
;; initialization (including GlobalIdx >= NumInternalGlobals), and validation.

;; Internal mutable globals can be exported and mutated across all engines.
(module
  (global $mi32 (export "mi32") (mut i32) (i32.const 10))
  (global $mi64 (export "mi64") (mut i64) (i64.const 1000000000000))
  (global $mf32 (export "mf32") (mut f32) (f32.const 1.5))
  (global $mf64 (export "mf64") (mut f64) (f64.const -2.25))

  (func (export "get_i32") (result i32) (global.get $mi32))
  (func (export "set_i32") (param i32) (global.set $mi32 (local.get 0)))
  (func (export "get_i64") (result i64) (global.get $mi64))
  (func (export "set_i64") (param i64) (global.set $mi64 (local.get 0)))
  (func (export "get_f32") (result f32) (global.get $mf32))
  (func (export "set_f32") (param f32) (global.set $mf32 (local.get 0)))
  (func (export "get_f64") (result f64) (global.get $mf64))
  (func (export "set_f64") (param f64) (global.set $mf64 (local.get 0)))
)

(assert_return (invoke "get_i32") (i32.const 10))
(assert_return (invoke "set_i32" (i32.const -42)))
(assert_return (invoke "get_i32") (i32.const -42))

(assert_return (invoke "get_i64") (i64.const 1000000000000))
(assert_return (invoke "set_i64" (i64.const -9876543210123)))
(assert_return (invoke "get_i64") (i64.const -9876543210123))

(assert_return (invoke "get_f32") (f32.const 1.5))
(assert_return (invoke "set_f32" (f32.const -0.0)))
(assert_return (invoke "get_f32") (f32.const -0.0))

(assert_return (invoke "get_f64") (f64.const -2.25))
(assert_return (invoke "set_f64" (f64.const 3.5)))
(assert_return (invoke "get_f64") (f64.const 3.5))

;; Importing mutable globals is permitted when MutableGlobals is enabled.
(module
  (import "env" "mut_i32" (global (mut i32)))
  (import "env" "mut_i64" (global (mut i64)))
  (import "env" "mut_f32" (global (mut f32)))
  (import "env" "mut_f64" (global (mut f64)))
  (global (export "ok") i32 (i32.const 1))
  (func (export "ping") (result i32) (i32.const 42))
)

(assert_return (invoke "ping") (i32.const 42))

;; Regression test for Instantiator::instantiateGlobals bug:
;; referencing imported immutable GlobalIdx >= NumInternalGlobals must read
;; from Inst.Globals/Inst.GlobalVarData rather than Mod.InternalGlobalTable.
(module
  (import "env" "g0" (global i32))
  (import "env" "g1" (global i64))
  (global $from_g1 i64 (global.get 1))
  (func (export "get_from_g1") (result i64) (global.get $from_g1))
)

(assert_return (invoke "get_from_g1") (i64.const 0))

(module
  (import "env" "g0" (global i32))
  (import "env" "g1" (global i64))
  (import "env" "g2" (global f32))
  (import "env" "g3" (global f64))
  (global $from_g3 f64 (global.get 3))
  (func (export "get_from_g3") (result f64) (global.get $from_g3))
)

(assert_return (invoke "get_from_g3") (f64.const 0.0))

;; Invalid: mutable imported global cannot be read in a constant expression.
(assert_invalid
  (module
    (import "env" "m" (global (mut i32)))
    (global i32 (global.get 0))
  )
  "constant expression required"
)

(assert_invalid
  (module
    (import "env" "m" (global (mut i32)))
    (memory 1)
    (data (global.get 0) "x")
  )
  "constant expression required"
)

(assert_invalid
  (module
    (import "env" "m" (global (mut i32)))
    (table 1 funcref)
    (elem (global.get 0))
  )
  "constant expression required"
)

;; Invalid: internal global cannot be referenced in a global initializer.
(assert_invalid
  (module
    (global $a i32 (i32.const 1))
    (global $b i32 (global.get $a))
  )
  "unknown global"
)

;; Invalid: type mismatch on imported immutable global in const expr.
(assert_invalid
  (module
    (import "env" "g" (global i64))
    (global i32 (global.get 0))
  )
  "type mismatch"
)

;; Invalid: global.set on immutable internal global.
(assert_invalid
  (module
    (global i32 (i32.const 0))
    (func (global.set 0 (i32.const 1)))
  )
  "global is immutable"
)

;; Malformed: invalid mutability bytes on imported and internal globals.
(assert_malformed
  (module binary
    "\00\61\73\6d\01\00\00\00\02\0a\01\03\65\6e\76\01\67\03\7f\02"
  )
  "invalid mutability"
)

(assert_malformed
  (module binary
    "\00\61\73\6d\01\00\00\00\02\0a\01\03\65\6e\76\01\67\03\7f\ff"
  )
  "invalid mutability"
)

(assert_malformed
  (module binary
    "\00\61\73\6d\01\00\00\00\06\06\01\7f\02\41\00\0b"
  )
  "invalid mutability"
)

(assert_malformed
  (module binary
    "\00\61\73\6d\01\00\00\00\06\06\01\7f\ff\41\00\0b"
  )
  "invalid mutability"
)
