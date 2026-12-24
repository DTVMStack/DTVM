;; WebAssembly mutable-globals proposal tests (gated by WasmFeatures::MutableGlobals).
;; Note: DTVM does not yet perform cross-module runtime global linking, so
;; imported global slots are zero-initialized per instance. This suite covers
;; mutable global exports, mutable global import loading, global.get/global.set
;; on imported globals inside function bodies, immutable-imported-global
;; const-expr initialization (including GlobalIdx >= NumInternalGlobals), and
;; validation.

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

;; Importing mutable globals is permitted when MutableGlobals is enabled, and
;; global.get/global.set work on them inside function bodies across all engines.
(module
  (import "env" "mut_i32" (global $mi32 (mut i32)))
  (import "env" "mut_i64" (global $mi64 (mut i64)))
  (import "env" "mut_f32" (global $mf32 (mut f32)))
  (import "env" "mut_f64" (global $mf64 (mut f64)))
  (global (export "ok") i32 (i32.const 1))

  (func (export "ping") (result i32) (i32.const 42))
  (func (export "get_i32") (result i32) (global.get $mi32))
  (func (export "set_i32") (param i32) (global.set $mi32 (local.get 0)))
  (func (export "get_i64") (result i64) (global.get $mi64))
  (func (export "set_i64") (param i64) (global.set $mi64 (local.get 0)))
  (func (export "get_f32") (result f32) (global.get $mf32))
  (func (export "set_f32") (param f32) (global.set $mf32 (local.get 0)))
  (func (export "get_f64") (result f64) (global.get $mf64))
  (func (export "set_f64") (param f64) (global.set $mf64 (local.get 0)))

  (func $add_to_mi32 (param i32) (result i32)
    (global.set $mi32 (i32.add (global.get $mi32) (local.get 0)))
    (global.get $mi32)
  )
  (func (export "acc_loop_i32") (param $n i32) (result i32)
    (local $i i32)
    (block $exit
      (loop $loop
        (br_if $exit (i32.ge_u (local.get $i) (local.get $n)))
        (drop (call $add_to_mi32 (local.get $i)))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $loop)
      )
    )
    (global.get $mi32)
  )
)

(assert_return (invoke "ping") (i32.const 42))

(assert_return (invoke "get_i32") (i32.const 0))
(assert_return (invoke "set_i32" (i32.const -123456)))
(assert_return (invoke "get_i32") (i32.const -123456))
(assert_return (invoke "set_i32" (i32.const 10)))
(assert_return (invoke "acc_loop_i32" (i32.const 5)) (i32.const 20))
(assert_return (invoke "get_i32") (i32.const 20))

(assert_return (invoke "get_i64") (i64.const 0))
(assert_return (invoke "set_i64" (i64.const -9876543210123)))
(assert_return (invoke "get_i64") (i64.const -9876543210123))

(assert_return (invoke "get_f32") (f32.const 0.0))
(assert_return (invoke "set_f32" (f32.const -0.0)))
(assert_return (invoke "get_f32") (f32.const -0.0))
(assert_return (invoke "set_f32" (f32.const 6.25)))
(assert_return (invoke "get_f32") (f32.const 6.25))

(assert_return (invoke "get_f64") (f64.const 0.0))
(assert_return (invoke "set_f64" (f64.const -123.5)))
(assert_return (invoke "get_f64") (f64.const -123.5))

;; Importing immutable globals and reading them inside function bodies.
(module
  (import "env" "imm_i32" (global $ii32 i32))
  (import "env" "imm_i64" (global $ii64 i64))
  (import "env" "imm_f32" (global $if32 f32))
  (import "env" "imm_f64" (global $if64 f64))

  (func (export "get_i32") (result i32) (global.get $ii32))
  (func (export "get_i64") (result i64) (global.get $ii64))
  (func (export "get_f32") (result f32) (global.get $if32))
  (func (export "get_f64") (result f64) (global.get $if64))
  (func (export "use_i32") (param i32) (result i32)
    (i32.add (global.get $ii32) (local.get 0))
  )
  (func (export "use_i64") (param i64) (result i64)
    (i64.add (global.get $ii64) (local.get 0))
  )
  (func (export "use_f32") (param f32) (result f32)
    (f32.add (global.get $if32) (local.get 0))
  )
  (func (export "use_f64") (param f64) (result f64)
    (f64.add (global.get $if64) (local.get 0))
  )
)

(assert_return (invoke "get_i32") (i32.const 0))
(assert_return (invoke "get_i64") (i64.const 0))
(assert_return (invoke "get_f32") (f32.const 0.0))
(assert_return (invoke "get_f64") (f64.const 0.0))
(assert_return (invoke "use_i32" (i32.const 7)) (i32.const 7))
(assert_return (invoke "use_i64" (i64.const 9000000000)) (i64.const 9000000000))
(assert_return (invoke "use_f32" (f32.const 2.5)) (f32.const 2.5))
(assert_return (invoke "use_f64" (f64.const -4.75)) (f64.const -4.75))

;; Mixed imported (immutable + mutable, interleaved types) and internal globals:
;; verify offsets and global index space never alias across engines.
(module
  (import "env" "imm_f32" (global $if32 f32))
  (import "env" "mut_i64" (global $mi64 (mut i64)))
  (import "env" "imm_i32" (global $ii32 i32))
  (import "env" "mut_f64" (global $mf64 (mut f64)))
  (import "env" "mut_i32" (global $mi32 (mut i32)))
  (import "env" "imm_i64" (global $ii64 i64))
  (import "env" "mut_f32" (global $mf32 (mut f32)))
  (import "env" "imm_f64" (global $if64 f64))

  (global $int_imm_from_imp i64 (global.get $ii64))
  (global $int_mut_i32 (mut i32) (i32.const 11))
  (global $int_mut_i64 (mut i64) (i64.const 2222222222))
  (global $int_mut_f32 (mut f32) (f32.const 3.25))
  (global $int_mut_f64 (mut f64) (f64.const 4.5))

  (func (export "set_all")
    (global.set $mi32 (i32.const -11))
    (global.set $mi64 (i64.const 0x1122334455667788))
    (global.set $mf32 (f32.const -7.5))
    (global.set $mf64 (f64.const 99.125))
    (global.set $int_mut_i32 (i32.const 77))
    (global.set $int_mut_i64 (i64.const -5555555555))
    (global.set $int_mut_f32 (f32.const 8.5))
    (global.set $int_mut_f64 (f64.const -16.75))
  )

  (func (export "get_if32") (result f32) (global.get $if32))
  (func (export "get_ii32") (result i32) (global.get $ii32))
  (func (export "get_ii64") (result i64) (global.get $ii64))
  (func (export "get_if64") (result f64) (global.get $if64))
  (func (export "get_mi32") (result i32) (global.get $mi32))
  (func (export "get_mi64") (result i64) (global.get $mi64))
  (func (export "get_mf32") (result f32) (global.get $mf32))
  (func (export "get_mf64") (result f64) (global.get $mf64))
  (func (export "get_int_imm") (result i64) (global.get $int_imm_from_imp))
  (func (export "get_int_i32") (result i32) (global.get $int_mut_i32))
  (func (export "get_int_i64") (result i64) (global.get $int_mut_i64))
  (func (export "get_int_f32") (result f32) (global.get $int_mut_f32))
  (func (export "get_int_f64") (result f64) (global.get $int_mut_f64))
)

(assert_return (invoke "set_all"))
(assert_return (invoke "get_if32") (f32.const 0.0))
(assert_return (invoke "get_ii32") (i32.const 0))
(assert_return (invoke "get_ii64") (i64.const 0))
(assert_return (invoke "get_if64") (f64.const 0.0))
(assert_return (invoke "get_mi32") (i32.const -11))
(assert_return (invoke "get_mi64") (i64.const 0x1122334455667788))
(assert_return (invoke "get_mf32") (f32.const -7.5))
(assert_return (invoke "get_mf64") (f64.const 99.125))
(assert_return (invoke "get_int_imm") (i64.const 0))
(assert_return (invoke "get_int_i32") (i32.const 77))
(assert_return (invoke "get_int_i64") (i64.const -5555555555))
(assert_return (invoke "get_int_f32") (f32.const 8.5))
(assert_return (invoke "get_int_f64") (f64.const -16.75))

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

;; Invalid: global.set on immutable imported globals across all value types.
(assert_invalid
  (module
    (import "env" "g" (global i32))
    (func (global.set 0 (i32.const 1)))
  )
  "global is immutable"
)

(assert_invalid
  (module
    (import "env" "g" (global i64))
    (func (global.set 0 (i64.const 1)))
  )
  "global is immutable"
)

(assert_invalid
  (module
    (import "env" "g" (global f32))
    (func (global.set 0 (f32.const 1.0)))
  )
  "global is immutable"
)

(assert_invalid
  (module
    (import "env" "g" (global f64))
    (func (global.set 0 (f64.const 1.0)))
  )
  "global is immutable"
)

(assert_invalid
  (module
    (import "env" "g" (global i32))
    (global (mut i32) (i32.const 0))
    (func (global.set 0 (i32.const 1)))
  )
  "global is immutable"
)

;; Invalid: out-of-bounds global index in function body with imported globals.
(assert_invalid
  (module
    (import "env" "g" (global (mut i32)))
    (func (result i32) (global.get 1))
  )
  "unknown global"
)

(assert_invalid
  (module
    (import "env" "g" (global (mut i32)))
    (func (global.set 1 (i32.const 1)))
  )
  "unknown global"
)

;; Invalid: type mismatch on imported global.get and global.set in function body.
(assert_invalid
  (module
    (import "env" "g" (global i64))
    (func (result i32) (global.get 0))
  )
  "type mismatch"
)

(assert_invalid
  (module
    (import "env" "m" (global (mut i64)))
    (func (global.set 0 (i32.const 1)))
  )
  "type mismatch"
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
