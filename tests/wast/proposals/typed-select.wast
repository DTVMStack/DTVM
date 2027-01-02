;; WebAssembly 2.0 typed select (0x1c) tests (gated by WasmFeatures::TypedSelect).

(module
  (func (export "sel_i32") (param i32 i32 i32) (result i32)
    (select (result i32) (local.get 0) (local.get 1) (local.get 2)))

  (func (export "sel_i64") (param i64 i64 i32) (result i64)
    (select (result i64) (local.get 0) (local.get 1) (local.get 2)))

  (func (export "sel_f32") (param f32 f32 i32) (result f32)
    (select (result f32) (local.get 0) (local.get 1) (local.get 2)))

  (func (export "sel_f64") (param f64 f64 i32) (result f64)
    (select (result f64) (local.get 0) (local.get 1) (local.get 2)))

  ;; Ensure compare + SELECT_T is not mis-fused in BytecodeVisitor::handleCompare.
  (func (export "cmp_sel_i32") (param i32 i32 i32 i32) (result i32)
    (local.get 0)
    (local.get 1)
    (local.get 2)
    (local.get 3)
    (i32.lt_s)
    (select (result i32)))

  ;; Ensure SELECT_T inside a loop resets PrepareInterpreter window cleanly.
  (func (export "loop_sel") (param $n i32) (result i32)
    (local $i i32)
    (local $acc i32)
    (loop $L
      (local.set $acc
        (i32.add
          (local.get $acc)
          (select (result i32)
            (i32.const 3)
            (i32.const 1)
            (i32.and (local.get $i) (i32.const 1)))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $L (i32.lt_s (local.get $i) (local.get $n))))
    (local.get $acc))

  ;; Ensure skipCurrentBlock and findBlockAddrSlow skip SELECT_T immediates.
  (func (export "skip_sel") (param $c i32) (result i64)
    (if (result i64) (local.get $c)
      (then
        (unreachable)
        (select (result i32))
        (drop)
        (i64.const 10))
      (else
        (i64.const 99))))

  (func (export "skip_sel_br") (result i32)
    (block (result i32)
      (i32.const 7)
      (br 0)
      (select (result f64))
      (drop)
      (i32.const 8)))
)

(assert_return (invoke "sel_i32" (i32.const 11) (i32.const 22) (i32.const 0)) (i32.const 22))
(assert_return (invoke "sel_i32" (i32.const 11) (i32.const 22) (i32.const 1)) (i32.const 11))
(assert_return (invoke "sel_i32" (i32.const 11) (i32.const 22) (i32.const -1)) (i32.const 11))

(assert_return (invoke "sel_i64" (i64.const 0x100000000) (i64.const -999) (i32.const 0)) (i64.const -999))
(assert_return (invoke "sel_i64" (i64.const 0x100000000) (i64.const -999) (i32.const 42)) (i64.const 0x100000000))

(assert_return (invoke "sel_f32" (f32.const 1.5) (f32.const -0.0) (i32.const 0)) (f32.const -0.0))
(assert_return (invoke "sel_f32" (f32.const 1.5) (f32.const -0.0) (i32.const 1)) (f32.const 1.5))

(assert_return (invoke "sel_f64" (f64.const 2.25) (f64.const -0.0) (i32.const 0)) (f64.const -0.0))
(assert_return (invoke "sel_f64" (f64.const 2.25) (f64.const -0.0) (i32.const 1)) (f64.const 2.25))

(assert_return (invoke "cmp_sel_i32" (i32.const 10) (i32.const 20) (i32.const 1) (i32.const 2)) (i32.const 10))
(assert_return (invoke "cmp_sel_i32" (i32.const 10) (i32.const 20) (i32.const 5) (i32.const 2)) (i32.const 20))

(assert_return (invoke "loop_sel" (i32.const 6)) (i32.const 12))
(assert_return (invoke "skip_sel" (i32.const 0)) (i64.const 99))
(assert_trap (invoke "skip_sel" (i32.const 1)) "unreachable")
(assert_return (invoke "skip_sel_br") (i32.const 7))

;; Non-canonical padded LEB128 length = 1 (\x81\x00) for select_t i32.
(module binary
  "\00\61\73\6d\01\00\00\00\01\08\01\60\03\7f\7f\7f\01\7f\03\02\01\00\07\0e"
  "\01\0a\73\65\6c\5f\70\61\64\64\65\64\00\00\0a\0e\01\0c\00\20\00\20\01\20"
  "\02\1c\81\00\7f\0b"
)

(assert_return (invoke "sel_padded" (i32.const 5) (i32.const 9) (i32.const 1)) (i32.const 5))
(assert_return (invoke "sel_padded" (i32.const 5) (i32.const 9) (i32.const 0)) (i32.const 9))

;; Validation rejections.
(assert_invalid
  (module (func (result f32)
    (select (result f32) (i32.const 1) (i32.const 2) (i32.const 0))))
  "type mismatch"
)

(assert_invalid
  (module (func (result i32)
    (select (result i32) (i32.const 1) (f32.const 2.0) (i32.const 0))))
  "type mismatch"
)

(assert_invalid
  (module (func (result i32)
    (select (result i32) (i32.const 1) (i32.const 2) (i64.const 0))))
  "type mismatch"
)

(assert_invalid
  (module (func (result i32)
    (select (result i32))))
  "type mismatch"
)

;; select_t arity 0
(assert_invalid
  (module binary
    "\00\61\73\6d\01\00\00\00\01\08\01\60\03\7f\7f\7f\01\7f\03\02\01\00\0a"
    "\0c\01\0a\00\20\00\20\01\20\02\1c\00\0b"
  )
  "invalid result arity"
)

;; select_t arity 2
(assert_invalid
  (module binary
    "\00\61\73\6d\01\00\00\00\01\08\01\60\03\7f\7f\7f\01\7f\03\02\01\00\0a"
    "\0e\01\0c\00\20\00\20\01\20\02\1c\02\7f\7f\0b"
  )
  "invalid result arity"
)

;; select_t reference types require matching operands; void is invalid
(assert_invalid
  (module binary
    "\00\61\73\6d\01\00\00\00\01\08\01\60\03\7f\7f\7f\01\7f\03\02\01\00\0a"
    "\0d\01\0b\00\20\00\20\01\20\02\1c\01\70\0b"
  )
  "type mismatch"
)

(assert_invalid
  (module binary
    "\00\61\73\6d\01\00\00\00\01\08\01\60\03\7f\7f\7f\01\7f\03\02\01\00\0a"
    "\0d\01\0b\00\20\00\20\01\20\02\1c\01\6f\0b"
  )
  "type mismatch"
)

(assert_invalid
  (module binary
    "\00\61\73\6d\01\00\00\00\01\08\01\60\03\7f\7f\7f\01\7f\03\02\01\00\0a"
    "\0d\01\0b\00\20\00\20\01\20\02\1c\01\40\0b"
  )
  "invalid value type"
)
