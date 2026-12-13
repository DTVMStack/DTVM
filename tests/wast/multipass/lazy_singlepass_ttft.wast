;; Exercises on-demand Lazy Singlepass (>= 64 internal functions on Linux x64)
;; and Multipass Lazy: direct call chains across uncompiled stubs, call_indirect
;; through stubbed table entries, recursion, register + stack + float argument
;; preservation across the lazy resolver trampoline, repeated calls after atomic
;; stub patching, and traps inside lazily-compiled functions.

(module
  (type $i32_to_i32 (func (param i32) (result i32)))
  (table 4 funcref)
  (elem (i32.const 0) $tbl_add1 $tbl_mul3 $rec_sum $trap_div0)

  ;; 60 padding internal functions (never called) so total internal functions >= 64.
  (func $pad0 (result i32) (i32.const 0))
  (func $pad1 (result i32) (i32.const 1))
  (func $pad2 (result i32) (i32.const 2))
  (func $pad3 (result i32) (i32.const 3))
  (func $pad4 (result i32) (i32.const 4))
  (func $pad5 (result i32) (i32.const 5))
  (func $pad6 (result i32) (i32.const 6))
  (func $pad7 (result i32) (i32.const 7))
  (func $pad8 (result i32) (i32.const 8))
  (func $pad9 (result i32) (i32.const 9))
  (func $pad10 (result i32) (i32.const 10))
  (func $pad11 (result i32) (i32.const 11))
  (func $pad12 (result i32) (i32.const 12))
  (func $pad13 (result i32) (i32.const 13))
  (func $pad14 (result i32) (i32.const 14))
  (func $pad15 (result i32) (i32.const 15))
  (func $pad16 (result i32) (i32.const 16))
  (func $pad17 (result i32) (i32.const 17))
  (func $pad18 (result i32) (i32.const 18))
  (func $pad19 (result i32) (i32.const 19))
  (func $pad20 (result i32) (i32.const 20))
  (func $pad21 (result i32) (i32.const 21))
  (func $pad22 (result i32) (i32.const 22))
  (func $pad23 (result i32) (i32.const 23))
  (func $pad24 (result i32) (i32.const 24))
  (func $pad25 (result i32) (i32.const 25))
  (func $pad26 (result i32) (i32.const 26))
  (func $pad27 (result i32) (i32.const 27))
  (func $pad28 (result i32) (i32.const 28))
  (func $pad29 (result i32) (i32.const 29))
  (func $pad30 (result i32) (i32.const 30))
  (func $pad31 (result i32) (i32.const 31))
  (func $pad32 (result i32) (i32.const 32))
  (func $pad33 (result i32) (i32.const 33))
  (func $pad34 (result i32) (i32.const 34))
  (func $pad35 (result i32) (i32.const 35))
  (func $pad36 (result i32) (i32.const 36))
  (func $pad37 (result i32) (i32.const 37))
  (func $pad38 (result i32) (i32.const 38))
  (func $pad39 (result i32) (i32.const 39))
  (func $pad40 (result i32) (i32.const 40))
  (func $pad41 (result i32) (i32.const 41))
  (func $pad42 (result i32) (i32.const 42))
  (func $pad43 (result i32) (i32.const 43))
  (func $pad44 (result i32) (i32.const 44))
  (func $pad45 (result i32) (i32.const 45))
  (func $pad46 (result i32) (i32.const 46))
  (func $pad47 (result i32) (i32.const 47))
  (func $pad48 (result i32) (i32.const 48))
  (func $pad49 (result i32) (i32.const 49))
  (func $pad50 (result i32) (i32.const 50))
  (func $pad51 (result i32) (i32.const 51))
  (func $pad52 (result i32) (i32.const 52))
  (func $pad53 (result i32) (i32.const 53))
  (func $pad54 (result i32) (i32.const 54))
  (func $pad55 (result i32) (i32.const 55))
  (func $pad56 (result i32) (i32.const 56))
  (func $pad57 (result i32) (i32.const 57))
  (func $pad58 (result i32) (i32.const 58))
  (func $pad59 (result i32) (i32.const 59))

  ;; Direct call chain
  (func $leaf (param $x i32) (result i32)
    (i32.add (i32.mul (local.get $x) (i32.const 7)) (i32.const 5))
  )

  (func $mid (param $x i32) (result i32)
    (i32.add (call $leaf (local.get $x)) (call $leaf (i32.add (local.get $x) (i32.const 1))))
  )

  (func (export "direct_chain") (param $x i32) (result i32)
    (call $mid (local.get $x))
  )

  ;; Table targets for call_indirect
  (func $tbl_add1 (type $i32_to_i32)
    (i32.add (local.get 0) (i32.const 1))
  )

  (func $tbl_mul3 (type $i32_to_i32)
    (i32.mul (local.get 0) (i32.const 3))
  )

  (func $rec_sum (type $i32_to_i32)
    (if (result i32) (i32.le_s (local.get 0) (i32.const 0))
      (then (i32.const 0))
      (else
        (i32.add
          (local.get 0)
          (call $rec_sum (i32.sub (local.get 0) (i32.const 1)))
        )
      )
    )
  )

  (func $trap_div0 (type $i32_to_i32)
    (i32.div_s (i32.const 42) (local.get 0))
  )

  (func (export "indirect_call") (param $idx i32) (param $x i32) (result i32)
    (call_indirect (type $i32_to_i32) (local.get $x) (local.get $idx))
  )

  ;; Many GPR + stack + XMM arguments to verify trampoline register & stack preservation.
  (func $many_args_callee
    (param $a0 i64) (param $a1 i64) (param $a2 i64) (param $a3 i64)
    (param $a4 i64) (param $a5 i64) (param $a6 i64) (param $a7 i64)
    (param $f0 f64) (param $f1 f64) (param $f2 f64) (param $f3 f64)
    (param $f4 f64) (param $f5 f64) (param $f6 f64) (param $f7 f64)
    (param $f8 f64) (param $f9 f64)
    (result f64)
    (f64.add
      (f64.convert_i64_s
        (i64.add
          (i64.add (i64.add (local.get $a0) (local.get $a1))
                   (i64.add (local.get $a2) (local.get $a3)))
          (i64.add (i64.add (local.get $a4) (local.get $a5))
                   (i64.add (local.get $a6) (local.get $a7)))))
      (f64.add
        (f64.add
          (f64.add (f64.add (local.get $f0) (local.get $f1))
                   (f64.add (local.get $f2) (local.get $f3)))
          (f64.add (f64.add (local.get $f4) (local.get $f5))
                   (f64.add (local.get $f6) (local.get $f7))))
        (f64.add (local.get $f8) (local.get $f9))))
  )

  (func (export "many_args") (result f64)
    (call $many_args_callee
      (i64.const 1) (i64.const 2) (i64.const 3) (i64.const 4)
      (i64.const 5) (i64.const 6) (i64.const 7) (i64.const 8)
      (f64.const 0.5) (f64.const 1.5) (f64.const 2.5) (f64.const 3.5)
      (f64.const 4.5) (f64.const 5.5) (f64.const 6.5) (f64.const 7.5)
      (f64.const 8.5) (f64.const 9.5))
  )
)

;; First call triggers lazy stubs; second call hits patched direct jumps.
(assert_return (invoke "direct_chain" (i32.const 3)) (i32.const 59))
(assert_return (invoke "direct_chain" (i32.const 10)) (i32.const 157))
(assert_return (invoke "indirect_call" (i32.const 0) (i32.const 41)) (i32.const 42))
(assert_return (invoke "indirect_call" (i32.const 1) (i32.const 14)) (i32.const 42))
(assert_return (invoke "indirect_call" (i32.const 2) (i32.const 10)) (i32.const 55))
(assert_return (invoke "indirect_call" (i32.const 2) (i32.const 20)) (i32.const 210))
(assert_return (invoke "many_args") (f64.const 86.0))
(assert_return (invoke "many_args") (f64.const 86.0))
(assert_trap (invoke "indirect_call" (i32.const 3) (i32.const 0)) "integer divide by zero")
(assert_return (invoke "indirect_call" (i32.const 3) (i32.const 6)) (i32.const 7))
