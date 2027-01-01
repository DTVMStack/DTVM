;; Comprehensive WebAssembly 2.0 non-trapping float-to-int (0xFC 0x00..0x07) tests.

(module
  (func (export "i32_trunc_sat_f32_s") (param f32) (result i32)
    (i32.trunc_sat_f32_s (local.get 0)))
  (func (export "i32_trunc_sat_f32_u") (param f32) (result i32)
    (i32.trunc_sat_f32_u (local.get 0)))
  (func (export "i32_trunc_sat_f64_s") (param f64) (result i32)
    (i32.trunc_sat_f64_s (local.get 0)))
  (func (export "i32_trunc_sat_f64_u") (param f64) (result i32)
    (i32.trunc_sat_f64_u (local.get 0)))
  (func (export "i64_trunc_sat_f32_s") (param f32) (result i64)
    (i64.trunc_sat_f32_s (local.get 0)))
  (func (export "i64_trunc_sat_f32_u") (param f32) (result i64)
    (i64.trunc_sat_f32_u (local.get 0)))
  (func (export "i64_trunc_sat_f64_s") (param f64) (result i64)
    (i64.trunc_sat_f64_s (local.get 0)))
  (func (export "i64_trunc_sat_f64_u") (param f64) (result i64)
    (i64.trunc_sat_f64_u (local.get 0)))

  ;; Ensure local register value is preserved after i64.trunc_sat_f64_u large path
  ;; and verify PrepareInterpreter sliding window resets safely on 0xFC inside loops.
  (func (export "loop_trunc_sat_u64") (param $x f64) (param $n i64) (result i64)
    (local $i i64)
    (local $acc i64)
    (loop $L
      (local.set $acc (i64.add (local.get $acc) (i64.trunc_sat_f64_u (local.get $x))))
      (local.set $i (i64.add (local.get $i) (i64.const 1)))
      (br_if $L (i64.lt_u (local.get $i) (local.get $n)))
    )
    (local.get $acc)
  )

  ;; Exercise I64_GE_U_BR_IF (reassigned to 0x12) alongside 0xFC in the same loop.
  (func (export "loop_ge_u_with_fc") (param $x f64) (param $limit i64) (result i64)
    (local $i i64)
    (local $acc i64)
    (block $done
      (loop $L
        (br_if $done (i64.ge_u (local.get $i) (local.get $limit)))
        (local.set $acc (i64.add (local.get $acc) (i64.trunc_sat_f64_s (local.get $x))))
        (local.set $i (i64.add (local.get $i) (i64.const 1)))
        (br $L)
      )
    )
    (local.get $acc)
  )

  ;; Dead code after return containing 0xFC tests skipCurrentBlock.
  (func (export "dead_fc_after_return") (param f64) (result i32)
    (return (i32.trunc_sat_f64_s (local.get 0)))
    (i32.trunc_sat_f64_u (local.get 0))
  )
)

;; i32.trunc_sat_f32_s
(assert_return (invoke "i32_trunc_sat_f32_s" (f32.const 0.0)) (i32.const 0))
(assert_return (invoke "i32_trunc_sat_f32_s" (f32.const -0.0)) (i32.const 0))
(assert_return (invoke "i32_trunc_sat_f32_s" (f32.const nan)) (i32.const 0))
(assert_return (invoke "i32_trunc_sat_f32_s" (f32.const -nan)) (i32.const 0))
(assert_return (invoke "i32_trunc_sat_f32_s" (f32.const nan:0x200001)) (i32.const 0))
(assert_return (invoke "i32_trunc_sat_f32_s" (f32.const inf)) (i32.const 0x7fffffff))
(assert_return (invoke "i32_trunc_sat_f32_s" (f32.const -inf)) (i32.const 0x80000000))
(assert_return (invoke "i32_trunc_sat_f32_s" (f32.const 0x1p31)) (i32.const 0x7fffffff))
(assert_return (invoke "i32_trunc_sat_f32_s" (f32.const -0x1p31)) (i32.const 0x80000000))
(assert_return (invoke "i32_trunc_sat_f32_s" (f32.const 2147483520.0)) (i32.const 2147483520))
(assert_return (invoke "i32_trunc_sat_f32_s" (f32.const -2147483904.0)) (i32.const 0x80000000))
(assert_return (invoke "i32_trunc_sat_f32_s" (f32.const -0.9)) (i32.const 0))
(assert_return (invoke "i32_trunc_sat_f32_s" (f32.const 42.75)) (i32.const 42))
(assert_return (invoke "i32_trunc_sat_f32_s" (f32.const -42.75)) (i32.const -42))

;; i32.trunc_sat_f32_u
(assert_return (invoke "i32_trunc_sat_f32_u" (f32.const 0.0)) (i32.const 0))
(assert_return (invoke "i32_trunc_sat_f32_u" (f32.const -0.0)) (i32.const 0))
(assert_return (invoke "i32_trunc_sat_f32_u" (f32.const -0.5)) (i32.const 0))
(assert_return (invoke "i32_trunc_sat_f32_u" (f32.const -1.0)) (i32.const 0))
(assert_return (invoke "i32_trunc_sat_f32_u" (f32.const nan)) (i32.const 0))
(assert_return (invoke "i32_trunc_sat_f32_u" (f32.const -inf)) (i32.const 0))
(assert_return (invoke "i32_trunc_sat_f32_u" (f32.const inf)) (i32.const 0xffffffff))
(assert_return (invoke "i32_trunc_sat_f32_u" (f32.const 0x1p31)) (i32.const 0x80000000))
(assert_return (invoke "i32_trunc_sat_f32_u" (f32.const 4294967040.0)) (i32.const 4294967040))
(assert_return (invoke "i32_trunc_sat_f32_u" (f32.const 0x1p32)) (i32.const 0xffffffff))

;; i32.trunc_sat_f64_s
(assert_return (invoke "i32_trunc_sat_f64_s" (f64.const 0.0)) (i32.const 0))
(assert_return (invoke "i32_trunc_sat_f64_s" (f64.const -0.0)) (i32.const 0))
(assert_return (invoke "i32_trunc_sat_f64_s" (f64.const nan)) (i32.const 0))
(assert_return (invoke "i32_trunc_sat_f64_s" (f64.const -nan)) (i32.const 0))
(assert_return (invoke "i32_trunc_sat_f64_s" (f64.const inf)) (i32.const 0x7fffffff))
(assert_return (invoke "i32_trunc_sat_f64_s" (f64.const -inf)) (i32.const 0x80000000))
(assert_return (invoke "i32_trunc_sat_f64_s" (f64.const 2147483647.9999998)) (i32.const 0x7fffffff))
(assert_return (invoke "i32_trunc_sat_f64_s" (f64.const 0x1p31)) (i32.const 0x7fffffff))
(assert_return (invoke "i32_trunc_sat_f64_s" (f64.const -0x1p31)) (i32.const 0x80000000))
(assert_return (invoke "i32_trunc_sat_f64_s" (f64.const -2147483648.9999998)) (i32.const 0x80000000))

;; i32.trunc_sat_f64_u
(assert_return (invoke "i32_trunc_sat_f64_u" (f64.const 0.0)) (i32.const 0))
(assert_return (invoke "i32_trunc_sat_f64_u" (f64.const -0.0)) (i32.const 0))
(assert_return (invoke "i32_trunc_sat_f64_u" (f64.const -0.9999999)) (i32.const 0))
(assert_return (invoke "i32_trunc_sat_f64_u" (f64.const -1.0)) (i32.const 0))
(assert_return (invoke "i32_trunc_sat_f64_u" (f64.const nan)) (i32.const 0))
(assert_return (invoke "i32_trunc_sat_f64_u" (f64.const -inf)) (i32.const 0))
(assert_return (invoke "i32_trunc_sat_f64_u" (f64.const inf)) (i32.const 0xffffffff))
(assert_return (invoke "i32_trunc_sat_f64_u" (f64.const 0x1p31)) (i32.const 0x80000000))
(assert_return (invoke "i32_trunc_sat_f64_u" (f64.const 4294967295.9999995)) (i32.const 0xffffffff))
(assert_return (invoke "i32_trunc_sat_f64_u" (f64.const 0x1p32)) (i32.const 0xffffffff))

;; i64.trunc_sat_f32_s
(assert_return (invoke "i64_trunc_sat_f32_s" (f32.const 0.0)) (i64.const 0))
(assert_return (invoke "i64_trunc_sat_f32_s" (f32.const -0.0)) (i64.const 0))
(assert_return (invoke "i64_trunc_sat_f32_s" (f32.const nan)) (i64.const 0))
(assert_return (invoke "i64_trunc_sat_f32_s" (f32.const inf)) (i64.const 0x7fffffffffffffff))
(assert_return (invoke "i64_trunc_sat_f32_s" (f32.const -inf)) (i64.const 0x8000000000000000))
(assert_return (invoke "i64_trunc_sat_f32_s" (f32.const -0x1p63)) (i64.const 0x8000000000000000))
(assert_return (invoke "i64_trunc_sat_f32_s" (f32.const 0x1p63)) (i64.const 0x7fffffffffffffff))
;; 0x1p63 - 1 ULP in binary32 (0x5effffff) = 9223371487098961920
(assert_return (invoke "i64_trunc_sat_f32_s" (f32.const 9223371487098961920.0)) (i64.const 9223371487098961920))

;; i64.trunc_sat_f32_u
(assert_return (invoke "i64_trunc_sat_f32_u" (f32.const 0.0)) (i64.const 0))
(assert_return (invoke "i64_trunc_sat_f32_u" (f32.const -0.0)) (i64.const 0))
(assert_return (invoke "i64_trunc_sat_f32_u" (f32.const -0.5)) (i64.const 0))
(assert_return (invoke "i64_trunc_sat_f32_u" (f32.const nan)) (i64.const 0))
(assert_return (invoke "i64_trunc_sat_f32_u" (f32.const -inf)) (i64.const 0))
(assert_return (invoke "i64_trunc_sat_f32_u" (f32.const inf)) (i64.const 0xffffffffffffffff))
(assert_return (invoke "i64_trunc_sat_f32_u" (f32.const 0x1p63)) (i64.const 0x8000000000000000))
(assert_return (invoke "i64_trunc_sat_f32_u" (f32.const 0x1p64)) (i64.const 0xffffffffffffffff))
;; 0x1p64 - 1 ULP in binary32 (0x5f7fffff) = 18446742974197923840
(assert_return (invoke "i64_trunc_sat_f32_u" (f32.const 18446742974197923840.0)) (i64.const 18446742974197923840))

;; i64.trunc_sat_f64_s
(assert_return (invoke "i64_trunc_sat_f64_s" (f64.const 0.0)) (i64.const 0))
(assert_return (invoke "i64_trunc_sat_f64_s" (f64.const -0.0)) (i64.const 0))
(assert_return (invoke "i64_trunc_sat_f64_s" (f64.const nan)) (i64.const 0))
(assert_return (invoke "i64_trunc_sat_f64_s" (f64.const inf)) (i64.const 0x7fffffffffffffff))
(assert_return (invoke "i64_trunc_sat_f64_s" (f64.const -inf)) (i64.const 0x8000000000000000))
(assert_return (invoke "i64_trunc_sat_f64_s" (f64.const -0x1p63)) (i64.const 0x8000000000000000))
(assert_return (invoke "i64_trunc_sat_f64_s" (f64.const 0x1p63)) (i64.const 0x7fffffffffffffff))
;; 0x1p63 - 1 ULP in binary64 (0x43dfffffffffffff) = 9223372036854774784
(assert_return (invoke "i64_trunc_sat_f64_s" (f64.const 9223372036854774784.0)) (i64.const 9223372036854774784))

;; i64.trunc_sat_f64_u
(assert_return (invoke "i64_trunc_sat_f64_u" (f64.const 0.0)) (i64.const 0))
(assert_return (invoke "i64_trunc_sat_f64_u" (f64.const -0.0)) (i64.const 0))
(assert_return (invoke "i64_trunc_sat_f64_u" (f64.const -0.5)) (i64.const 0))
(assert_return (invoke "i64_trunc_sat_f64_u" (f64.const nan)) (i64.const 0))
(assert_return (invoke "i64_trunc_sat_f64_u" (f64.const -inf)) (i64.const 0))
(assert_return (invoke "i64_trunc_sat_f64_u" (f64.const inf)) (i64.const 0xffffffffffffffff))
(assert_return (invoke "i64_trunc_sat_f64_u" (f64.const 0x1p63)) (i64.const 0x8000000000000000))
(assert_return (invoke "i64_trunc_sat_f64_u" (f64.const 0x1p64)) (i64.const 0xffffffffffffffff))
;; 0x1p64 - 1 ULP in binary64 (0x43efffffffffffff) = 18446744073709549568
(assert_return (invoke "i64_trunc_sat_f64_u" (f64.const 18446744073709549568.0)) (i64.const 18446744073709549568))

;; Loop and prepared-body interaction tests
(assert_return (invoke "loop_trunc_sat_u64" (f64.const 0x1p63) (i64.const 2)) (i64.const 0))
(assert_return (invoke "loop_trunc_sat_u64" (f64.const 0x1p63) (i64.const 3)) (i64.const 0x8000000000000000))
(assert_return (invoke "loop_ge_u_with_fc" (f64.const 10.5) (i64.const 5)) (i64.const 50))
(assert_return (invoke "dead_fc_after_return" (f64.const 1e20)) (i32.const 0x7fffffff))

;; Put constants in the function body so JITs see literal operands, not parameters.
(module
  (func (export "i32_f32_s") (result i32)
    (i32.trunc_sat_f32_s (f32.const -0x1p31)))
  (func (export "i32_f32_u") (result i32)
    (i32.trunc_sat_f32_u (f32.const inf)))
  (func (export "i32_f64_s") (result i32)
    (i32.trunc_sat_f64_s (f64.const 0x1p31)))
  (func (export "i32_f64_u") (result i32)
    (i32.trunc_sat_f64_u (f64.const -42.75)))
  (func (export "i64_f32_s") (result i64)
    (i64.trunc_sat_f32_s (f32.const -inf)))
  (func (export "i64_f32_u") (result i64)
    (i64.trunc_sat_f32_u (f32.const nan:0x1)))
  (func (export "i64_f64_s") (result i64)
    (i64.trunc_sat_f64_s (f64.const 0x1p63)))
  (func (export "i64_f64_u") (result i64)
    (i64.trunc_sat_f64_u (f64.const 0x1.fffffffffffffp63)))
)

(assert_return (invoke "i32_f32_s") (i32.const 0x80000000))
(assert_return (invoke "i32_f32_u") (i32.const 0xffffffff))
(assert_return (invoke "i32_f64_s") (i32.const 0x7fffffff))
(assert_return (invoke "i32_f64_u") (i32.const 0))
(assert_return (invoke "i64_f32_s") (i64.const 0x8000000000000000))
(assert_return (invoke "i64_f32_u") (i64.const 0))
(assert_return (invoke "i64_f64_s") (i64.const 0x7fffffffffffffff))
(assert_return (invoke "i64_f64_u") (i64.const 0xfffffffffffff800))

;; Non-trapping conversions still require the exact source type.
(assert_invalid
  (module (func (result i32) (i32.trunc_sat_f32_s (f64.const 0))))
  "type mismatch")
(assert_invalid
  (module (func (result i32) (i32.trunc_sat_f32_u (f64.const 0))))
  "type mismatch")
(assert_invalid
  (module (func (result i32) (i32.trunc_sat_f64_s (f32.const 0))))
  "type mismatch")
(assert_invalid
  (module (func (result i32) (i32.trunc_sat_f64_u (f32.const 0))))
  "type mismatch")
(assert_invalid
  (module (func (result i64) (i64.trunc_sat_f32_s (f64.const 0))))
  "type mismatch")
(assert_invalid
  (module (func (result i64) (i64.trunc_sat_f32_u (f64.const 0))))
  "type mismatch")
(assert_invalid
  (module (func (result i64) (i64.trunc_sat_f64_s (f32.const 0))))
  "type mismatch")
(assert_invalid
  (module (func (result i64) (i64.trunc_sat_f64_u (f32.const 0))))
  "type mismatch")

;; No implicit extension or narrowing of the integer result.
(assert_invalid
  (module (func (result i64) (i32.trunc_sat_f32_s (f32.const 0))))
  "type mismatch")
(assert_invalid
  (module (func (result i32) (i64.trunc_sat_f64_u (f64.const 0))))
  "type mismatch")
