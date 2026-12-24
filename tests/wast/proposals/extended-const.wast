;; WebAssembly 3.0 extended-const proposal tests (i32/i64.{add,sub,mul} in
;; constant expressions, gated by WasmFeatures::ExtendedConst).
;; Uses (module binary ...) so wast2json 1.0.34 needs no extra flags.

;; 1. Pure constant extended-const expressions (folded at load time; preserves
;;    shared mmap initial linear-memory image cache):
;;    globals:
;;      0: i32.add(10, 32) = 42
;;      1: i32.sub(100, 58) = 42
;;      2: i32.mul(6, 7) = 42
;;      3: i32.mul(i32.sub(10, 3), i32.add(4, 2)) = 42
;;      4: i32.add(0x7fffffff, 1) = -2147483648
;;      5: i32.mul(65536, 65536) = 0
;;      6: i64.add(10000000000, 2345678901) = 12345678901
;;      7: i64.sub(500, 700) = -200
;;      8: i64.mul(1000000, 1000000) = 1000000000000
;;      9: i64.add(INT64_MAX, 1) = INT64_MIN
;;     10: i64.mul(0x100000000, 0x100000000) = 0
;;    elem offset: i32.add(1, i32.mul(2, 2)) = 5 -> [77, 88]
;;    data offset: i32.sub(i32.mul(4, 8), 12) = 20 -> "OK"
(module binary
  "\00\61\73\6d\01\00\00\00\01\0e\03\60\00\01\7f\60\00\01\7e\60\01\7f\01\7f"
  "\03\10\0f\00\00\00\00\00\00\01\01\01\01\01\02\00\00\02\04\04\01\70\00\08"
  "\05\04\01\01\01\02\06\87\01\0b\7f\00\41\0a\41\20\6a\0b\7f\00\41\e4\00\41"
  "\3a\6b\0b\7f\00\41\06\41\07\6c\0b\7f\00\41\0a\41\03\6b\41\04\41\02\6a\6c"
  "\0b\7f\00\41\ff\ff\ff\ff\07\41\01\6a\0b\7f\00\41\80\80\04\41\80\80\04\6c"
  "\0b\7e\00\42\80\c8\af\a0\25\42\b5\f0\c0\de\08\7c\0b\7e\00\42\f4\03\42\bc"
  "\05\7d\0b\7e\00\42\c0\84\3d\42\c0\84\3d\7e\0b\7e\00\42\ff\ff\ff\ff\ff\ff"
  "\ff\ff\ff\00\42\01\7c\0b\7e\00\42\80\80\80\80\10\42\80\80\80\80\10\7e\0b"
  "\07\af\01\0d\09\67\5f\69\33\32\5f\61\64\64\00\00\09\67\5f\69\33\32\5f\73"
  "\75\62\00\01\09\67\5f\69\33\32\5f\6d\75\6c\00\02\0c\67\5f\69\33\32\5f\6e"
  "\65\73\74\65\64\00\03\0e\67\5f\69\33\32\5f\61\64\64\5f\77\72\61\70\00\04"
  "\0e\67\5f\69\33\32\5f\6d\75\6c\5f\77\72\61\70\00\05\09\67\5f\69\36\34\5f"
  "\61\64\64\00\06\09\67\5f\69\36\34\5f\73\75\62\00\07\09\67\5f\69\36\34\5f"
  "\6d\75\6c\00\08\0e\67\5f\69\36\34\5f\61\64\64\5f\77\72\61\70\00\09\0e\67"
  "\5f\69\36\34\5f\6d\75\6c\5f\77\72\61\70\00\0a\05\6c\6f\61\64\38\00\0b\08"
  "\63\61\6c\6c\5f\74\61\62\00\0e\09\0e\01\00\41\01\41\02\41\02\6c\6a\0b\02"
  "\0c\0d\0a\54\0f\04\00\23\00\0b\04\00\23\01\0b\04\00\23\02\0b\04\00\23\03"
  "\0b\04\00\23\04\0b\04\00\23\05\0b\04\00\23\06\0b\04\00\23\07\0b\04\00\23"
  "\08\0b\04\00\23\09\0b\04\00\23\0a\0b\07\00\20\00\2d\00\00\0b\05\00\41\cd"
  "\00\0b\05\00\41\d8\00\0b\07\00\20\00\11\00\00\0b\0b\0e\01\00\41\04\41\08"
  "\6c\41\0c\6b\0b\02\4f\4b"
)

(assert_return (invoke "g_i32_add") (i32.const 42))
(assert_return (invoke "g_i32_sub") (i32.const 42))
(assert_return (invoke "g_i32_mul") (i32.const 42))
(assert_return (invoke "g_i32_nested") (i32.const 42))
(assert_return (invoke "g_i32_add_wrap") (i32.const -2147483648))
(assert_return (invoke "g_i32_mul_wrap") (i32.const 0))
(assert_return (invoke "g_i64_add") (i64.const 12345678901))
(assert_return (invoke "g_i64_sub") (i64.const -200))
(assert_return (invoke "g_i64_mul") (i64.const 1000000000000))
(assert_return (invoke "g_i64_add_wrap") (i64.const -9223372036854775808))
(assert_return (invoke "g_i64_mul_wrap") (i64.const 0))
(assert_return (invoke "load8" (i32.const 20)) (i32.const 79)) ;; 'O'
(assert_return (invoke "load8" (i32.const 21)) (i32.const 75)) ;; 'K'
(assert_return (invoke "call_tab" (i32.const 5)) (i32.const 77))
(assert_return (invoke "call_tab" (i32.const 6)) (i32.const 88))

;; 2. Extended-const expressions referencing immutable imported globals
;;    (stored as InitExprKindExtendedConst bytecode slices, evaluated in
;;    Instantiator::evalConstExpr, and skipping the mmap image cache while
;;    preserving overlapping data segment declaration order):
;;    imports: g0 (i32 = 0), g1 (i64 = 0)
;;    globals:
;;      2: i32.add(g0, 17) = 17
;;      3: i64.sub(i64.mul(g1, 3), 5) = -5
;;      4: i32.mul(i32.sub(10, g0), i32.add(g0, 3)) = 30
;;      5: i64.add(g1, 99) = 99
;;    elem offset: i32.add(g0, 2) = 2 -> func returning 91
;;    data[0] at 16: "AAAA", data[1] at i32.add(g0, 17) = 17: "BC" -> "ABCA"
(module binary
  "\00\61\73\6d\01\00\00\00\01\0e\03\60\00\01\7f\60\00\01\7e\60\01\7f\01\7f"
  "\02\15\02\03\65\6e\76\02\67\30\03\7f\00\03\65\6e\76\02\67\31\03\7e\00\03"
  "\08\07\00\01\00\01\02\00\02\04\04\01\70\00\08\05\04\01\01\01\02\06\2b\04"
  "\7f\00\23\00\41\11\6a\0b\7e\00\23\01\42\03\7e\42\05\7d\0b\7f\00\41\0a\23"
  "\00\6b\23\00\41\03\6a\6c\0b\7e\00\23\01\42\e3\00\7c\0b\07\46\06\09\67\5f"
  "\69\33\32\5f\69\6d\70\00\00\09\67\5f\69\36\34\5f\69\6d\70\00\01\0a\67\5f"
  "\69\33\32\5f\69\6d\70\32\00\02\0a\67\5f\69\36\34\5f\69\6d\70\32\00\03\05"
  "\6c\6f\61\64\38\00\04\08\63\61\6c\6c\5f\74\61\62\00\06\09\0a\01\00\23\00"
  "\41\02\6a\0b\01\05\0a\2b\07\04\00\23\02\0b\04\00\23\03\0b\04\00\23\04\0b"
  "\04\00\23\05\0b\07\00\20\00\2d\00\00\0b\05\00\41\db\00\0b\07\00\20\00\11"
  "\00\00\0b\0b\14\02\00\41\10\0b\04\41\41\41\41\00\23\00\41\11\6a\0b\02\42"
  "\43"
)

(assert_return (invoke "g_i32_imp") (i32.const 17))
(assert_return (invoke "g_i64_imp") (i64.const -5))
(assert_return (invoke "g_i32_imp2") (i32.const 30))
(assert_return (invoke "g_i64_imp2") (i64.const 99))
(assert_return (invoke "load8" (i32.const 16)) (i32.const 65)) ;; 'A'
(assert_return (invoke "load8" (i32.const 17)) (i32.const 66)) ;; 'B'
(assert_return (invoke "load8" (i32.const 18)) (i32.const 67)) ;; 'C'
(assert_return (invoke "load8" (i32.const 19)) (i32.const 65)) ;; 'A'
(assert_return (invoke "call_tab" (i32.const 2)) (i32.const 91))

;; 3. Out-of-bounds instantiation traps via extended-const offsets.
;; data offset i32.sub(0, 1) = 0xffffffff
(assert_trap
  (module binary
    "\00\61\73\6d\01\00\00\00\05\03\01\00\01\0b\0a\01\00\41\00\41\01\6b\0b"
    "\01\78"
  )
  "data segment does not fit"
)

;; data offset i32.add(g0, 65536)
(assert_trap
  (module binary
    "\00\61\73\6d\01\00\00\00\02\0b\01\03\65\6e\76\02\67\30\03\7f\00\05\03"
    "\01\00\01\0b\0c\01\00\23\00\41\80\80\04\6a\0b\01\78"
  )
  "data segment does not fit"
)

;; elem offset i32.sub(0, 1) = 0xffffffff
(assert_trap
  (module binary
    "\00\61\73\6d\01\00\00\00\01\04\01\60\00\00\03\02\01\00\04\04\01\70\00"
    "\04\09\0a\01\00\41\00\41\01\6b\0b\01\00\0a\04\01\02\00\0b"
  )
  "elements segment does not fit"
)

;; 4. Validation and DoS-bound rejections.
;; empty const expr
(assert_invalid
  (module binary "\00\61\73\6d\01\00\00\00\06\04\01\7f\00\0b")
  "type mismatch"
)

;; extra value left on stack
(assert_invalid
  (module binary "\00\61\73\6d\01\00\00\00\06\08\01\7f\00\41\01\41\02\0b")
  "type mismatch"
)

;; stack underflow
(assert_invalid
  (module binary "\00\61\73\6d\01\00\00\00\06\07\01\7f\00\41\01\6a\0b")
  "type mismatch"
)

;; operand type mismatch
(assert_invalid
  (module binary "\00\61\73\6d\01\00\00\00\06\09\01\7f\00\41\01\42\02\6a\0b")
  "type mismatch"
)

;; disallowed opcode i32.div_s
(assert_invalid
  (module binary "\00\61\73\6d\01\00\00\00\06\09\01\7f\00\41\04\41\02\6d\0b")
  "constant expression required"
)

;; disallowed float arithmetic f32.add
(assert_invalid
  (module binary
    "\00\61\73\6d\01\00\00\00\06\0f\01\7d\00\43\00\00\80\3f\43\00\00\80\3f"
    "\92\0b"
  )
  "constant expression required"
)

;; mutable imported global inside extended const
(assert_invalid
  (module binary
    "\00\61\73\6d\01\00\00\00\02\0a\01\03\65\6e\76\01\6d\03\7f\01\06\09\01"
    "\7f\00\23\00\41\01\6a\0b"
  )
  "constant expression required"
)

;; internal global inside extended const
(assert_invalid
  (module binary "\00\61\73\6d\01\00\00\00\06\09\01\7f\00\23\00\41\01\6a\0b")
  "unknown global"
)

;; 65 instructions (> MaxExtendedConstOps = 64)
(assert_invalid
  (module binary
    "\00\61\73\6d\01\00\00\00\06\66\01\7f\00\41\00\41\01\6a\41\01\6a\41\01"
    "\6a\41\01\6a\41\01\6a\41\01\6a\41\01\6a\41\01\6a\41\01\6a\41\01\6a\41"
    "\01\6a\41\01\6a\41\01\6a\41\01\6a\41\01\6a\41\01\6a\41\01\6a\41\01\6a"
    "\41\01\6a\41\01\6a\41\01\6a\41\01\6a\41\01\6a\41\01\6a\41\01\6a\41\01"
    "\6a\41\01\6a\41\01\6a\41\01\6a\41\01\6a\41\01\6a\41\01\6a\0b"
  )
  "constant expression required"
)
