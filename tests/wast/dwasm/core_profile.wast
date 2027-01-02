;; Exercise the core table, memory and numeric paths together, including
;; successful execution after a deterministic trap.
(module
  (type $unary (func (param i32) (result i32)))
  (memory 1)
  (data (i32.const 0) "\29")
  (table 1 funcref)
  (elem (i32.const 0) $inc)
  (func $inc (type $unary)
    (i32.add (local.get 0) (i32.const 1)))
  (func (export "run") (param i32) (result i32)
    (call_indirect (type $unary)
      (i32.load8_u (local.get 0)) (i32.const 0))))

(assert_return (invoke "run" (i32.const 0)) (i32.const 42))
(assert_trap (invoke "run" (i32.const 65536))
  "error_code: 90007\nerror_msg: OutOfBoundsMemory")
(assert_return (invoke "run" (i32.const 0)) (i32.const 42))

;; Existing dWasm sign-extension support, not part of the original MVP.
(module
  (func (export "extend") (result i32) (i32.extend8_s (i32.const 255))))
(assert_return (invoke "extend") (i32.const -1))

;; Full-mode features must not silently change dWasm validation.
(assert_invalid (module (func (result i32 i32) i32.const 0 i32.const 1))
  "invalid result arity")
;; Binary fixtures bypass wast2json's --disable-bulk-memory restriction.
(assert_invalid
  (module binary "\00asm\01\00\00\00"
    "\01\05\01\60\01\6f\00") ;; (type (func (param externref)))
  "error_code: 10097\nerror_msg: WasmModuleFormatInvalid")
(assert_invalid (module (func (param v128)))
  "error_code: 10097\nerror_msg: WasmModuleFormatInvalid")
(assert_invalid
  (module binary "\00asm\01\00\00\00"
    "\01\04\01\60\00\00" "\03\02\01\00"
    "\0a\07\01\05\00\d0\70\1a\0b") ;; (func (drop (ref.null func)))
  "error_code: 10097\nerror_msg: WasmModuleFormatInvalid")
(assert_invalid (module (func (drop (v128.const i32x4 0 0 0 0))))
  "error_code: 10097\nerror_msg: WasmModuleFormatInvalid")
(assert_invalid
  (module binary "\00asm\01\00\00\00"
    "\01\04\01\60\00\00" "\03\02\01\00" "\05\03\01\00\01"
    "\0a\0d\01\0b\00\41\00\41\00\41\00\fc\0b\00\0b") ;; memory.fill
  "error_code: 10097\nerror_msg: WasmModuleFormatInvalid")
;; Component header, not a core module.
(assert_malformed (module binary "\00asm\0d\00\01\00")
  "error_code: 10097\nerror_msg: WasmModuleFormatInvalid")
