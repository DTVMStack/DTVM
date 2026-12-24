;; Verify 65536-page (4 GiB) linear memory limit handling.
;; Per the WebAssembly Linear Memory spec, modules may declare up to 65536
;; pages (4 GiB), while >65536 pages are invalid. DTVM represents byte sizes in
;; 32-bit fields (MemorySizeIdx / r12d), so instantiating or growing to >= 2^32
;; bytes fails cleanly instead of aborting or wrapping.
;;
;; Expected error texts use "" so this spec_extra fixture passes under both
;; standard builds (ErrorCode::MmapFailed at instantiation, MemorySizeTooLarge
;; at load) and ZEN_ENABLE_DWASM (which caps VM memory at 256 pages and maps
;; MemorySizeTooLarge to DWasmModuleTooLargeInitMemoryPages / 10099).

(assert_trap
  (module (memory 65536))
  "")

(assert_trap
  (module (memory 65536 65536))
  "")

(assert_invalid
  (module (memory 65537))
  "")

(assert_invalid
  (module (memory 0 65537))
  "")

(module
  (memory 0 65536)
  (func (export "size") (result i32) (memory.size))
  (func (export "grow") (param i32) (result i32) (memory.grow (local.get 0)))
)
(assert_return (invoke "size") (i32.const 0))
(assert_return (invoke "grow" (i32.const 65536)) (i32.const -1))
(assert_return (invoke "size") (i32.const 0))
(assert_return (invoke "grow" (i32.const 1)) (i32.const 0))
(assert_return (invoke "size") (i32.const 1))
(assert_return (invoke "grow" (i32.const 65535)) (i32.const -1))
(assert_return (invoke "size") (i32.const 1))
