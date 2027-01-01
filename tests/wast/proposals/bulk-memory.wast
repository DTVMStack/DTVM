;; Comprehensive WebAssembly 2.0 bulk-memory operations (0xFC 0x08..0x0E) tests.

(module
  (memory 1 2)
  (data $passive "ABCDEFGH")
  (data $active (i32.const 0) "XYZ")

  (table 8 funcref)
  (elem $epassive func $f10 $f20 $f30 $f40)
  (elem $eactive (i32.const 0) $f100 $f200)

  (func $f10 (result i32) (i32.const 10))
  (func $f20 (result i32) (i32.const 20))
  (func $f30 (result i32) (i32.const 30))
  (func $f40 (result i32) (i32.const 40))
  (func $f100 (result i32) (i32.const 100))
  (func $f200 (result i32) (i32.const 200))

  (type $ret_i32 (func (result i32)))

  (func (export "load8_u") (param i32) (result i32)
    (i32.load8_u (local.get 0)))

  (func (export "fill") (param $d i32) (param $v i32) (param $n i32)
    (memory.fill (local.get $d) (local.get $v) (local.get $n)))

  (func (export "copy") (param $d i32) (param $s i32) (param $n i32)
    (memory.copy (local.get $d) (local.get $s) (local.get $n)))

  (func (export "init_passive") (param $d i32) (param $s i32) (param $n i32)
    (memory.init $passive (local.get $d) (local.get $s) (local.get $n)))

  (func (export "drop_passive")
    (data.drop $passive))

  (func (export "init_active") (param $d i32) (param $s i32) (param $n i32)
    (memory.init $active (local.get $d) (local.get $s) (local.get $n)))

  (func (export "drop_active")
    (data.drop $active))

  (func (export "tinit_passive") (param $d i32) (param $s i32) (param $n i32)
    (table.init $epassive (local.get $d) (local.get $s) (local.get $n)))

  (func (export "tdrop_passive")
    (elem.drop $epassive))

  (func (export "tinit_active") (param $d i32) (param $s i32) (param $n i32)
    (table.init $eactive (local.get $d) (local.get $s) (local.get $n)))

  (func (export "tdrop_active")
    (elem.drop $eactive))

  (func (export "tcopy") (param $d i32) (param $s i32) (param $n i32)
    (table.copy (local.get $d) (local.get $s) (local.get $n)))

  (func (export "call_tbl") (param i32) (result i32)
    (call_indirect (type $ret_i32) (local.get 0)))

  ;; Exercise PrepareInterpreter reset on 0xFC inside a loop.
  (func (export "loop_fill_and_sum") (param $n i32) (result i32)
    (local $i i32)
    (local $sum i32)
    (loop $L
      (memory.fill (i32.const 1024) (local.get $i) (i32.const 4))
      (local.set $sum (i32.add (local.get $sum) (i32.load8_u (i32.const 1024))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $L (i32.lt_u (local.get $i) (local.get $n)))
    )
    (local.get $sum)
  )

  ;; Dead bulk-memory opcodes after return exercise skipCurrentBlock.
  (func (export "dead_bulk_after_return") (result i32)
    (return (i32.const 7))
    (memory.init $passive (i32.const 0) (i32.const 0) (i32.const 1))
    (data.drop $passive)
    (memory.copy (i32.const 0) (i32.const 0) (i32.const 1))
    (memory.fill (i32.const 0) (i32.const 0) (i32.const 1))
    (table.init $epassive (i32.const 0) (i32.const 0) (i32.const 1))
    (elem.drop $epassive)
    (table.copy (i32.const 0) (i32.const 0) (i32.const 1))
    (i32.const 0)
  )
)

;; Active data segment initialized memory and was implicitly dropped.
(assert_return (invoke "load8_u" (i32.const 0)) (i32.const 88)) ;; 'X'
(assert_return (invoke "load8_u" (i32.const 1)) (i32.const 89)) ;; 'Y'
(assert_return (invoke "load8_u" (i32.const 2)) (i32.const 90)) ;; 'Z'
(assert_return (invoke "init_active" (i32.const 0) (i32.const 0) (i32.const 0)))
(assert_trap (invoke "init_active" (i32.const 0) (i32.const 0) (i32.const 1)) "out of bounds memory access")
(assert_trap (invoke "init_active" (i32.const 0) (i32.const 1) (i32.const 0)) "out of bounds memory access")
(assert_return (invoke "drop_active"))

;; memory.fill (including byte truncation and zero-length bounds checks)
(assert_return (invoke "fill" (i32.const 16) (i32.const 0x1242) (i32.const 4)))
(assert_return (invoke "load8_u" (i32.const 16)) (i32.const 0x42))
(assert_return (invoke "load8_u" (i32.const 19)) (i32.const 0x42))
(assert_return (invoke "load8_u" (i32.const 20)) (i32.const 0))
(assert_return (invoke "fill" (i32.const 65536) (i32.const 1) (i32.const 0)))
(assert_trap (invoke "fill" (i32.const 65537) (i32.const 1) (i32.const 0)) "out of bounds memory access")
(assert_trap (invoke "fill" (i32.const 65535) (i32.const 1) (i32.const 2)) "out of bounds memory access")
(assert_return (invoke "load8_u" (i32.const 65535)) (i32.const 0))
(assert_trap (invoke "fill" (i32.const 0xffffffff) (i32.const 1) (i32.const 2)) "out of bounds memory access")

;; memory.init (passive) + repeated use + data.drop
(assert_return (invoke "init_passive" (i32.const 32) (i32.const 0) (i32.const 8)))
(assert_return (invoke "load8_u" (i32.const 32)) (i32.const 65)) ;; 'A'
(assert_return (invoke "load8_u" (i32.const 39)) (i32.const 72)) ;; 'H'
(assert_return (invoke "init_passive" (i32.const 40) (i32.const 2) (i32.const 4)))
(assert_return (invoke "load8_u" (i32.const 40)) (i32.const 67)) ;; 'C'
(assert_return (invoke "load8_u" (i32.const 43)) (i32.const 70)) ;; 'F'
(assert_return (invoke "init_passive" (i32.const 65536) (i32.const 8) (i32.const 0)))
(assert_trap (invoke "init_passive" (i32.const 65537) (i32.const 0) (i32.const 0)) "out of bounds memory access")
(assert_trap (invoke "init_passive" (i32.const 0) (i32.const 9) (i32.const 0)) "out of bounds memory access")
(assert_trap (invoke "init_passive" (i32.const 0) (i32.const 6) (i32.const 3)) "out of bounds memory access")
(assert_return (invoke "load8_u" (i32.const 0)) (i32.const 88))
(assert_trap (invoke "init_passive" (i32.const 65535) (i32.const 0) (i32.const 2)) "out of bounds memory access")
(assert_return (invoke "load8_u" (i32.const 65535)) (i32.const 0))
(assert_return (invoke "drop_passive"))
(assert_return (invoke "drop_passive")) ;; idempotent
(assert_return (invoke "init_passive" (i32.const 0) (i32.const 0) (i32.const 0)))
(assert_trap (invoke "init_passive" (i32.const 0) (i32.const 0) (i32.const 1)) "out of bounds memory access")
(assert_trap (invoke "init_passive" (i32.const 0) (i32.const 1) (i32.const 0)) "out of bounds memory access")

;; memory.copy (non-overlapping, overlapping forward & backward, zero-len OOB)
(assert_return (invoke "copy" (i32.const 64) (i32.const 32) (i32.const 8)))
(assert_return (invoke "load8_u" (i32.const 64)) (i32.const 65))
(assert_return (invoke "load8_u" (i32.const 71)) (i32.const 72))
;; Overlapping backward copy: [64..70) -> [66..72) gives A B A B C D E F
(assert_return (invoke "copy" (i32.const 66) (i32.const 64) (i32.const 6)))
(assert_return (invoke "load8_u" (i32.const 64)) (i32.const 65))
(assert_return (invoke "load8_u" (i32.const 65)) (i32.const 66))
(assert_return (invoke "load8_u" (i32.const 66)) (i32.const 65))
(assert_return (invoke "load8_u" (i32.const 67)) (i32.const 66))
(assert_return (invoke "load8_u" (i32.const 71)) (i32.const 70))
;; Overlapping forward copy: [66..72) -> [64..70) gives A B C D E F E F
(assert_return (invoke "copy" (i32.const 64) (i32.const 66) (i32.const 6)))
(assert_return (invoke "load8_u" (i32.const 64)) (i32.const 65))
(assert_return (invoke "load8_u" (i32.const 69)) (i32.const 70))
(assert_return (invoke "load8_u" (i32.const 70)) (i32.const 69))
(assert_return (invoke "copy" (i32.const 65536) (i32.const 65536) (i32.const 0)))
(assert_trap (invoke "copy" (i32.const 65537) (i32.const 0) (i32.const 0)) "out of bounds memory access")
(assert_trap (invoke "copy" (i32.const 0) (i32.const 65537) (i32.const 0)) "out of bounds memory access")
(assert_trap (invoke "copy" (i32.const 0) (i32.const 65535) (i32.const 2)) "out of bounds memory access")
(assert_return (invoke "load8_u" (i32.const 0)) (i32.const 88))
(assert_trap (invoke "copy" (i32.const 65535) (i32.const 0) (i32.const 2)) "out of bounds memory access")
(assert_return (invoke "load8_u" (i32.const 65535)) (i32.const 0))
(assert_trap (invoke "copy" (i32.const 0xffffffff) (i32.const 0) (i32.const 2)) "out of bounds memory access")

;; Active elem segment initialized table and was implicitly dropped.
(assert_return (invoke "call_tbl" (i32.const 0)) (i32.const 100))
(assert_return (invoke "call_tbl" (i32.const 1)) (i32.const 200))
(assert_return (invoke "tinit_active" (i32.const 0) (i32.const 0) (i32.const 0)))
(assert_trap (invoke "tinit_active" (i32.const 0) (i32.const 0) (i32.const 1)) "undefined element")
(assert_return (invoke "tdrop_active"))

;; Passive elem segment + table.init + elem.drop
(assert_return (invoke "tinit_passive" (i32.const 2) (i32.const 0) (i32.const 4)))
(assert_return (invoke "call_tbl" (i32.const 2)) (i32.const 10))
(assert_return (invoke "call_tbl" (i32.const 3)) (i32.const 20))
(assert_return (invoke "call_tbl" (i32.const 4)) (i32.const 30))
(assert_return (invoke "call_tbl" (i32.const 5)) (i32.const 40))
(assert_return (invoke "tinit_passive" (i32.const 8) (i32.const 4) (i32.const 0)))
(assert_trap (invoke "tinit_passive" (i32.const 9) (i32.const 0) (i32.const 0)) "undefined element")
(assert_trap (invoke "tinit_passive" (i32.const 0) (i32.const 5) (i32.const 0)) "undefined element")
(assert_return (invoke "tdrop_passive"))
(assert_return (invoke "tdrop_passive")) ;; idempotent
(assert_return (invoke "tinit_passive" (i32.const 0) (i32.const 0) (i32.const 0)))
(assert_trap (invoke "tinit_passive" (i32.const 0) (i32.const 0) (i32.const 1)) "undefined element")

;; table.copy overlapping backward and forward + zero-len bounds
(assert_return (invoke "tcopy" (i32.const 3) (i32.const 2) (i32.const 4)))
(assert_return (invoke "call_tbl" (i32.const 2)) (i32.const 10))
(assert_return (invoke "call_tbl" (i32.const 3)) (i32.const 10))
(assert_return (invoke "call_tbl" (i32.const 4)) (i32.const 20))
(assert_return (invoke "call_tbl" (i32.const 5)) (i32.const 30))
(assert_return (invoke "call_tbl" (i32.const 6)) (i32.const 40))
(assert_return (invoke "tcopy" (i32.const 1) (i32.const 3) (i32.const 3)))
(assert_return (invoke "call_tbl" (i32.const 1)) (i32.const 10))
(assert_return (invoke "call_tbl" (i32.const 2)) (i32.const 20))
(assert_return (invoke "call_tbl" (i32.const 3)) (i32.const 30))
(assert_return (invoke "tcopy" (i32.const 8) (i32.const 8) (i32.const 0)))
(assert_trap (invoke "tcopy" (i32.const 9) (i32.const 0) (i32.const 0)) "undefined element")
(assert_trap (invoke "tcopy" (i32.const 0) (i32.const 9) (i32.const 0)) "undefined element")
(assert_trap (invoke "tcopy" (i32.const 6) (i32.const 0) (i32.const 3)) "undefined element")

;; Loops and dead code
(assert_return (invoke "loop_fill_and_sum" (i32.const 5)) (i32.const 10))
(assert_return (invoke "dead_bulk_after_return") (i32.const 7))

;; Active data segment with explicit memory index (flag == 2).
(module
  (memory 1)
  (data (i32.const 4) "OK")
  (func (export "get") (param i32) (result i32) (i32.load8_u (local.get 0)))
)
(assert_return (invoke "get" (i32.const 4)) (i32.const 79))
(assert_return (invoke "get" (i32.const 5)) (i32.const 75))

;; Binary module with explicit flag==2 active data segment.
(module binary
  "\00asm" "\01\00\00\00"
  "\01\06\01\60\01\7f\01\7f"           ;; type (i32) -> (i32)
  "\03\02\01\00"                       ;; func 0
  "\05\03\01\00\01"                    ;; memory 1
  "\07\07\01\03get\00\00"              ;; export "get"
  "\0c\01\01"                          ;; datacount 1
  "\0a\09\01\07\00\20\00\2d\00\00\0b"  ;; (i32.load8_u (local.get 0))
  "\0b\09\01\02\00\41\08\0b\02\48\69"  ;; data flag=2 mem=0 offset=8 "Hi"
)
(assert_return (invoke "get" (i32.const 8)) (i32.const 72))
(assert_return (invoke "get" (i32.const 9)) (i32.const 105))

;; Dropping one passive segment must not affect the other.
(module
  (memory 0 1)
  (data $first "A")
  (data $second "B")
  (func (export "grow_and_init") (result i32)
    (data.drop $first)
    (drop (memory.grow (i32.const 1)))
    (memory.init $second (i32.const 65535) (i32.const 0) (i32.const 1))
    (i32.load8_u (i32.const 65535)))
  (func (export "reuse_first")
    (memory.init $first (i32.const 0) (i32.const 0) (i32.const 1))))
(assert_return (invoke "grow_and_init") (i32.const 66))
(assert_trap (invoke "reuse_first") "out of bounds memory access")

;; data.drop does not require a memory.
(module
  (data $bytes "bytes")
  (func (export "drop") (data.drop $bytes)))
(assert_return (invoke "drop"))
(assert_return (invoke "drop"))

;; Malformed: memory.init without DataCount section.
(assert_malformed
  (module binary
    "\00asm" "\01\00\00\00"
    "\01\04\01\60\00\00"
    "\03\02\01\00"
    "\05\03\01\00\01"
    "\0a\0e\01\0c\00\41\00\41\00\41\00\fc\08\00\00\0b"
    "\0b\03\01\01\00"
  )
  "data count section required"
)

;; Malformed: data.drop without DataCount section.
(assert_malformed
  (module binary
    "\00asm" "\01\00\00\00"
    "\01\04\01\60\00\00"
    "\03\02\01\00"
    "\0a\07\01\05\00\fc\09\00\0b"
    "\0b\03\01\01\00"
  )
  "data count section required"
)

;; Malformed: DataCount=1 with omitted Data section.
(assert_malformed
  (module binary
    "\00asm" "\01\00\00\00"
    "\0c\01\01"
  )
  "data count and data section have inconsistent lengths"
)

;; UINT32_MAX is a count, not an absent section, with or without Data.
(assert_malformed
  (module binary
    "\00asm\01\00\00\00" "\0c\05\ff\ff\ff\ff\0f")
  "data count and data section have inconsistent lengths")
(assert_malformed
  (module binary
    "\00asm\01\00\00\00" "\0c\05\ff\ff\ff\ff\0f" "\0b\03\01\01\00")
  "data count and data section have inconsistent lengths")

(assert_invalid
  (module (data "A") (func (data.drop 1)))
  "unknown data segment")

(assert_invalid
  (module (func (memory.copy (i32.const 0) (i32.const 0) (i32.const 0))))
  "unknown memory")

(assert_invalid
  (module (func (memory.fill (i32.const 0) (i32.const 0) (i32.const 0))))
  "unknown memory")

(assert_invalid
  (module (data "A")
    (func (memory.init 0 (i32.const 0) (i32.const 0) (i32.const 0))))
  "unknown memory")

;; Invalid: out-of-range data segment index in memory.init.
(assert_invalid
  (module binary
    "\00asm" "\01\00\00\00"
    "\01\04\01\60\00\00"
    "\03\02\01\00"
    "\05\03\01\00\01"
    "\0c\01\00"
    "\0a\0e\01\0c\00\41\00\41\00\41\00\fc\08\00\00\0b"
  )
  "unknown data segment"
)

;; Invalid: out-of-range elem segment index in elem.drop.
(assert_invalid
  (module binary
    "\00asm" "\01\00\00\00"
    "\01\04\01\60\00\00"
    "\03\02\01\00"
    "\0a\07\01\05\00\fc\0d\00\0b"
  )
  "unknown elem segment"
)

;; Invalid: unknown 0xFC sub-opcode.
(assert_invalid
  (module binary
    "\00asm" "\01\00\00\00"
    "\01\04\01\60\00\00"
    "\03\02\01\00"
    "\0a\06\01\04\00\fc\7f\0b"
  )
  "unsupported opcode"
)
