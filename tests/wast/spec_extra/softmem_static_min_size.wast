;; Static minimum memory size SoftMemCheck elimination & wraparound tests.
;; dWasm-compatible (MVP Wasm only, memory <= 256 pages).

;; Module 1: (memory 0) - MinMemBytes == 0, zero checks eliminated.
(module
  (memory 0)

  (func (export "load8_0") (result i32)
    i32.const 0
    i32.load8_u)

  (func (export "load32_0") (result i32)
    i32.const 0
    i32.load)

  (func (export "store32_0") (param i32)
    i32.const 0
    local.get 0
    i32.store)

  (func (export "grow") (param i32) (result i32)
    local.get 0
    memory.grow)

  (func (export "store8_65535") (param i32)
    i32.const 65535
    local.get 0
    i32.store8)

  (func (export "load8_65535") (result i32)
    i32.const 65535
    i32.load8_u)

  (func (export "load8_65536") (result i32)
    i32.const 65536
    i32.load8_u)

  (func (export "load32_65532") (result i32)
    i32.const 65532
    i32.load)

  (func (export "store32_65532") (param i32)
    i32.const 65532
    local.get 0
    i32.store)

  (func (export "load32_65533") (result i32)
    i32.const 65533
    i32.load)

  (func (export "wrap_const_neg1_off1") (result i32)
    i32.const -1
    i32.load8_u offset=1)

  (func (export "wrap_const_0_off_max") (result i32)
    i32.const 0
    i32.load8_u offset=4294967295)

  (func (export "wrap_const_1_off_max") (result i32)
    i32.const 1
    i32.load8_u offset=4294967295)

  (func (export "wrap_dyn_off1") (param i32) (result i32)
    local.get 0
    i32.load8_u offset=1)
)

(assert_trap (invoke "load8_0") "out of bounds memory access")
(assert_trap (invoke "load32_0") "out of bounds memory access")
(assert_trap (invoke "store32_0" (i32.const 42)) "out of bounds memory access")
(assert_trap (invoke "wrap_const_neg1_off1") "out of bounds memory access")
(assert_trap (invoke "wrap_const_0_off_max") "out of bounds memory access")
(assert_trap (invoke "wrap_const_1_off_max") "out of bounds memory access")
(assert_trap (invoke "wrap_dyn_off1" (i32.const -1)) "out of bounds memory access")

(assert_return (invoke "grow" (i32.const 1)) (i32.const 0))
(assert_return (invoke "store32_0" (i32.const 123456)))
(assert_return (invoke "load32_0") (i32.const 123456))
(assert_return (invoke "store8_65535" (i32.const 0xab)))
(assert_return (invoke "load8_65535") (i32.const 0xab))
(assert_return (invoke "store32_65532" (i32.const 0x12345678)))
(assert_return (invoke "load32_65532") (i32.const 0x12345678))
(assert_trap (invoke "load8_65536") "out of bounds memory access")
(assert_trap (invoke "load32_65533") "out of bounds memory access")
(assert_trap (invoke "wrap_const_neg1_off1") "out of bounds memory access")
(assert_trap (invoke "wrap_dyn_off1" (i32.const -1)) "out of bounds memory access")

;; Module 2: (memory 1 3) - static elimination for End <= 65536, dynamic/trap above.
(module
  (memory 1 3)

  (func (export "store8_65535") (param i32)
    i32.const 65535
    local.get 0
    i32.store8)

  (func (export "load8_65535") (result i32)
    i32.const 65535
    i32.load8_u)

  (func (export "store32_65532") (param i32)
    i32.const 65532
    local.get 0
    i32.store)

  (func (export "load32_65532") (result i32)
    i32.const 65532
    i32.load)

  (func (export "store64_65528") (param i64)
    i32.const 65528
    local.get 0
    i64.store)

  (func (export "load64_65528") (result i64)
    i32.const 65528
    i64.load)

  (func (export "store32_65500_off32") (param i32)
    i32.const 65500
    local.get 0
    i32.store offset=32)

  (func (export "load32_65500_off32") (result i32)
    i32.const 65500
    i32.load offset=32)

  (func (export "load8_0_off65535") (result i32)
    i32.const 0
    i32.load8_u offset=65535)

  (func (export "load8_65536") (result i32)
    i32.const 65536
    i32.load8_u)

  (func (export "store8_65536") (param i32)
    i32.const 65536
    local.get 0
    i32.store8)

  (func (export "load32_65533") (result i32)
    i32.const 65533
    i32.load)

  (func (export "store32_65533") (param i32)
    i32.const 65533
    local.get 0
    i32.store)

  (func (export "load64_65529") (result i64)
    i32.const 65529
    i64.load)

  (func (export "load32_65532_off1") (result i32)
    i32.const 65532
    i32.load offset=1)

  (func (export "load8_int32max_m1") (result i32)
    i32.const 0
    i32.load8_u offset=2147483646)

  (func (export "load8_int32max") (result i32)
    i32.const 0
    i32.load8_u offset=2147483647)

  (func (export "load8_signbit") (result i32)
    i32.const -2147483648
    i32.load8_u)

  (func (export "wrap_const_neg1_off1") (result i32)
    i32.const -1
    i32.load8_u offset=1)

  (func (export "wrap_const_neg1_load16") (result i32)
    i32.const -1
    i32.load16_u)

  (func (export "wrap_const_0_off_max") (result i32)
    i32.const 0
    i32.load8_u offset=4294967295)

  (func (export "wrap_const_4_off_wrap") (result i32)
    i32.const 4
    i32.load8_u offset=4294967292)

  (func (export "dyn_load32") (param i32) (result i32)
    local.get 0
    i32.load)

  (func (export "dyn_load8_off1") (param i32) (result i32)
    local.get 0
    i32.load8_u offset=1)

  (func (export "dyn_load32_off65532") (param i32) (result i32)
    local.get 0
    i32.load offset=65532)

  (func (export "dyn_load8_off_int32max") (param i32) (result i32)
    local.get 0
    i32.load8_u offset=2147483647)

  (func (export "dyn_load8_lea_edge") (param i32) (result i32)
    local.get 0
    i32.load8_u offset=2147483637)

  (func (export "grow") (param i32) (result i32)
    local.get 0
    memory.grow)

  (func (export "store32_131068") (param i32)
    i32.const 131068
    local.get 0
    i32.store)

  (func (export "load32_131068") (result i32)
    i32.const 131068
    i32.load)

  (func (export "load32_131069") (result i32)
    i32.const 131069
    i32.load)

  (func (export "load8_131072") (result i32)
    i32.const 131072
    i32.load8_u)
)

;; In-bounds constant accesses at exact page boundary
(assert_return (invoke "store8_65535" (i32.const 0x7f)))
(assert_return (invoke "load8_65535") (i32.const 0x7f))
(assert_return (invoke "load8_0_off65535") (i32.const 0x7f))
(assert_return (invoke "store32_65532" (i32.const 0x13579bdf)))
(assert_return (invoke "load32_65532") (i32.const 0x13579bdf))
(assert_return (invoke "load32_65500_off32") (i32.const 0x13579bdf))
(assert_return (invoke "store32_65500_off32" (i32.const 0x2468ace0)))
(assert_return (invoke "load32_65532") (i32.const 0x2468ace0))
(assert_return (invoke "store64_65528" (i64.const 0x0102030405060708)))
(assert_return (invoke "load64_65528") (i64.const 0x0102030405060708))

;; Out-of-bounds constant accesses
(assert_trap (invoke "load8_65536") "out of bounds memory access")
(assert_trap (invoke "store8_65536" (i32.const 1)) "out of bounds memory access")
(assert_trap (invoke "load32_65533") "out of bounds memory access")
(assert_trap (invoke "store32_65533" (i32.const 1)) "out of bounds memory access")
(assert_trap (invoke "load64_65529") "out of bounds memory access")
(assert_trap (invoke "load32_65532_off1") "out of bounds memory access")
(assert_trap (invoke "load32_131068") "out of bounds memory access")

;; INT32_MAX / sign-bit boundary checks
(assert_trap (invoke "load8_int32max_m1") "out of bounds memory access")
(assert_trap (invoke "load8_int32max") "out of bounds memory access")
(assert_trap (invoke "load8_signbit") "out of bounds memory access")
(assert_trap (invoke "dyn_load8_off_int32max" (i32.const 0)) "out of bounds memory access")
(assert_trap (invoke "dyn_load8_lea_edge" (i32.const 9)) "out of bounds memory access")

;; u32 wraparound checks
(assert_trap (invoke "wrap_const_neg1_off1") "out of bounds memory access")
(assert_trap (invoke "wrap_const_neg1_load16") "out of bounds memory access")
(assert_trap (invoke "wrap_const_0_off_max") "out of bounds memory access")
(assert_trap (invoke "wrap_const_4_off_wrap") "out of bounds memory access")
(assert_trap (invoke "dyn_load8_off1" (i32.const -1)) "out of bounds memory access")

;; Dynamic boundary checks before grow
(assert_return (invoke "dyn_load32" (i32.const 65532)) (i32.const 0x01020304))
(assert_trap (invoke "dyn_load32" (i32.const 65533)) "out of bounds memory access")
(assert_return (invoke "dyn_load32_off65532" (i32.const 0)) (i32.const 0x01020304))
(assert_trap (invoke "dyn_load32_off65532" (i32.const 1)) "out of bounds memory access")

;; Post-memory.grow checks (1 -> 2 pages = 131072 bytes)
(assert_return (invoke "grow" (i32.const 1)) (i32.const 1))
(assert_return (invoke "load32_65532") (i32.const 0x01020304))
(assert_return (invoke "store8_65536" (i32.const 0x5a)))
(assert_return (invoke "load8_65536") (i32.const 0x5a))
(assert_return (invoke "store32_131068" (i32.const 0xdeadbeef)))
(assert_return (invoke "load32_131068") (i32.const 0xdeadbeef))
(assert_return (invoke "dyn_load32_off65532" (i32.const 65536)) (i32.const 0xdeadbeef))
(assert_trap (invoke "dyn_load32_off65532" (i32.const 65537)) "out of bounds memory access")
(assert_trap (invoke "load32_131069") "out of bounds memory access")
(assert_trap (invoke "load8_131072") "out of bounds memory access")
