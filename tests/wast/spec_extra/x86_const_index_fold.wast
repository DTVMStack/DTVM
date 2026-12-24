;; Constant IndexExpr displacement folding & post-opt constant Base SoftMemCheck tests.
;; dWasm-compatible (MVP Wasm only, memory <= 256 pages).

(module
  (memory 1 2)

  (func (export "store_load_const_i32") (param i32) (result i32)
    i32.const 64
    local.get 0
    i32.store offset=16
    i32.const 64
    i32.load offset=16)

  (func (export "store_load_const_i64") (param i64) (result i64)
    i32.const 128
    local.get 0
    i64.store offset=24
    i32.const 128
    i64.load offset=24)

  (func (export "store_load_const_types") (param i32 i64 f32 f64) (result f64)
    i32.const 256
    local.get 0
    i32.store8 offset=1
    i32.const 256
    local.get 0
    i32.store16 offset=4
    i32.const 256
    local.get 1
    i64.store offset=8
    i32.const 256
    local.get 2
    f32.store offset=16
    i32.const 256
    local.get 3
    f64.store offset=24
    i32.const 256
    f64.load offset=24)

  ;; Local-propagated constant base (post-MIRPeephole constant Index/Base).
  (func (export "prop_const_local") (param i32) (result i32)
    (local i32)
    i32.const 512
    local.set 1
    local.get 1
    local.get 0
    i32.store offset=12
    local.get 1
    i32.load offset=12)

  ;; Folded constant add feeding load/store and WasmCheckMemoryAccess.
  (func (export "prop_const_add") (param i32) (result i32)
    i32.const 1000
    i32.const 24
    i32.add
    local.get 0
    i32.store offset=8
    i32.const 1000
    i32.const 24
    i32.add
    i32.load offset=8)

  ;; Page 0 boundary (65532..65535 succeeds; 65533..65536 traps until grow).
  (func (export "store_page0_end") (param i32)
    (local i32)
    i32.const 65500
    local.set 1
    local.get 1
    local.get 0
    i32.store offset=32)

  (func (export "load_page0_end") (result i32)
    (local i32)
    i32.const 65500
    local.set 0
    local.get 0
    i32.load offset=32)

  (func (export "load_page0_oob") (result i32)
    (local i32)
    i32.const 65500
    local.set 0
    local.get 0
    i32.load offset=33)

  ;; High-bit i32 constants must zero-extend, never sign-extend.
  (func (export "load_const_highbit") (result i32)
    i32.const 0x80000000
    i32.load)

  (func (export "load_const_neg1") (result i32)
    i32.const -1
    i32.load8_u)

  (func (export "load_const_neg1_off1") (result i32)
    i32.const -1
    i32.load8_u offset=1)

  ;; Crossing INT32_MAX via propagated constant base + offset must trap OOB.
  (func (export "load_cross_int32_max") (result i32)
    (local i32)
    i32.const 0x7ffffffc
    local.set 0
    local.get 0
    i32.load offset=4)

  (func (export "load_at_int32_max") (result i32)
    (local i32)
    i32.const 0x7ffffffb
    local.set 0
    local.get 0
    i32.load offset=4)

  (func (export "load_const_u32_max_off") (result i32)
    (local i32)
    i32.const 0x100
    local.set 0
    local.get 0
    i32.load8_u offset=4294967295)

  ;; Dynamic i32.add(param, imm) must preserve wrap32 before memarg offset.
  (func (export "dyn_add_wrap_store_load") (param i32 i32) (result i32)
    local.get 0
    i32.const 1
    i32.add
    local.get 1
    i32.store offset=32
    local.get 0
    i32.const 1
    i32.add
    i32.load offset=32)

  (func (export "dyn_no_wrap_off") (param i32) (result i32)
    local.get 0
    i32.load8_u offset=1)

  (func (export "grow") (param i32) (result i32)
    local.get 0
    memory.grow)
)

(assert_return (invoke "store_load_const_i32" (i32.const 0x12345678)) (i32.const 0x12345678))
(assert_return (invoke "store_load_const_i64" (i64.const 0x0123456789abcdef)) (i64.const 0x0123456789abcdef))
(assert_return (invoke "store_load_const_types" (i32.const 0x3344) (i64.const 99) (f32.const 1.5) (f64.const 2.25)) (f64.const 2.25))
(assert_return (invoke "prop_const_local" (i32.const 0xdeadbeef)) (i32.const 0xdeadbeef))
(assert_return (invoke "prop_const_add" (i32.const 0x55aa55aa)) (i32.const 0x55aa55aa))
(assert_return (invoke "store_page0_end" (i32.const 0x11223344)))
(assert_return (invoke "load_page0_end") (i32.const 0x11223344))
(assert_trap (invoke "load_page0_oob") "out of bounds memory access")
(assert_trap (invoke "load_const_highbit") "out of bounds memory access")
(assert_trap (invoke "load_const_neg1") "out of bounds memory access")
(assert_trap (invoke "load_const_neg1_off1") "out of bounds memory access")
(assert_trap (invoke "load_cross_int32_max") "out of bounds memory access")
(assert_trap (invoke "load_at_int32_max") "out of bounds memory access")
(assert_trap (invoke "load_const_u32_max_off") "out of bounds memory access")
(assert_return (invoke "dyn_add_wrap_store_load" (i32.const -1) (i32.const 0x76543210)) (i32.const 0x76543210))
(assert_trap (invoke "dyn_no_wrap_off" (i32.const -1)) "out of bounds memory access")
(assert_return (invoke "grow" (i32.const 1)) (i32.const 1))
(assert_return (invoke "load_page0_oob") (i32.const 0x112233))
(assert_trap (invoke "load_const_highbit") "out of bounds memory access")
(assert_trap (invoke "load_const_neg1") "out of bounds memory access")
(assert_trap (invoke "load_cross_int32_max") "out of bounds memory access")
(assert_trap (invoke "dyn_no_wrap_off" (i32.const -1)) "out of bounds memory access")
