(module
  (memory 1)
  (data (i32.const 8) "\01\02\03\04\05\06\07\08")
  (data (i32.const 300) "\01\02\03\04\05\06\07\08")

  (func (export "add_locals") (param i32 i32) (result i32)
    loop (result i32)
      local.get 0
      local.get 1
      i32.add
      i32.const -10001
      i32.add
    end)

  (func (export "add_immediate") (param i32) (result i32)
    loop (result i32)
      local.get 0
      i32.const -10001
      i32.add
    end)

  (func (export "load_or_add") (param $load i32) (param $addr i32) (result i64)
    (local $saved i64)
    loop (result i64)
      i64.const 77
      local.set $saved
      local.get $load
      if (result i64)
        local.get $addr
        i64.load offset=300 align=1
        local.tee $saved
      else
        local.get $addr
        local.get $addr
        i32.add
        i64.extend_i32_u
        local.get $saved
        i64.add
      end
    end)

  (func (export "keep_float_bits") (param $addr i32) (result i32)
    (local $bits f32)
    loop (result i32)
      local.get $addr
      f32.load offset=8
      local.set $bits
      local.get $bits
      i32.reinterpret_f32
    end)

  (func (export "wide_offset") (result i32)
    (local i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64)
    (local i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64)
    (local i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64)
    (local i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64 i64)
    (local $late i32)
    loop (result i32)
      i32.const 17
      local.tee $late
      drop
      local.get $late
    end)

  ;; Raw multi-byte i32/i64 constants (2B/3B/4B i32, 8B/9B/10B i64)
  (func (export "raw_consts") (result i64)
    (local $sum i64)
    (local $t32 i32)
    loop (result i64)
      i32.const 1000
      i32.const -8192
      i32.add
      i32.const 16800
      i32.add
      i32.const -100000
      i32.add
      i32.const 100000000
      i32.add
      i32.const -100000000
      i32.add
      local.set $t32
      i64.const 0x0001020304050607
      i64.const -7046029254386353131
      i64.add
      local.get $t32
      i64.extend_i32_s
      i64.add
      local.set $sum
      local.get $sum
    end)

  ;; Counted and countdown loop latches + LOCAL_ADD_LOCAL_LOAD64 + F64_MUL_ADD_STORE + F64_MUL_SUB + TEE_LOCAL64_STORE64
  (func (export "loop_latches_and_fp") (param $n i32) (result f64)
    (local $i i32)
    (local $cnt i32)
    (local $base i32)
    (local $acc f64)
    (local $tmp f64)
    (local $dst i32)
    i32.const 1024
    local.set $base
    ;; Write 4 f64 values at base + i using counted loop latch
    i32.const 0
    local.set $i
    loop
      local.get $base
      local.get $i
      i32.add
      local.tee $dst
      f64.const 2.0
      local.get $i
      f64.convert_i32_s
      f64.const 0.5
      f64.mul
      f64.add
      f64.store
      local.get $i
      i32.const 8
      i32.add
      local.tee $i
      i32.const 32
      i32.ne
      br_if 0
    end
    ;; Accumulate using LOCAL_ADD_LOCAL_LOAD64 + F64_MUL_ADD_SET_LOCAL64 + countdown latch
    f64.const 0.0
    local.set $acc
    local.get $n
    local.set $cnt
    i32.const 0
    local.set $i
    loop
      local.get $acc
      local.get $base
      local.get $i
      i32.add
      f64.load
      f64.const 3.0
      f64.mul
      f64.add
      local.set $acc
      local.get $i
      i32.const 8
      i32.add
      local.set $i
      local.get $cnt
      i32.const -1
      i32.add
      local.tee $cnt
      br_if 0
    end
    ;; F64_MUL_SUB + TEE_LOCAL64_STORE64
    loop (result f64)
      local.get $base
      local.get $acc
      f64.const 2.0
      f64.const 5.0
      f64.mul
      f64.sub
      local.tee $tmp
      f64.store
      local.get $base
      f64.load
    end)

  ;; Exact IEEE-754 two-step rounding (must NOT contract to hardware FMA)
  (func (export "fp_no_fma_contract") (result f64)
    (local $out f64)
    loop (result f64)
      f64.const -1.0
      f64.const 0x1.0000000000001p+0
      f64.const 0x1.fffffffffffffp-1
      f64.mul
      f64.add
      local.set $out
      local.get $out
    end)

  ;; 64-bit superinstructions: ADD_LOCAL_TEE_I64, LOCAL_ROTL_IMM8_SET_I64 (shift 0 & 17), LOCAL_AND/SHR/LT_U/EQ
  (func (export "i64_superinsts") (param $n i32) (result i64)
    (local $a i64) (local $b i64) (local $i i64) (local $r i64) (local $h i64)
    i64.const 0
    local.set $a
    i64.const 1
    local.set $b
    block
      loop
        local.get $i
        local.get $n
        i64.extend_i32_u
        i64.ge_u
        br_if 1
        local.get $a
        local.get $b
        i64.add
        local.tee $b
        local.get $a
        i64.add
        local.tee $a
        drop
        local.get $b
        i64.const 0
        i64.rotl
        local.set $r
        local.get $r
        i64.const 17
        i64.rotl
        local.set $r
        local.get $r
        i64.const 17
        i64.shr_u
        i64.const 31
        i64.and
        local.set $h
        local.get $a
        local.get $b
        i64.lt_u
        local.get $a
        local.get $b
        i64.eq
        i32.or
        i64.extend_i32_u
        local.get $h
        i64.add
        local.set $r
        local.get $i
        i64.const 1
        i64.add
        local.set $i
        br 0
      end
    end
    local.get $a
    local.get $r
    i64.add)

  ;; Skip over fused superinstructions inside untaken IF (tests findBlockAddrSlow skip lengths)
  (func (export "skip_fused_in_if") (param $take i32) (result i32)
    (local $a i32) (local $b i32) (local $x i64) (local $y i64) (local $f f64)
    loop (result i32)
      local.get $take
      if (result i32)
        i32.const 1000
        drop
        i32.const 16800
        drop
        i32.const 100000000
        drop
        i64.const -7046029254386353131
        drop
        local.get $a
        local.get $b
        i32.add
        local.set $a
        local.get $a
        i32.const 8
        i32.add
        local.tee $a
        i32.const 16800
        i32.ne
        br_if 1
        local.get $x
        local.get $y
        i64.add
        local.tee $y
        local.get $x
        i64.add
        local.set $x
        f64.const 1.0
        f64.const 2.0
        f64.const 3.0
        f64.mul
        f64.add
        local.set $f
        i32.const 11
      else
        i32.const 42
      end
    end)

  ;; OOB traps on fused F64_MUL_ADD_STORE and TEE_LOCAL64_STORE64
  (func (export "trap_f64_mul_add_store") (param $addr i32)
    loop
      local.get $addr
      f64.const 1.0
      f64.const 2.0
      f64.const 3.0
      f64.mul
      f64.add
      f64.store
    end)

  (func (export "trap_tee_store64") (param $addr i32)
    (local $v i64)
    loop
      local.get $addr
      i64.const 99
      local.tee $v
      i64.store
    end)

  ;; Memory grow inside loop refreshes cached MemBase and LinearMemSize
  (func (export "grow_and_fused_store") (result f64)
    (local $addr i32)
    (local $v f64)
    loop (result f64)
      i32.const 1
      memory.grow
      drop
      i32.const 65536
      local.set $addr
      local.get $addr
      f64.const 10.0
      f64.const 3.0
      f64.const 4.0
      f64.mul
      f64.add
      f64.store
      local.get $addr
      f64.load
    end))

(assert_return (invoke "add_locals" (i32.const -1) (i32.const 2)) (i32.const -10000))
(assert_return (invoke "add_immediate" (i32.const 10006)) (i32.const 5))
(assert_return (invoke "load_or_add" (i32.const 1) (i32.const 0)) (i64.const 0x0807060504030201))
(assert_return (invoke "load_or_add" (i32.const 0) (i32.const 5)) (i64.const 87))
(assert_trap (invoke "load_or_add" (i32.const 1) (i32.const 65535)) "out of bounds memory access")
(assert_return (invoke "keep_float_bits" (i32.const 0)) (i32.const 0x04030201))
(assert_return (invoke "wide_offset") (i32.const 17))
(assert_return (invoke "raw_consts") (i64.const -7045745567434137340))
(assert_return (invoke "loop_latches_and_fp" (i32.const 4)) (f64.const 86.0))
(assert_return (invoke "fp_no_fma_contract") (f64.const 0.0))
(assert_return (invoke "i64_superinsts" (i32.const 5)) (i64.const 57))
(assert_return (invoke "i64_superinsts" (i32.const 20)) (i64.const 102334157))
(assert_return (invoke "skip_fused_in_if" (i32.const 0)) (i32.const 42))
(assert_trap (invoke "trap_f64_mul_add_store" (i32.const 65532)) "out of bounds memory access")
(assert_trap (invoke "trap_tee_store64" (i32.const 65532)) "out of bounds memory access")
(assert_return (invoke "grow_and_fused_store") (f64.const 22.0))
