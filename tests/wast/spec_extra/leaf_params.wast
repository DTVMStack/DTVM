;; Unused and overwritten incoming parameters share the normal frame
;; layout. The old value is still required if it appears before the write.
(module
  (type $cb (func (param i32 i32 i32 i32 i32) (result i32)))
  (table 2 funcref)
  (elem (i32.const 0) $f $g)
  (func $f (type $cb) (local i32 i32)
    local.get 1 local.set 0
    local.get 2 local.tee 5 local.get 0 i32.add
    local.get 6 i32.xor)
  (func $g (type $cb) (local i32)
    local.get 0 local.get 3 local.tee 0 i32.sub
    local.get 5 i32.add)
  (func (export "indirect") (param i32) (result i32)
    i32.const 3 i32.const 7 i32.const 11 i32.const 15 i32.const 19
    local.get 0 call_indirect (type $cb))
  (func (export "wide") (param i64 i64 i64 i64 i64 i64 i64) (result i64)
    i64.const -1 local.set 1
    local.get 6 local.get 1 i64.xor)
  (func (export "mixed") (param f32 i32 f64 i64 i32) (result f64)
    (local f64)
    local.get 2 local.get 5 local.get 4 select)
  (func (export "fallback") (param i32 i32) (result i32)
    i32.const 5 local.set 0
    local.get 1 local.get 0 i32.div_u))
(assert_return (invoke "indirect" (i32.const 0)) (i32.const 18))
(assert_return (invoke "indirect" (i32.const 1)) (i32.const -12))
(assert_return (invoke "wide" (i64.const 0) (i64.const 1) (i64.const 2) (i64.const 3) (i64.const 4) (i64.const 5) (i64.const 6)) (i64.const -7))
(assert_return (invoke "mixed" (f32.const 3) (i32.const 2) (f64.const 7) (i64.const 2) (i32.const 0)) (f64.const 0))
(assert_return (invoke "mixed" (f32.const 3) (i32.const 2) (f64.const 7) (i64.const 2) (i32.const 1)) (f64.const 7))
(assert_return (invoke "fallback" (i32.const 17) (i32.const 31)) (i32.const 6))

(module
  ;; Snapshot reads must survive a later tee to the same register home.
  (func $snapshot (param i32 i32) (result i32)
    local.get 0 local.get 1
    local.get 0 local.get 1 i32.add local.tee 1
    local.get 0 i32.const 3 i32.mul local.tee 0
    i32.xor i32.add i32.add
    local.get 1 i32.add local.get 0 i32.add)
  ;; Sources must stay live through variable shifts consuming RCX.
  (func $shift (param i32 i32 i32) (result i32)
    local.get 0 local.get 1 i32.shl
    local.get 2 i32.add local.get 1 i32.add local.get 0 i32.add)
  ;; Mixed argument classes do not advance the same ABI index.
  (func $mixed (param f64 i64 f32 i64) (result i64)
    local.get 1 local.get 3 i64.mul local.get 3 i64.add)
  (func (export "run") (result i32)
    i32.const 5 i32.const 3 call $snapshot i32.const 38 i32.ne
    i32.const 7 i32.const 2 i32.const 11 call $shift i32.const 48 i32.ne i32.or
    f64.const 1 i64.const 0x100000002 f32.const 3 i64.const 4 call $mixed
    i64.const 0x40000000c i64.ne i32.or))
(assert_return (invoke "run") (i32.const 0))

;; Broadcast the high and low bits of the same XOR to disjoint destinations.
;; This includes a shift by -31 and an output with the sign bit set.
(module
  (func (export "spread") (param i32 i32) (result i32) (local i32)
    i32.const 0
    local.tee 2 i32.const 0x100 i32.xor local.get 2
    local.get 0 local.get 1 i32.xor i32.const 0x80000000 i32.and select
    local.tee 2 i32.const 0x200 i32.xor local.get 2
    local.get 0 local.get 1 i32.xor i32.const 0x80000000 i32.and select
    local.tee 2 i32.const 0x301 i32.xor local.get 2
    local.get 0 local.get 1 i32.xor i32.const 0x80000000 i32.and select
    local.tee 2 i32.const 0x40000000 i32.xor local.get 2
    local.get 0 local.get 1 i32.xor i32.const 0x80000000 i32.and select
    local.tee 2 i32.const 0x10 i32.xor local.get 2
    local.get 0 local.get 1 i32.xor i32.const 1 i32.and select
    local.tee 2 i32.const 0x20 i32.xor local.get 2
    local.get 0 local.get 1 i32.xor i32.const 1 i32.and select
    local.tee 2 i32.const 0x32 i32.xor local.get 2
    local.get 0 local.get 1 i32.xor i32.const 1 i32.and select
    local.tee 2 i32.const 0x80000000 i32.xor local.get 2
    local.get 0 local.get 1 i32.xor i32.const 1 i32.and select
  ))
(assert_return (invoke "spread" (i32.const 0) (i32.const 0)) (i32.const 0))
(assert_return (invoke "spread" (i32.const 1) (i32.const 0)) (i32.const 0x80000002))
(assert_return (invoke "spread" (i32.const -1) (i32.const 1)) (i32.const 0x40000001))
(assert_return (invoke "spread" (i32.const 0) (i32.const -1)) (i32.const 0xc0000003))

;; Caller-saved parameter registers must not alias live operands at a call.
(module
  (type $cb (func (param i32 i32) (result i32)))
  (table 2 funcref)
  (elem (i32.const 0) $forward $fallback)
  (memory 1)
  (func $sub (type $cb)
    local.get 0 local.get 1 i32.sub)
  ;; A memory access prevents this call from being inlined.
  (func $sub_load (type $cb)
    local.get 0 local.get 1 i32.sub i32.const 0 i32.load i32.add)
  ;; The first operand survives both a write to the source and a guest call.
  (func $forward (type $cb)
    local.get 0
    local.get 1 local.tee 0 local.get 0 i32.add
    local.get 1 call $sub_load call $sub)
  ;; A local read after the first call requires the original argument.
  (func $fallback (type $cb)
    local.get 1 local.get 0 call $sub_load local.get 1 i32.add)
  (func (export "wrap") (param i32) (result i32)
    i32.const 19 i32.const 7 local.get 0 call_indirect (type $cb)))
(assert_return (invoke "wrap" (i32.const 0)) (i32.const 12))
(assert_return (invoke "wrap" (i32.const 1)) (i32.const -5))
