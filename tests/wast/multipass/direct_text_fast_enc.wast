;; Exercises X86MCLowering::tryEmitDirectText fast x86-64 encoder opcodes
;; (MOV rm/mr/rr/ri, LEA, ALU rr/ri8/ri32 short-EAX/RAX forms, SHL/SHR/SAR,
;; MOVZX8/16, MOVSX64rr32 cdqe & non-RAX, SETCC, CMOV, MOV8mr, MOVSD/MOVSS,
;; RIP-relative jump tables) and FastRA O(N) self-loop & copy-hint pre-scan.

(module
  (memory 1)

  ;; Self-loop with both loop-carried locals (live across backedge) and
  ;; loop-local temporaries + byte/halfword/word/float loads & stores.
  (func (export "self_loop_and_mem") (param $n i32) (result i32)
    (local $i i32)
    (local $acc i32)
    (local $acc64 i64)
    (local $tmp i32)
    (local $f f64)
    (local $s f32)
    (local.set $acc (i32.const 7))
    (local.set $acc64 (i64.const 1000000))
    (local.set $f (f64.const 1.25))
    (local.set $s (f32.const 0.5))
    (loop $L
      (if (i32.lt_s (local.get $i) (local.get $n))
        (then
          ;; 8-bit store + unsigned byte load + short/long immediates
          (i32.store8 (local.get $i) (i32.add (local.get $i) (i32.const 13)))
          (local.set $tmp (i32.load8_u (local.get $i)))
          ;; 16-bit load/store
          (i32.store16 (i32.add (i32.const 256) (i32.shl (local.get $i) (i32.const 1)))
                       (i32.add (local.get $tmp) (i32.const 300)))
          (local.set $tmp
            (i32.add (local.get $tmp)
                     (i32.load16_u (i32.add (i32.const 256) (i32.shl (local.get $i) (i32.const 1))))))
          ;; ALU rr, ri8, ri32, shifts, select (cmov), setcc/movzx
          (local.set $acc
            (i32.add
              (local.get $acc)
              (select
                (i32.xor (i32.shr_u (local.get $tmp) (i32.const 1)) (i32.const 0x12345))
                (i32.or (i32.shr_s (local.get $tmp) (i32.const 2)) (i32.const 0x5555))
                (i32.gt_s (local.get $tmp) (i32.const 320)))))
          ;; i64 sign-extension (cdqe / movsxd), 64-bit shifts, 64-bit imm32/imm8
          (local.set $acc64
            (i64.add
              (i64.sub (local.get $acc64) (i64.const 7))
              (i64.shr_u (i64.shl (i64.extend_i32_s (local.get $acc)) (i64.const 3))
                         (i64.const 2))))
          ;; f64 / f32 memory ops
          (f64.store (i32.const 512) (f64.add (local.get $f) (f64.convert_i32_s (local.get $i))))
          (local.set $f (f64.load (i32.const 512)))
          (f32.store (i32.const 528) (f32.add (local.get $s) (f32.const 1.0)))
          (local.set $s (f32.load (i32.const 528)))

          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br $L)
        )
      )
    )
    (i32.add
      (i32.add (local.get $acc) (i32.wrap_i64 (local.get $acc64)))
      (i32.add (i32.trunc_f64_s (local.get $f)) (i32.trunc_f32_s (local.get $s))))
  )

  ;; Jump table (RIP-relative LEA64r + 4B aligned table padding) + high-reg pressure
  (func (export "switch_dispatch") (param $x i32) (result i32)
    (block $d
      (block $c3
        (block $c2
          (block $c1
            (block $c0
              (br_table $c0 $c1 $c2 $c3 $d (local.get $x))
            )
            (return (i32.const 101))
          )
          (return (i32.const 202))
        )
        (return (i32.const 303))
      )
      (return (i32.const 404))
    )
    (i32.const 999)
  )

  ;; Copy-hint chain feeding call arguments and 64-bit immediates
  (func $combine64 (param $a i64) (param $b i64) (result i64)
    (i64.xor (i64.add (local.get $a) (i64.const 0x123456789abcdef))
             (i64.and (local.get $b) (i64.const 0x7fffffff)))
  )

  (func (export "copy_chain_64") (param $x i64) (result i64)
    (local $t1 i64)
    (local $t2 i64)
    (local $t3 i64)
    (local.set $t1 (local.get $x))
    (local.set $t2 (local.get $t1))
    (local.set $t3 (local.get $t2))
    (call $combine64 (local.get $t3) (i64.add (local.get $t3) (i64.const 42)))
  )
)

(assert_return (invoke "self_loop_and_mem" (i32.const 0)) (i32.const 1000008))
(assert_return (invoke "self_loop_and_mem" (i32.const 16)) (i32.const 0x157a7d8))
(assert_return (invoke "switch_dispatch" (i32.const 0)) (i32.const 101))
(assert_return (invoke "switch_dispatch" (i32.const 1)) (i32.const 202))
(assert_return (invoke "switch_dispatch" (i32.const 2)) (i32.const 303))
(assert_return (invoke "switch_dispatch" (i32.const 3)) (i32.const 404))
(assert_return (invoke "switch_dispatch" (i32.const 9)) (i32.const 999))
(assert_return (invoke "copy_chain_64" (i64.const 100)) (i64.const 0x123456789abcedd))
