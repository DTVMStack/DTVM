;; Regression tests for MIRLoopIdiom: provably-safe Wasm loop memory idiom
;; recognition (memcpy, overlapping forward/backward memmove, memset, memchr,
;; strlen), including overlap repeat semantics, partial-write preservation on
;; OOB traps, 32-bit wraparound, and live-out induction variables.

(module
  (memory 1 1)

  ;; Helper: read/write bytes and words for verification.
  (func (export "load8") (param i32) (result i32)
    (i32.load8_u (local.get 0)))
  (func (export "load32") (param i32) (result i32)
    (i32.load (local.get 0)))
  (func (export "load64") (param i32) (result i64)
    (i64.load (local.get 0)))
  (func (export "store8") (param i32 i32)
    (i32.store8 (local.get 0) (local.get 1)))

  ;; Helper: initialize buffer [base, base+len) with (seed + i) & 0xff.
  (func (export "init_seq") (param $dst i32) (param $len i32) (param $seed i32)
    (local $i i32)
    (block $done
      (loop $L
        (br_if $done (i32.ge_u (local.get $i) (local.get $len)))
        (i32.store8
          (i32.add (local.get $dst) (local.get $i))
          (i32.add (local.get $seed) (local.get $i)))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $L))))

  ;; Helper: simple byte checksum over [base, base+len).
  (func (export "checksum") (param $p i32) (param $len i32) (result i32)
    (local $sum i32)
    (local $i i32)
    (block $done
      (loop $L
        (br_if $done (i32.ge_u (local.get $i) (local.get $len)))
        (local.set $sum
          (i32.add
            (i32.mul (local.get $sum) (i32.const 31))
            (i32.load8_u (i32.add (local.get $p) (local.get $i)))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $L)))
    (local.get $sum))

  ;; 1. Forward byte copy (post-test do-while, viu memmove Loop 4 style).
  ;; Returns final (dst ^ (src << 1) ^ rem) to verify live-out IVs.
  (func (export "copy_fwd_byte_dowhile") (param $dst i32) (param $src i32) (param $n i32) (result i32)
    (if (i32.ne (local.get $n) (i32.const 0))
      (then
        (loop $L
          (i32.store8 (local.get $dst) (i32.load8_u (local.get $src)))
          (local.set $dst (i32.add (local.get $dst) (i32.const 1)))
          (local.set $src (i32.add (local.get $src) (i32.const 1)))
          (br_if $L (local.tee $n (i32.add (local.get $n) (i32.const -1)))))))
    (i32.xor (local.get $dst)
      (i32.xor (i32.shl (local.get $src) (i32.const 1)) (local.get $n))))

  ;; 2. Forward byte copy (pre-test while with countup i <u n).
  (func (export "copy_fwd_byte_while") (param $dst i32) (param $src i32) (param $n i32) (result i32)
    (local $i i32)
    (block $done
      (loop $L
        (br_if $done (i32.ge_u (local.get $i) (local.get $n)))
        (i32.store8
          (i32.add (local.get $dst) (local.get $i))
          (i32.load8_u (i32.add (local.get $src) (local.get $i))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $L)))
    (local.get $i))

  ;; 3. Forward 4-byte word copy (viu memmove Loop 1 style: rem -= 4; br_if rem >u 3).
  ;; Returns remaining tail count (n & 3).
  (func (export "copy_fwd_word_viu") (param $dst i32) (param $src i32) (param $n i32) (result i32)
    (if (i32.ge_u (local.get $n) (i32.const 4))
      (then
        (loop $L
          (i32.store (local.get $dst) (i32.load (local.get $src)))
          (local.set $src (i32.add (local.get $src) (i32.const 4)))
          (local.set $dst (i32.add (local.get $dst) (i32.const 4)))
          (br_if $L (i32.gt_u (local.tee $n (i32.add (local.get $n) (i32.const -4))) (i32.const 3))))))
    (local.get $n))

  ;; 4. Forward 4x-unrolled 16-byte copy (viu memcpy style).
  (func (export "copy_fwd_unrolled16") (param $dst i32) (param $src i32) (param $n i32) (result i32)
    (if (i32.ge_u (local.get $n) (i32.const 16))
      (then
        (loop $L
          (i32.store (local.get $dst) (i32.load (local.get $src)))
          (i32.store (i32.add (local.get $dst) (i32.const 4))
                     (i32.load (i32.add (local.get $src) (i32.const 4))))
          (i32.store (i32.add (local.get $dst) (i32.const 8))
                     (i32.load (i32.add (local.get $src) (i32.const 8))))
          (i32.store (i32.add (local.get $dst) (i32.const 12))
                     (i32.load (i32.add (local.get $src) (i32.const 12))))
          (local.set $dst (i32.add (local.get $dst) (i32.const 16)))
          (local.set $src (i32.add (local.get $src) (i32.const 16)))
          (br_if $L (i32.gt_u (local.tee $n (i32.add (local.get $n) (i32.const -16))) (i32.const 15))))))
    (local.get $n))

  ;; 5. Backward indexed 1-byte copy (viu memmove Loop 3 style).
  (func (export "copy_bwd_byte_viu") (param $dst i32) (param $src i32) (param $n i32) (result i32)
    (local $src_m1 i32)
    (if (i32.ne (local.get $n) (i32.const 0))
      (then
        (local.set $src_m1 (i32.add (local.get $src) (i32.const -1)))
        (loop $L
          (i32.store8
            (i32.add (i32.add (local.get $dst) (local.get $n)) (i32.const -1))
            (i32.load8_u (i32.add (local.get $src_m1) (local.get $n))))
          (br_if $L (local.tee $n (i32.add (local.get $n) (i32.const -1)))))))
    (local.get $n))

  ;; 6. Backward indexed 4-byte word copy (viu memmove Loop 2 style).
  ;; Handles dst=0 (dst_m4 = 0xfffffffc) cleanly without spurious fallback!
  (func (export "copy_bwd_word_viu") (param $dst i32) (param $src i32) (param $n i32) (result i32)
    (local $dst_m4 i32)
    (local $src_m4 i32)
    (if (i32.ge_u (local.get $n) (i32.const 4))
      (then
        (local.set $dst_m4 (i32.add (local.get $dst) (i32.const -4)))
        (local.set $src_m4 (i32.add (local.get $src) (i32.const -4)))
        (loop $L
          (i32.store
            (i32.add (local.get $dst_m4) (local.get $n))
            (i32.load (i32.add (local.get $src_m4) (local.get $n))))
          (br_if $L (i32.gt_u (local.tee $n (i32.add (local.get $n) (i32.const -4))) (i32.const 3))))))
    (local.get $n))

  ;; 7. Forward byte memset (pre-test while, dynamic value).
  (func (export "fill_byte_while") (param $dst i32) (param $val i32) (param $n i32) (result i32)
    (block $done
      (loop $L
        (br_if $done (i32.eqz (local.get $n)))
        (i32.store8 (local.get $dst) (local.get $val))
        (local.set $dst (i32.add (local.get $dst) (i32.const 1)))
        (local.set $n (i32.add (local.get $n) (i32.const -1)))
        (br $L)))
    (local.get $dst))

  ;; 8. Forward 4x-unrolled i64 memset (viu memset style: +0, +24, +16, +8).
  (func (export "fill_i64_unrolled32") (param $dst i32) (param $val i64) (param $n i32) (result i32)
    (if (i32.ge_u (local.get $n) (i32.const 32))
      (then
        (loop $L
          (i64.store (local.get $dst) (local.get $val))
          (i64.store (i32.add (local.get $dst) (i32.const 24)) (local.get $val))
          (i64.store (i32.add (local.get $dst) (i32.const 16)) (local.get $val))
          (i64.store (i32.add (local.get $dst) (i32.const 8)) (local.get $val))
          (local.set $dst (i32.add (local.get $dst) (i32.const 32)))
          (br_if $L (i32.gt_u (local.tee $n (i32.add (local.get $n) (i32.const -32))) (i32.const 31))))))
    (local.get $n))

  ;; 9. Indexed i32 word fill with signed i <s n and shift (base + (i << 2)).
  (func (export "fill_i32_indexed_signed") (param $base i32) (param $val i32) (param $count i32) (result i32)
    (local $i i32)
    (block $done
      (loop $L
        (br_if $done (i32.ge_s (local.get $i) (local.get $count)))
        (i32.store
          (i32.add (local.get $base) (i32.shl (local.get $i) (i32.const 2)))
          (local.get $val))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $L)))
    (local.get $i))

  ;; 10. Bounded memchr (Rust/viu TwoBlockScan style). Returns index or -1.
  (func (export "memchr_twoblock") (param $base i32) (param $len i32) (param $needle i32) (result i32)
    (local $idx i32)
    (local $b i32)
    (block $not_found
      (loop $L
        (br_if $not_found (i32.eqz (local.get $len)))
        (local.set $len (i32.add (local.get $len) (i32.const -1)))
        (local.set $b (i32.load8_u (i32.add (local.get $base) (local.get $idx))))
        (local.set $idx (i32.add (local.get $idx) (i32.const 1)))
        (br_if $L (i32.ne (local.get $b) (local.get $needle))))
      (return (i32.add (local.get $idx) (i32.const -1))))
    (i32.const -1))

  ;; 11. Bounded memchr (C ThreeBlockScan style). Returns pointer or 0.
  (func (export "memchr_threeblock") (param $p i32) (param $n i32) (param $needle i32) (result i32)
    (block $not_found
      (loop $L
        (br_if $not_found (i32.eqz (local.get $n)))
        (if (i32.eq (i32.load8_u (local.get $p)) (local.get $needle))
          (then (return (local.get $p))))
        (local.set $p (i32.add (local.get $p) (i32.const 1)))
        (local.set $n (i32.add (local.get $n) (i32.const -1)))
        (br $L)))
    (i32.const 0))

  ;; 12. Unbounded strlen (pre-test while).
  (func (export "strlen_while") (param $s i32) (result i32)
    (local $p i32)
    (local.set $p (local.get $s))
    (block $done
      (loop $L
        (br_if $done (i32.eqz (i32.load8_u (local.get $p))))
        (local.set $p (i32.add (local.get $p) (i32.const 1)))
        (br $L)))
    (i32.sub (local.get $p) (local.get $s)))

  ;; 13. Unbounded strlen (post-test do-while with offset=1, viu strlen style).
  (func (export "strlen_dowhile_off1") (param $s i32) (result i32)
    (local $p i32)
    (local $b i32)
    (local $next i32)
    (local.set $p (i32.add (local.get $s) (i32.const -1)))
    (loop $L
      (local.set $b (i32.load8_u offset=1 (local.get $p)))
      (local.set $p (local.tee $next (i32.add (local.get $p) (i32.const 1))))
      (br_if $L (local.get $b)))
    (i32.sub (local.get $next) (local.get $s)))

  ;; 14. Negative test: transforming copy (XOR 0x55) must NOT become memcpy.
  (func (export "copy_xor") (param $dst i32) (param $src i32) (param $n i32)
    (block $done
      (loop $L
        (br_if $done (i32.eqz (local.get $n)))
        (i32.store8 (local.get $dst)
          (i32.xor (i32.load8_u (local.get $src)) (i32.const 0x55)))
        (local.set $dst (i32.add (local.get $dst) (i32.const 1)))
        (local.set $src (i32.add (local.get $src) (i32.const 1)))
        (local.set $n (i32.add (local.get $n) (i32.const -1)))
        (br $L))))

  ;; 15. Forward 4x-unrolled copy using Wasm memarg offsets (0, 4, 8, 12).
  (func (export "copy_memarg_unrolled16") (param $dst i32) (param $src i32) (param $n i32)
    (if (i32.ge_u (local.get $n) (i32.const 16))
      (then
        (loop $L
          (i32.store offset=0 (local.get $dst) (i32.load offset=0 (local.get $src)))
          (i32.store offset=4 (local.get $dst) (i32.load offset=4 (local.get $src)))
          (i32.store offset=8 (local.get $dst) (i32.load offset=8 (local.get $src)))
          (i32.store offset=12 (local.get $dst) (i32.load offset=12 (local.get $src)))
          (local.set $dst (i32.add (local.get $dst) (i32.const 16)))
          (local.set $src (i32.add (local.get $src) (i32.const 16)))
          (br_if $L (i32.gt_u (local.tee $n (i32.add (local.get $n) (i32.const -16))) (i32.const 15)))))))

  ;; 16. f64 fill preserving exact NaN payload bits.
  (func (export "fill_f64_bits") (param $dst i32) (param $bits i64) (param $cnt i32)
    (local $v f64)
    (local.set $v (f64.reinterpret_i64 (local.get $bits)))
    (block $done
      (loop $L
        (br_if $done (i32.eqz (local.get $cnt)))
        (f64.store (local.get $dst) (local.get $v))
        (local.set $dst (i32.add (local.get $dst) (i32.const 8)))
        (local.set $cnt (i32.add (local.get $cnt) (i32.const -1)))
        (br $L))))

  ;; 17. Signed load8_s bounded scan (must match -1 for 0xff and NOT match 200).
  (func (export "memchr_signed") (param $p i32) (param $n i32) (param $needle i32) (result i32)
    (local $i i32)
    (block $not_found
      (loop $L
        (br_if $not_found (i32.ge_u (local.get $i) (local.get $n)))
        (if (i32.eq (i32.load8_s (i32.add (local.get $p) (local.get $i))) (local.get $needle))
          (then (return (local.get $i))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $L)))
    (i32.const -1))

  ;; 18. Negative test: PreTest2 fill with store BEFORE exit check in HeaderBB
  ;; (executes rem+1 times, must NOT be miscompiled as rem-iteration PreTest2 fill).
  (func (export "pretest2_hdr_fill") (param $dst i32) (param $rem i32) (result i32)
    (block $exit
      (loop $L
        (i32.store8 (local.get $dst) (i32.const 42))
        (br_if $exit (i32.eqz (local.get $rem)))
        (local.set $dst (i32.add (local.get $dst) (i32.const 1)))
        (local.set $rem (i32.sub (local.get $rem) (i32.const 1)))
        (br $L)))
    (i32.load8_u (local.get $dst)))

  ;; 19. Negative test: PreTest2 copy with load+store BEFORE exit check in HeaderBB.
  (func (export "pretest2_hdr_copy") (param $dst i32) (param $src i32) (param $rem i32) (result i32)
    (i32.store8 (i32.add (local.get $src) (local.get $rem)) (i32.const 99))
    (block $exit
      (loop $L
        (i32.store8 (local.get $dst) (i32.load8_u (local.get $src)))
        (br_if $exit (i32.eqz (local.get $rem)))
        (local.set $dst (i32.add (local.get $dst) (i32.const 1)))
        (local.set $src (i32.add (local.get $src) (i32.const 1)))
        (local.set $rem (i32.sub (local.get $rem) (i32.const 1)))
        (br $L)))
    (i32.load8_u (local.get $dst)))

  ;; 20. Negative test: TwoBlock/ThreeBlock bounded scan with load BEFORE count
  ;; exit check in HeaderBB (loads byte rem on miss, trapping OOB at page end).
  (func (export "twoblk_hdr_scan_oob") (param $p i32) (param $rem i32) (result i32)
    (local $b i32)
    (block $notfound
      (block $found
        (loop $L
          (local.set $b (i32.load8_u (local.get $p)))
          (br_if $notfound (i32.eqz (local.get $rem)))
          (br_if $found (i32.eq (local.get $b) (i32.const 77)))
          (local.set $p (i32.add (local.get $p) (i32.const 1)))
          (local.set $rem (i32.sub (local.get $rem) (i32.const 1)))
          (br $L)))
      (return (local.get $p)))
    (local.get $b))
)

;; --- Non-overlapping forward copies (byte, while, word, unrolled16) ---
(invoke "init_seq" (i32.const 1024) (i32.const 300) (i32.const 7))
;; dst=2048+300=2348, src=1024+300=1324, rem=0 => 2348 ^ (1324 << 1) = 884
(assert_return (invoke "copy_fwd_byte_dowhile" (i32.const 2048) (i32.const 1024) (i32.const 300)) (i32.const 884))
(assert_return (invoke "checksum" (i32.const 2048) (i32.const 300)) (i32.const -10602794))
;; Zero length
(assert_return (invoke "copy_fwd_byte_dowhile" (i32.const 2048) (i32.const 1024) (i32.const 0)) (i32.const 0))

(assert_return (invoke "copy_fwd_byte_while" (i32.const 3072) (i32.const 1024) (i32.const 257)) (i32.const 257))
(assert_return (invoke "checksum" (i32.const 3072) (i32.const 257)) (i32.const 984621191))

;; Word copy with non-multiple-of-4 length (259 -> copies 256 bytes, returns rem=3)
(assert_return (invoke "copy_fwd_word_viu" (i32.const 4096) (i32.const 1024) (i32.const 259)) (i32.const 3))
(assert_return (invoke "checksum" (i32.const 4096) (i32.const 256)) (i32.const -1769353344))

;; Unrolled 16-byte copy (277 -> copies 272 bytes, returns rem=5)
(assert_return (invoke "copy_fwd_unrolled16" (i32.const 5120) (i32.const 1024) (i32.const 277)) (i32.const 5))
(assert_return (invoke "checksum" (i32.const 5120) (i32.const 272)) (i32.const -1523636600))

;; --- Overlapping forward copy: SAFE direction (dst < src < dst + n) ---
(invoke "init_seq" (i32.const 8192) (i32.const 200) (i32.const 10))
;; Copy [8195..8323) down to [8192..8320) (overlap shift left by 3, len=128)
(assert_return (invoke "copy_fwd_byte_dowhile" (i32.const 8192) (i32.const 8195) (i32.const 128))
               (i32.const 24966))
(assert_return (invoke "load8" (i32.const 8192)) (i32.const 13))
(assert_return (invoke "load8" (i32.const 8193)) (i32.const 14))
(assert_return (invoke "load8" (i32.const 8319)) (i32.const 140))

;; --- Overlapping forward copy: REPEAT direction (src < dst < src + n) ---
;; CRITICAL: Must match scalar repeat, NOT memmove!
;; Period-1 repeat: src=9000, dst=9001, n=100 => mem[9000..9100] all become mem[9000] = 0x2a!
(assert_return (invoke "init_seq" (i32.const 9000) (i32.const 120) (i32.const 0x2a)))
(assert_return (invoke "copy_fwd_byte_dowhile" (i32.const 9001) (i32.const 9000) (i32.const 100)) (i32.const 25749))
(assert_return (invoke "load8" (i32.const 9001)) (i32.const 0x2a))
(assert_return (invoke "load8" (i32.const 9050)) (i32.const 0x2a))
(assert_return (invoke "load8" (i32.const 9100)) (i32.const 0x2a))
(assert_return (invoke "load8" (i32.const 9101)) (i32.const 0x8f))

;; Period-3 repeat: src=9200, dst=9203, n=90 => repeats (0x10, 0x11, 0x12)
(assert_return (invoke "init_seq" (i32.const 9200) (i32.const 100) (i32.const 0x10)))
(assert_return (invoke "copy_fwd_byte_while" (i32.const 9203) (i32.const 9200) (i32.const 90)) (i32.const 90))
(assert_return (invoke "load8" (i32.const 9203)) (i32.const 0x10))
(assert_return (invoke "load8" (i32.const 9204)) (i32.const 0x11))
(assert_return (invoke "load8" (i32.const 9205)) (i32.const 0x12))
(assert_return (invoke "load8" (i32.const 9290)) (i32.const 0x10))
(assert_return (invoke "load8" (i32.const 9291)) (i32.const 0x11))
(assert_return (invoke "load8" (i32.const 9292)) (i32.const 0x12))

;; Self-copy (dst == src): no-op
(assert_return (invoke "init_seq" (i32.const 9400) (i32.const 80) (i32.const 5)))
(assert_return (invoke "copy_fwd_byte_dowhile" (i32.const 9400) (i32.const 9400) (i32.const 80)) (i32.const 28440))
(assert_return (invoke "load8" (i32.const 9400)) (i32.const 5))
(assert_return (invoke "load8" (i32.const 9479)) (i32.const 84))

;; --- Overlapping backward copy: SAFE direction (src < dst < src + n, viu memmove!) ---
;; Shift right by 3 bytes: src=10000, dst=10003, n=128
(assert_return (invoke "init_seq" (i32.const 10000) (i32.const 140) (i32.const 20)))
(assert_return (invoke "copy_bwd_byte_viu" (i32.const 10003) (i32.const 10000) (i32.const 128)) (i32.const 0))
(assert_return (invoke "load8" (i32.const 10003)) (i32.const 20))
(assert_return (invoke "load8" (i32.const 10004)) (i32.const 21))
(assert_return (invoke "load8" (i32.const 10130)) (i32.const 147))

;; Backward word copy with dst=0 (dst_m4 = 0xfffffffc wraparound base!)
(assert_return (invoke "init_seq" (i32.const 128) (i32.const 100) (i32.const 3)))
(assert_return (invoke "copy_bwd_word_viu" (i32.const 0) (i32.const 128) (i32.const 100)) (i32.const 0))
(assert_return (invoke "checksum" (i32.const 0) (i32.const 100)) (i32.const 1067310834))

;; Backward word copy overlapping right shift by 4 bytes
(assert_return (invoke "init_seq" (i32.const 11000) (i32.const 140) (i32.const 40)))
(assert_return (invoke "copy_bwd_word_viu" (i32.const 11004) (i32.const 11000) (i32.const 128)) (i32.const 0))
(assert_return (invoke "load8" (i32.const 11004)) (i32.const 40))
(assert_return (invoke "load8" (i32.const 11131)) (i32.const 167))

;; --- Overlapping backward copy: REPEAT direction (dst < src < dst + n) ---
;; CRITICAL: Must fall back to scalar repeat, NOT memmove!
;; src=12001, dst=12000, n=64 => backward loop writes mem[12064] to [12063..12000]!
(assert_return (invoke "init_seq" (i32.const 12000) (i32.const 70) (i32.const 1)))
(assert_return (invoke "copy_bwd_byte_viu" (i32.const 12000) (i32.const 12001) (i32.const 64)) (i32.const 0))
(assert_return (invoke "load8" (i32.const 12064)) (i32.const 65))
(assert_return (invoke "load8" (i32.const 12063)) (i32.const 65))
(assert_return (invoke "load8" (i32.const 12000)) (i32.const 65))

;; --- Memset tests ---
(assert_return (invoke "fill_byte_while" (i32.const 13000) (i32.const 0x12ab) (i32.const 128)) (i32.const 13128))
(assert_return (invoke "load8" (i32.const 13000)) (i32.const 0xab))
(assert_return (invoke "load8" (i32.const 13127)) (i32.const 0xab))
;; Zero fill
(assert_return (invoke "fill_byte_while" (i32.const 13000) (i32.const 0) (i32.const 128)) (i32.const 13128))
(assert_return (invoke "load8" (i32.const 13064)) (i32.const 0))

;; 4x-unrolled i64 fill: uniform byte pattern AND non-uniform pattern
(assert_return (invoke "fill_i64_unrolled32" (i32.const 14000) (i64.const 0x5a5a5a5a5a5a5a5a) (i32.const 165)) (i32.const 5))
(assert_return (invoke "load64" (i32.const 14000)) (i64.const 0x5a5a5a5a5a5a5a5a))
(assert_return (invoke "load64" (i32.const 14152)) (i64.const 0x5a5a5a5a5a5a5a5a))
(assert_return (invoke "fill_i64_unrolled32" (i32.const 14000) (i64.const 0x0102030405060708) (i32.const 160)) (i32.const 0))
(assert_return (invoke "load64" (i32.const 14000)) (i64.const 0x0102030405060708))
(assert_return (invoke "load64" (i32.const 14152)) (i64.const 0x0102030405060708))

;; Signed indexed i32 fill
(assert_return (invoke "fill_i32_indexed_signed" (i32.const 15000) (i32.const 0xdeadbeef) (i32.const 64)) (i32.const 64))
(assert_return (invoke "load32" (i32.const 15000)) (i32.const 0xdeadbeef))
(assert_return (invoke "load32" (i32.const 15252)) (i32.const 0xdeadbeef))
;; Negative count => 0 iterations
(assert_return (invoke "fill_i32_indexed_signed" (i32.const 15000) (i32.const 0x11111111) (i32.const -5)) (i32.const 0))
(assert_return (invoke "load32" (i32.const 15000)) (i32.const 0xdeadbeef))

;; --- Byte scan (memchr & strlen) ---
(assert_return (invoke "fill_byte_while" (i32.const 16000) (i32.const 0x41) (i32.const 200)) (i32.const 16200))
(assert_return (invoke "store8" (i32.const 16123) (i32.const 0x7a)))
(assert_return (invoke "store8" (i32.const 16199) (i32.const 0x00)))

(assert_return (invoke "memchr_twoblock" (i32.const 16000) (i32.const 200) (i32.const 0x7a)) (i32.const 123))
(assert_return (invoke "memchr_twoblock" (i32.const 16000) (i32.const 123) (i32.const 0x7a)) (i32.const -1))
;; Target > 255 must NEVER match byte 0 or 0x7a!
(assert_return (invoke "memchr_twoblock" (i32.const 16000) (i32.const 200) (i32.const 0x100)) (i32.const -1))
(assert_return (invoke "memchr_twoblock" (i32.const 16000) (i32.const 200) (i32.const 0x17a)) (i32.const -1))

(assert_return (invoke "memchr_threeblock" (i32.const 16000) (i32.const 200) (i32.const 0x7a)) (i32.const 16123))
(assert_return (invoke "memchr_threeblock" (i32.const 16000) (i32.const 100) (i32.const 0x7a)) (i32.const 0))
(assert_return (invoke "memchr_threeblock" (i32.const 16000) (i32.const 200) (i32.const -1)) (i32.const 0))

(assert_return (invoke "strlen_while" (i32.const 16000)) (i32.const 199))
(assert_return (invoke "strlen_dowhile_off1" (i32.const 16000)) (i32.const 199))
(assert_return (invoke "strlen_while" (i32.const 16199)) (i32.const 0))
(assert_return (invoke "strlen_dowhile_off1" (i32.const 16199)) (i32.const 0))

;; --- Negative test: transforming copy ---
(assert_return (invoke "fill_byte_while" (i32.const 17000) (i32.const 0xaa) (i32.const 64)) (i32.const 17064))
(assert_return (invoke "copy_xor" (i32.const 17100) (i32.const 17000) (i32.const 64)))
(assert_return (invoke "load8" (i32.const 17100)) (i32.const 0xff))
(assert_return (invoke "load8" (i32.const 17163)) (i32.const 0xff))

;; --- Exact OOB partial-write preservation before trap ---
;; Fill [65480..65536) with 0x11, then copy 100 bytes starting at 65480 (traps at 65536).
;; Bytes [65480..65535] MUST have been overwritten with source bytes before trapping!
(assert_return (invoke "fill_byte_while" (i32.const 65480) (i32.const 0x11) (i32.const 56)) (i32.const 65536))
(assert_return (invoke "fill_byte_while" (i32.const 18000) (i32.const 0x77) (i32.const 100)) (i32.const 18100))
(assert_trap (invoke "copy_fwd_byte_dowhile" (i32.const 65480) (i32.const 18000) (i32.const 100))
             "out of bounds memory access")
(assert_return (invoke "load8" (i32.const 65480)) (i32.const 0x77))
(assert_return (invoke "load8" (i32.const 65535)) (i32.const 0x77))

;; Fill OOB partial-write preservation
(assert_return (invoke "fill_byte_while" (i32.const 65480) (i32.const 0x22) (i32.const 56)) (i32.const 65536))
(assert_trap (invoke "fill_byte_while" (i32.const 65480) (i32.const 0x99) (i32.const 100))
             "out of bounds memory access")
(assert_return (invoke "load8" (i32.const 65480)) (i32.const 0x99))
(assert_return (invoke "load8" (i32.const 65535)) (i32.const 0x99))

;; Backward copy uint32 underflow wraparound -> partial writes [39..0] then OOB trap!
;; dst = 0xffffffec (-20), n = 60: dst + n - 1 = 39 down to 0, then wraps to 0xffffffff -> OOB!
(assert_return (invoke "fill_byte_while" (i32.const 0) (i32.const 0x33) (i32.const 64)) (i32.const 64))
(assert_return (invoke "fill_byte_while" (i32.const 19000) (i32.const 0x88) (i32.const 64)) (i32.const 19064))
(assert_trap (invoke "copy_bwd_byte_viu" (i32.const 0xffffffec) (i32.const 19000) (i32.const 60))
             "out of bounds memory access")
(assert_return (invoke "load8" (i32.const 39)) (i32.const 0x88))
(assert_return (invoke "load8" (i32.const 0)) (i32.const 0x88))

;; Forward 32-bit address wraparound -> OOB trap!
(assert_trap (invoke "copy_fwd_byte_dowhile" (i32.const 0xfffffff0) (i32.const 1024) (i32.const 64))
             "out of bounds memory access")
(assert_trap (invoke "fill_byte_while" (i32.const 0xfffffff0) (i32.const 0x55) (i32.const 64))
             "out of bounds memory access")

;; Unbounded strlen reaching end of memory with no NUL -> OOB trap!
(assert_return (invoke "fill_byte_while" (i32.const 65472) (i32.const 0x42) (i32.const 64)) (i32.const 65536))
(assert_trap (invoke "strlen_while" (i32.const 65472)) "out of bounds memory access")
(assert_trap (invoke "strlen_dowhile_off1" (i32.const 65472)) "out of bounds memory access")

;; Bounded memchr with count > remaining memory, but needle found BEFORE OOB -> succeeds!
(assert_return (invoke "store8" (i32.const 65500) (i32.const 0x5c)))
(assert_return (invoke "memchr_twoblock" (i32.const 65472) (i32.const 200) (i32.const 0x5c)) (i32.const 28))
;; Bounded memchr with count > remaining memory and needle NOT present -> traps OOB!
(assert_trap (invoke "memchr_twoblock" (i32.const 65472) (i32.const 200) (i32.const 0x00))
             "out of bounds memory access")

;; --- Threshold boundary lengths (15, 16, 17) ---
(assert_return (invoke "init_seq" (i32.const 20000) (i32.const 32) (i32.const 0x31)))
(assert_return (invoke "copy_fwd_byte_while" (i32.const 20100) (i32.const 20000) (i32.const 15)) (i32.const 15))
(assert_return (invoke "load8" (i32.const 20114)) (i32.const 0x3f))
(assert_return (invoke "copy_fwd_byte_while" (i32.const 20200) (i32.const 20000) (i32.const 16)) (i32.const 16))
(assert_return (invoke "load8" (i32.const 20215)) (i32.const 0x40))
(assert_return (invoke "copy_fwd_byte_while" (i32.const 20300) (i32.const 20000) (i32.const 17)) (i32.const 17))
(assert_return (invoke "load8" (i32.const 20316)) (i32.const 0x41))

;; --- Memarg-offset 4x-unrolled copy ---
(assert_return (invoke "init_seq" (i32.const 21000) (i32.const 272) (i32.const 7)))
(assert_return (invoke "copy_memarg_unrolled16" (i32.const 21500) (i32.const 21000) (i32.const 272)))
(assert_return (invoke "checksum" (i32.const 21500) (i32.const 272)) (i32.const -1523636600))

;; --- f64 fill with custom NaN payload ---
(assert_return (invoke "fill_f64_bits" (i32.const 22000) (i64.const 0x7ff8000012345678) (i32.const 16)))
(assert_return (invoke "load64" (i32.const 22000)) (i64.const 0x7ff8000012345678))
(assert_return (invoke "load64" (i32.const 22120)) (i64.const 0x7ff8000012345678))

;; --- Signed load8_s scan ---
(assert_return (invoke "fill_byte_while" (i32.const 23000) (i32.const 0x10) (i32.const 64)) (i32.const 23064))
(assert_return (invoke "store8" (i32.const 23045) (i32.const 0xff)))
(assert_return (invoke "memchr_signed" (i32.const 23000) (i32.const 64) (i32.const -1)) (i32.const 45))
(assert_return (invoke "memchr_signed" (i32.const 23000) (i32.const 64) (i32.const 255)) (i32.const -1))
(assert_return (invoke "memchr_signed" (i32.const 23000) (i32.const 64) (i32.const -129)) (i32.const -1))

;; --- Negative tests: memory accesses in HeaderBB BEFORE exit check ---
;; pretest2_hdr_fill writes rem+1 bytes (17th byte at dst+16 must be 42, and at 65520 with rem=16 must trap OOB!).
(assert_return (invoke "fill_byte_while" (i32.const 24000) (i32.const 0) (i32.const 64)) (i32.const 24064))
(assert_return (invoke "pretest2_hdr_fill" (i32.const 24000) (i32.const 16)) (i32.const 42))
(assert_return (invoke "load8" (i32.const 24016)) (i32.const 42))
(assert_return (invoke "fill_byte_while" (i32.const 65520) (i32.const 0x11) (i32.const 16)) (i32.const 65536))
(assert_trap (invoke "pretest2_hdr_fill" (i32.const 65520) (i32.const 16))
             "out of bounds memory access")
(assert_return (invoke "load8" (i32.const 65535)) (i32.const 42))

;; pretest2_hdr_copy copies rem+1 bytes (17th byte at dst+16 must be 99!).
(assert_return (invoke "fill_byte_while" (i32.const 24100) (i32.const 0) (i32.const 64)) (i32.const 24164))
(assert_return (invoke "fill_byte_while" (i32.const 24200) (i32.const 0) (i32.const 64)) (i32.const 24264))
(assert_return (invoke "pretest2_hdr_copy" (i32.const 24200) (i32.const 24100) (i32.const 16)) (i32.const 99))
(assert_return (invoke "load8" (i32.const 24216)) (i32.const 99))

;; twoblk_hdr_scan_oob loads byte rem on miss: in-bounds returns mem[p+16], at 65520 with rem=16 traps OOB!
(assert_return (invoke "fill_byte_while" (i32.const 24300) (i32.const 1) (i32.const 32)) (i32.const 24332))
(assert_return (invoke "store8" (i32.const 24316) (i32.const 88)))
(assert_return (invoke "twoblk_hdr_scan_oob" (i32.const 24300) (i32.const 16)) (i32.const 88))
(assert_return (invoke "fill_byte_while" (i32.const 65520) (i32.const 1) (i32.const 16)) (i32.const 65536))
(assert_trap (invoke "twoblk_hdr_scan_oob" (i32.const 65520) (i32.const 16))
             "out of bounds memory access")
