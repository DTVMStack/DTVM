;; BLAKE3 compression benchmark (BLAKE3 spec 2.1-2.2, Wasm 1.0 MVP)
;; Clean-room implementation; IV derived mathematically in ref_algos.py.
(module
  (memory (export "memory") 1)
  (data (i32.const 512) "\67\e6\09\6a\85\ae\67\bb\72\f3\6e\3c\3a\f5\4f\a5\7f\52\0e\51\8c\68\05\9b\ab\d9\83\1f\19\cd\e0\5b")
  (data (i32.const 544) "\02\06\03\0a\07\00\04\0d\01\0b\0c\05\09\0e\0f\08")
  (data (i32.const 576) "\df\9b\57\13\e0\9c\58\14\e1\9d\59\15\e2\9e\5a\16\e3\9f\5b\17\e4\a0\5c\18\e5\a1\5d\19\e6\a2\5e\1a\e7\a3\5f\1b\e8\a4\60\1c\e9\a5\61\1d\ea\a6\62\1e\eb\a7\63\1f\ec\a8\64\20\ed\a9\65\21\ee\aa\66\22")

  (func $g (param $a i32) (param $b i32) (param $c i32) (param $d i32) (param $mx i32) (param $my i32)
    (local $va i32) (local $vb i32) (local $vc i32) (local $vd i32)
    (local.set $va (i32.load (i32.add (i32.const 128) (i32.shl (local.get $a) (i32.const 2)))))
    (local.set $vb (i32.load (i32.add (i32.const 128) (i32.shl (local.get $b) (i32.const 2)))))
    (local.set $vc (i32.load (i32.add (i32.const 128) (i32.shl (local.get $c) (i32.const 2)))))
    (local.set $vd (i32.load (i32.add (i32.const 128) (i32.shl (local.get $d) (i32.const 2)))))

    (local.set $va (i32.add (i32.add (local.get $va) (local.get $vb)) (local.get $mx)))
    (local.set $vd (i32.rotr (i32.xor (local.get $vd) (local.get $va)) (i32.const 16)))
    (local.set $vc (i32.add (local.get $vc) (local.get $vd)))
    (local.set $vb (i32.rotr (i32.xor (local.get $vb) (local.get $vc)) (i32.const 12)))
    (local.set $va (i32.add (i32.add (local.get $va) (local.get $vb)) (local.get $my)))
    (local.set $vd (i32.rotr (i32.xor (local.get $vd) (local.get $va)) (i32.const 8)))
    (local.set $vc (i32.add (local.get $vc) (local.get $vd)))
    (local.set $vb (i32.rotr (i32.xor (local.get $vb) (local.get $vc)) (i32.const 7)))

    (i32.store (i32.add (i32.const 128) (i32.shl (local.get $a) (i32.const 2))) (local.get $va))
    (i32.store (i32.add (i32.const 128) (i32.shl (local.get $b) (i32.const 2))) (local.get $vb))
    (i32.store (i32.add (i32.const 128) (i32.shl (local.get $c) (i32.const 2))) (local.get $vc))
    (i32.store (i32.add (i32.const 128) (i32.shl (local.get $d) (i32.const 2))) (local.get $vd)))

  (func $compress_one (param $counter i32)
    (local $i i32) (local $r i32) (local $idx i32)
    ;; Initialize working state v[0..15]
    (local.set $i (i32.const 0))
    (loop $init_v
      (i32.store (i32.add (i32.const 128) (local.get $i)) (i32.load (local.get $i)))
      (local.set $i (i32.add (local.get $i) (i32.const 4)))
      (br_if $init_v (i32.lt_u (local.get $i) (i32.const 32))))
    (i32.store (i32.const 160) (i32.load (i32.const 512)))
    (i32.store (i32.const 164) (i32.load (i32.const 516)))
    (i32.store (i32.const 168) (i32.load (i32.const 520)))
    (i32.store (i32.const 172) (i32.load (i32.const 524)))
    (i32.store (i32.const 176) (local.get $counter))
    (i32.store (i32.const 180) (i32.const 0))
    (i32.store (i32.const 184) (i32.const 64))
    (i32.store (i32.const 188) (i32.const 11))

    ;; Copy msg[0..15] into working tmp[0..15] (192..255)
    (local.set $i (i32.const 0))
    (loop $copy_m
      (i32.store (i32.add (i32.const 192) (local.get $i)) (i32.load (i32.add (i32.const 64) (local.get $i))))
      (local.set $i (i32.add (local.get $i) (i32.const 4)))
      (br_if $copy_m (i32.lt_u (local.get $i) (i32.const 64))))

    ;; 7 ARX rounds with message schedule permutation
    (local.set $r (i32.const 0))
    (loop $rounds
      (call $g (i32.const 0) (i32.const 4) (i32.const 8)  (i32.const 12) (i32.load (i32.const 192)) (i32.load (i32.const 196)))
      (call $g (i32.const 1) (i32.const 5) (i32.const 9)  (i32.const 13) (i32.load (i32.const 200)) (i32.load (i32.const 204)))
      (call $g (i32.const 2) (i32.const 6) (i32.const 10) (i32.const 14) (i32.load (i32.const 208)) (i32.load (i32.const 212)))
      (call $g (i32.const 3) (i32.const 7) (i32.const 11) (i32.const 15) (i32.load (i32.const 216)) (i32.load (i32.const 220)))
      (call $g (i32.const 0) (i32.const 5) (i32.const 10) (i32.const 15) (i32.load (i32.const 224)) (i32.load (i32.const 228)))
      (call $g (i32.const 1) (i32.const 6) (i32.const 11) (i32.const 12) (i32.load (i32.const 232)) (i32.load (i32.const 236)))
      (call $g (i32.const 2) (i32.const 7) (i32.const 8)  (i32.const 13) (i32.load (i32.const 240)) (i32.load (i32.const 244)))
      (call $g (i32.const 3) (i32.const 4) (i32.const 9)  (i32.const 14) (i32.load (i32.const 248)) (i32.load (i32.const 252)))

      ;; Permute tmp into 256..319, then copy back to 192..255
      (local.set $i (i32.const 0))
      (loop $perm
        (local.set $idx (i32.load8_u (i32.add (i32.const 544) (local.get $i))))
        (i32.store
          (i32.add (i32.const 256) (i32.shl (local.get $i) (i32.const 2)))
          (i32.load (i32.add (i32.const 192) (i32.shl (local.get $idx) (i32.const 2)))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br_if $perm (i32.lt_u (local.get $i) (i32.const 16))))
      (local.set $i (i32.const 0))
      (loop $wb
        (i32.store (i32.add (i32.const 192) (local.get $i)) (i32.load (i32.add (i32.const 256) (local.get $i))))
        (local.set $i (i32.add (local.get $i) (i32.const 4)))
        (br_if $wb (i32.lt_u (local.get $i) (i32.const 64))))

      (local.set $r (i32.add (local.get $r) (i32.const 1)))
      (br_if $rounds (i32.lt_u (local.get $r) (i32.const 7))))

    ;; Feed forward: msg[counter & 15] ^= v[8] ^ cv[0]; cv[i] = v[i] ^ v[i+8]
    (local.set $idx (i32.shl (i32.and (local.get $counter) (i32.const 15)) (i32.const 2)))
    (i32.store
      (i32.add (i32.const 64) (local.get $idx))
      (i32.xor
        (i32.load (i32.add (i32.const 64) (local.get $idx)))
        (i32.xor (i32.load (i32.const 160)) (i32.load (i32.const 0)))))
    (local.set $i (i32.const 0))
    (loop $ff
      (i32.store
        (local.get $i)
        (i32.xor
          (i32.load (i32.add (i32.const 128) (local.get $i)))
          (i32.load (i32.add (i32.const 160) (local.get $i)))))
      (local.set $i (i32.add (local.get $i) (i32.const 4)))
      (br_if $ff (i32.lt_u (local.get $i) (i32.const 32)))))

  (func (export "run") (param $iters i32) (result i64)
    (local $i i32)
    (local.set $i (i32.const 0))
    (loop $init_cv
      (i32.store (local.get $i) (i32.load (i32.add (i32.const 512) (local.get $i))))
      (local.set $i (i32.add (local.get $i) (i32.const 4)))
      (br_if $init_cv (i32.lt_u (local.get $i) (i32.const 32))))
    (local.set $i (i32.const 0))
    (loop $init_msg
      (i32.store (i32.add (i32.const 64) (local.get $i)) (i32.load (i32.add (i32.const 576) (local.get $i))))
      (local.set $i (i32.add (local.get $i) (i32.const 4)))
      (br_if $init_msg (i32.lt_u (local.get $i) (i32.const 64))))
    (local.set $i (i32.const 0))
    (block $done
      (br_if $done (i32.le_s (local.get $iters) (i32.const 0)))
      (loop $iter
        (call $compress_one (local.get $i))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br_if $iter (i32.lt_s (local.get $i) (local.get $iters)))))
    (i64.or
      (i64.shl (i64.extend_i32_u (i32.load (i32.const 0))) (i64.const 32))
      (i64.extend_i32_u (i32.load (i32.const 28)))))
)
