;; 256-bit CIOS Montgomery modular multiply (secp256k1 p, Wasm 1.0 MVP)
;; Clean-room implementation of Koc et al. (1996) CIOS algorithm.
(module
  (memory (export "memory") 1)
  (data (i32.const 256) "\2f\fc\ff\ff\fe\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff\ff")
  (data (i32.const 320) "\ef\cd\ab\89\67\45\23\01\ef\cd\ab\89\67\45\23\01\10\32\54\76\98\ba\dc\fe\f0\de\bc\9a\78\56\34\12")
  (data (i32.const 352) "\91\8f\7e\6d\5c\4b\3a\29\18\07\f6\e5\d4\c3\b2\a1\f0\e1\d2\c3\b4\a5\96\87\78\69\5a\4b\3c\2d\1e\0f")

  (func $mont_mul
    (local $i i32) (local $j i32) (local $off i32)
    (local $ai i64) (local $m i64) (local $carry i64) (local $prod i64) (local $s i64)
    (local $ge i32) (local $borrow i64) (local $diff i64)
    ;; Zero t[0..9]
    (local.set $i (i32.const 0))
    (loop $zero_t
      (i32.store (i32.add (i32.const 96) (local.get $i)) (i32.const 0))
      (local.set $i (i32.add (local.get $i) (i32.const 4)))
      (br_if $zero_t (i32.lt_u (local.get $i) (i32.const 40))))

    (local.set $i (i32.const 0))
    (loop $outer
      (local.set $ai (i64.extend_i32_u (i32.load (i32.shl (local.get $i) (i32.const 2)))))
      (local.set $carry (i64.const 0))
      (local.set $j (i32.const 0))
      (loop $mul_b
        (local.set $off (i32.shl (local.get $j) (i32.const 2)))
        (local.set $prod
          (i64.add
            (i64.add
              (i64.extend_i32_u (i32.load (i32.add (i32.const 96) (local.get $off))))
              (i64.mul (local.get $ai) (i64.extend_i32_u (i32.load (i32.add (i32.const 32) (local.get $off))))))
            (local.get $carry)))
        (i32.store (i32.add (i32.const 96) (local.get $off)) (i32.wrap_i64 (local.get $prod)))
        (local.set $carry (i64.shr_u (local.get $prod) (i64.const 32)))
        (local.set $j (i32.add (local.get $j) (i32.const 1)))
        (br_if $mul_b (i32.lt_u (local.get $j) (i32.const 8))))
      (local.set $s (i64.add (i64.extend_i32_u (i32.load (i32.const 128))) (local.get $carry)))
      (i32.store (i32.const 128) (i32.wrap_i64 (local.get $s)))
      (i32.store (i32.const 132) (i32.wrap_i64 (i64.shr_u (local.get $s) (i64.const 32))))

      ;; m = (t[0] * N0_INV) mod 2^32
      (local.set $m
        (i64.and
          (i64.mul
            (i64.extend_i32_u (i32.load (i32.const 96)))
            (i64.const 3525653809))
          (i64.const 4294967295)))
      (local.set $prod
        (i64.add
          (i64.extend_i32_u (i32.load (i32.const 96)))
          (i64.mul (local.get $m) (i64.extend_i32_u (i32.load (i32.const 256))))))
      (local.set $carry (i64.shr_u (local.get $prod) (i64.const 32)))

      (local.set $j (i32.const 1))
      (loop $red
        (local.set $off (i32.shl (local.get $j) (i32.const 2)))
        (local.set $prod
          (i64.add
            (i64.add
              (i64.extend_i32_u (i32.load (i32.add (i32.const 96) (local.get $off))))
              (i64.mul (local.get $m) (i64.extend_i32_u (i32.load (i32.add (i32.const 256) (local.get $off))))))
            (local.get $carry)))
        (i32.store (i32.add (i32.const 92) (local.get $off)) (i32.wrap_i64 (local.get $prod)))
        (local.set $carry (i64.shr_u (local.get $prod) (i64.const 32)))
        (local.set $j (i32.add (local.get $j) (i32.const 1)))
        (br_if $red (i32.lt_u (local.get $j) (i32.const 8))))
      (local.set $s (i64.add (i64.extend_i32_u (i32.load (i32.const 128))) (local.get $carry)))
      (i32.store (i32.const 124) (i32.wrap_i64 (local.get $s)))
      (i32.store
        (i32.const 128)
        (i32.add (i32.load (i32.const 132)) (i32.wrap_i64 (i64.shr_u (local.get $s) (i64.const 32)))))
      (i32.store (i32.const 132) (i32.const 0))

      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $outer (i32.lt_u (local.get $i) (i32.const 8))))

    ;; Conditional subtract: ge = (t[8] != 0) || (t[0..7] >= N[0..7])
    (local.set $ge (i32.ne (i32.load (i32.const 128)) (i32.const 0)))
    (if (i32.eqz (local.get $ge))
      (then
        (local.set $ge (i32.const 1))
        (local.set $i (i32.const 7))
        (block $cmp_done
          (loop $cmp
            (local.set $off (i32.shl (local.get $i) (i32.const 2)))
            (if (i32.gt_u
                  (i32.load (i32.add (i32.const 96) (local.get $off)))
                  (i32.load (i32.add (i32.const 256) (local.get $off))))
              (then (br $cmp_done)))
            (if (i32.lt_u
                  (i32.load (i32.add (i32.const 96) (local.get $off)))
                  (i32.load (i32.add (i32.const 256) (local.get $off))))
              (then
                (local.set $ge (i32.const 0))
                (br $cmp_done)))
            (br_if $cmp_done (i32.eqz (local.get $i)))
            (local.set $i (i32.sub (local.get $i) (i32.const 1)))
            (br $cmp)))))

    (if (local.get $ge)
      (then
        (local.set $borrow (i64.const 0))
        (local.set $i (i32.const 0))
        (loop $sub
          (local.set $off (i32.shl (local.get $i) (i32.const 2)))
          (local.set $diff
            (i64.sub
              (i64.sub
                (i64.extend_i32_u (i32.load (i32.add (i32.const 96) (local.get $off))))
                (i64.extend_i32_u (i32.load (i32.add (i32.const 256) (local.get $off)))))
              (local.get $borrow)))
          (i32.store (i32.add (i32.const 64) (local.get $off)) (i32.wrap_i64 (local.get $diff)))
          (local.set $borrow (i64.and (i64.shr_u (local.get $diff) (i64.const 63)) (i64.const 1)))
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br_if $sub (i32.lt_u (local.get $i) (i32.const 8)))))
      (else
        (local.set $i (i32.const 0))
        (loop $cpy
          (local.set $off (i32.shl (local.get $i) (i32.const 2)))
          (i32.store (i32.add (i32.const 64) (local.get $off)) (i32.load (i32.add (i32.const 96) (local.get $off))))
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br_if $cpy (i32.lt_u (local.get $i) (i32.const 8)))))))

  (func (export "run") (param $iters i32) (result i64)
    (local $i i32) (local $k i32)
    (local.set $k (i32.const 0))
    (loop $init
      (i32.store (local.get $k) (i32.load (i32.add (i32.const 320) (local.get $k))))
      (local.set $k (i32.add (local.get $k) (i32.const 4)))
      (br_if $init (i32.lt_u (local.get $k) (i32.const 64))))
    (local.set $i (i32.const 0))
    (block $done
      (br_if $done (i32.le_s (local.get $iters) (i32.const 0)))
      (loop $iter
        (call $mont_mul)
        ;; b = a; a = c
        (local.set $k (i32.const 0))
        (loop $rot
          (i32.store (i32.add (i32.const 32) (local.get $k)) (i32.load (local.get $k)))
          (i32.store (local.get $k) (i32.load (i32.add (i32.const 64) (local.get $k))))
          (local.set $k (i32.add (local.get $k) (i32.const 4)))
          (br_if $rot (i32.lt_u (local.get $k) (i32.const 32))))
        (if (i32.and (i32.load (i32.const 0)) (i32.const 1))
          (then
            (i32.store (i32.const 0) (i32.xor (i32.load (i32.const 0)) (i32.const 1515870810)))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br_if $iter (i32.lt_s (local.get $i) (local.get $iters)))))
    (i64.or
      (i64.shl (i64.extend_i32_u (i32.load (i32.const 0))) (i64.const 32))
      (i64.extend_i32_u (i32.load (i32.const 28)))))
)
