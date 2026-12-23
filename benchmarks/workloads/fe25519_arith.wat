;; Curve25519 / Ed25519 GF(2^255 - 19) 5x51-bit limb arithmetic (RFC 7748 §5 / RFC 8032 §5.1)
;; Strict Wasm 1.0 MVP; emulated unsigned 51x51->102-bit accumulate via 32-bit partial products.
(module
  (memory (export "memory") 1)
  (data (i32.const 256) "\01\ef\cd\ab\89\67\04\00\6a\5e\20\3c\fb\16\01\00\8b\06\8d\7d\81\a3\04\00\4d\ea\e1\08\3d\47\06\00\01\f5\62\4d\3a\b9\01\00")
  (data (i32.const 296) "\f9\e8\d7\c6\b5\a4\03\00\52\30\0e\ec\cb\a9\07\00\b0\6c\28\7c\b8\f4\00\00\a6\2d\b5\3c\c4\4b\03\00\5a\4b\3c\2d\1e\7f\00\00")

  (func $fe_reduce (param $ptr i32)
    (local $h0 i64) (local $h1 i64) (local $h2 i64) (local $h3 i64) (local $h4 i64)
    (local $c i64) (local $q i64) (local $pass i32)
    (local.set $h0 (i64.load (local.get $ptr)))
    (local.set $h1 (i64.load (i32.add (local.get $ptr) (i32.const 8))))
    (local.set $h2 (i64.load (i32.add (local.get $ptr) (i32.const 16))))
    (local.set $h3 (i64.load (i32.add (local.get $ptr) (i32.const 24))))
    (local.set $h4 (i64.load (i32.add (local.get $ptr) (i32.const 32))))

    (local.set $pass (i32.const 0))
    (loop $carry
      (local.set $c (i64.shr_u (local.get $h0) (i64.const 51)))
      (local.set $h0 (i64.and (local.get $h0) (i64.const 2251799813685247)))
      (local.set $h1 (i64.add (local.get $h1) (local.get $c)))
      (local.set $c (i64.shr_u (local.get $h1) (i64.const 51)))
      (local.set $h1 (i64.and (local.get $h1) (i64.const 2251799813685247)))
      (local.set $h2 (i64.add (local.get $h2) (local.get $c)))
      (local.set $c (i64.shr_u (local.get $h2) (i64.const 51)))
      (local.set $h2 (i64.and (local.get $h2) (i64.const 2251799813685247)))
      (local.set $h3 (i64.add (local.get $h3) (local.get $c)))
      (local.set $c (i64.shr_u (local.get $h3) (i64.const 51)))
      (local.set $h3 (i64.and (local.get $h3) (i64.const 2251799813685247)))
      (local.set $h4 (i64.add (local.get $h4) (local.get $c)))
      (local.set $c (i64.shr_u (local.get $h4) (i64.const 51)))
      (local.set $h4 (i64.and (local.get $h4) (i64.const 2251799813685247)))
      (local.set $h0 (i64.add (local.get $h0) (i64.mul (local.get $c) (i64.const 19))))
      (local.set $pass (i32.add (local.get $pass) (i32.const 1)))
      (br_if $carry (i32.lt_u (local.get $pass) (i32.const 2))))

    ;; Branchless canonical subtraction of p = 2^255 - 19 when h >= p.
    (local.set $q (i64.shr_u (i64.add (local.get $h0) (i64.const 19)) (i64.const 51)))
    (local.set $q (i64.shr_u (i64.add (local.get $h1) (local.get $q)) (i64.const 51)))
    (local.set $q (i64.shr_u (i64.add (local.get $h2) (local.get $q)) (i64.const 51)))
    (local.set $q (i64.shr_u (i64.add (local.get $h3) (local.get $q)) (i64.const 51)))
    (local.set $q (i64.shr_u (i64.add (local.get $h4) (local.get $q)) (i64.const 51)))
    (local.set $h0 (i64.add (local.get $h0) (i64.mul (local.get $q) (i64.const 19))))
    (local.set $c (i64.shr_u (local.get $h0) (i64.const 51)))
    (local.set $h0 (i64.and (local.get $h0) (i64.const 2251799813685247)))
    (local.set $h1 (i64.add (local.get $h1) (local.get $c)))
    (local.set $c (i64.shr_u (local.get $h1) (i64.const 51)))
    (local.set $h1 (i64.and (local.get $h1) (i64.const 2251799813685247)))
    (local.set $h2 (i64.add (local.get $h2) (local.get $c)))
    (local.set $c (i64.shr_u (local.get $h2) (i64.const 51)))
    (local.set $h2 (i64.and (local.get $h2) (i64.const 2251799813685247)))
    (local.set $h3 (i64.add (local.get $h3) (local.get $c)))
    (local.set $c (i64.shr_u (local.get $h3) (i64.const 51)))
    (local.set $h3 (i64.and (local.get $h3) (i64.const 2251799813685247)))
    (local.set $h4 (i64.and (i64.add (local.get $h4) (local.get $c)) (i64.const 2251799813685247)))

    (i64.store (local.get $ptr) (local.get $h0))
    (i64.store (i32.add (local.get $ptr) (i32.const 8)) (local.get $h1))
    (i64.store (i32.add (local.get $ptr) (i32.const 16)) (local.get $h2))
    (i64.store (i32.add (local.get $ptr) (i32.const 24)) (local.get $h3))
    (i64.store (i32.add (local.get $ptr) (i32.const 32)) (local.get $h4)))

  (func $fe_mul (param $dst i32) (param $ap i32) (param $bp i32)
    (local $a0l i64) (local $a1l i64) (local $a2l i64) (local $a3l i64) (local $a4l i64)
    (local $b0l i64) (local $b1l i64) (local $b2l i64) (local $b3l i64) (local $b4l i64)
    (local $b1_19 i64) (local $b2_19 i64) (local $b3_19 i64) (local $b4_19 i64)
    (local $lo0 i64) (local $hi0 i64) (local $lo1 i64) (local $hi1 i64)
    (local $lo2 i64) (local $hi2 i64) (local $lo3 i64) (local $hi3 i64)
    (local $lo4 i64) (local $hi4 i64)
    (local $ma i64) (local $mb i64) (local $a0 i64) (local $a1 i64) (local $b0 i64) (local $b1 i64)
    (local $p0 i64) (local $p1 i64) (local $p2 i64) (local $p3 i64)
    (local $mid i64) (local $plo i64) (local $phi i64) (local $nlo i64) (local $c i64)
    (local $r0 i64) (local $r1 i64) (local $r2 i64) (local $r3 i64) (local $r4 i64)

    (local.set $a0l (i64.load (local.get $ap)))
    (local.set $a1l (i64.load (i32.add (local.get $ap) (i32.const 8))))
    (local.set $a2l (i64.load (i32.add (local.get $ap) (i32.const 16))))
    (local.set $a3l (i64.load (i32.add (local.get $ap) (i32.const 24))))
    (local.set $a4l (i64.load (i32.add (local.get $ap) (i32.const 32))))
    (local.set $b0l (i64.load (local.get $bp)))
    (local.set $b1l (i64.load (i32.add (local.get $bp) (i32.const 8))))
    (local.set $b2l (i64.load (i32.add (local.get $bp) (i32.const 16))))
    (local.set $b3l (i64.load (i32.add (local.get $bp) (i32.const 24))))
    (local.set $b4l (i64.load (i32.add (local.get $bp) (i32.const 32))))
    (local.set $b1_19 (i64.mul (local.get $b1l) (i64.const 19)))
    (local.set $b2_19 (i64.mul (local.get $b2l) (i64.const 19)))
    (local.set $b3_19 (i64.mul (local.get $b3l) (i64.const 19)))
    (local.set $b4_19 (i64.mul (local.get $b4l) (i64.const 19)))

    (local.set $lo0 (i64.const 0))
    (local.set $hi0 (i64.const 0))
    (local.set $ma (local.get $a0l))
    (local.set $mb (local.get $b0l))
    (local.set $a0 (i64.and (local.get $ma) (i64.const 4294967295)))
    (local.set $a1 (i64.shr_u (local.get $ma) (i64.const 32)))
    (local.set $b0 (i64.and (local.get $mb) (i64.const 4294967295)))
    (local.set $b1 (i64.shr_u (local.get $mb) (i64.const 32)))
    (local.set $p0 (i64.mul (local.get $a0) (local.get $b0)))
    (local.set $p1 (i64.mul (local.get $a0) (local.get $b1)))
    (local.set $p2 (i64.mul (local.get $a1) (local.get $b0)))
    (local.set $p3 (i64.mul (local.get $a1) (local.get $b1)))
    (local.set $mid
      (i64.add
        (i64.add (i64.shr_u (local.get $p0) (i64.const 32)) (i64.and (local.get $p1) (i64.const 4294967295)))
        (i64.and (local.get $p2) (i64.const 4294967295))))
    (local.set $plo
      (i64.or
        (i64.and (local.get $p0) (i64.const 4294967295))
        (i64.shl (local.get $mid) (i64.const 32))))
    (local.set $phi
      (i64.add
        (i64.add (i64.shr_u (local.get $mid) (i64.const 32)) (i64.shr_u (local.get $p1) (i64.const 32)))
        (i64.add (i64.shr_u (local.get $p2) (i64.const 32)) (local.get $p3))))
    (local.set $nlo (i64.add (local.get $lo0) (local.get $plo)))
    (local.set $hi0
      (i64.add
        (i64.add (local.get $hi0) (local.get $phi))
        (i64.extend_i32_u (i64.lt_u (local.get $nlo) (local.get $lo0)))))
    (local.set $lo0 (local.get $nlo))
    (local.set $ma (local.get $a1l))
    (local.set $mb (local.get $b4_19))
    (local.set $a0 (i64.and (local.get $ma) (i64.const 4294967295)))
    (local.set $a1 (i64.shr_u (local.get $ma) (i64.const 32)))
    (local.set $b0 (i64.and (local.get $mb) (i64.const 4294967295)))
    (local.set $b1 (i64.shr_u (local.get $mb) (i64.const 32)))
    (local.set $p0 (i64.mul (local.get $a0) (local.get $b0)))
    (local.set $p1 (i64.mul (local.get $a0) (local.get $b1)))
    (local.set $p2 (i64.mul (local.get $a1) (local.get $b0)))
    (local.set $p3 (i64.mul (local.get $a1) (local.get $b1)))
    (local.set $mid
      (i64.add
        (i64.add (i64.shr_u (local.get $p0) (i64.const 32)) (i64.and (local.get $p1) (i64.const 4294967295)))
        (i64.and (local.get $p2) (i64.const 4294967295))))
    (local.set $plo
      (i64.or
        (i64.and (local.get $p0) (i64.const 4294967295))
        (i64.shl (local.get $mid) (i64.const 32))))
    (local.set $phi
      (i64.add
        (i64.add (i64.shr_u (local.get $mid) (i64.const 32)) (i64.shr_u (local.get $p1) (i64.const 32)))
        (i64.add (i64.shr_u (local.get $p2) (i64.const 32)) (local.get $p3))))
    (local.set $nlo (i64.add (local.get $lo0) (local.get $plo)))
    (local.set $hi0
      (i64.add
        (i64.add (local.get $hi0) (local.get $phi))
        (i64.extend_i32_u (i64.lt_u (local.get $nlo) (local.get $lo0)))))
    (local.set $lo0 (local.get $nlo))
    (local.set $ma (local.get $a2l))
    (local.set $mb (local.get $b3_19))
    (local.set $a0 (i64.and (local.get $ma) (i64.const 4294967295)))
    (local.set $a1 (i64.shr_u (local.get $ma) (i64.const 32)))
    (local.set $b0 (i64.and (local.get $mb) (i64.const 4294967295)))
    (local.set $b1 (i64.shr_u (local.get $mb) (i64.const 32)))
    (local.set $p0 (i64.mul (local.get $a0) (local.get $b0)))
    (local.set $p1 (i64.mul (local.get $a0) (local.get $b1)))
    (local.set $p2 (i64.mul (local.get $a1) (local.get $b0)))
    (local.set $p3 (i64.mul (local.get $a1) (local.get $b1)))
    (local.set $mid
      (i64.add
        (i64.add (i64.shr_u (local.get $p0) (i64.const 32)) (i64.and (local.get $p1) (i64.const 4294967295)))
        (i64.and (local.get $p2) (i64.const 4294967295))))
    (local.set $plo
      (i64.or
        (i64.and (local.get $p0) (i64.const 4294967295))
        (i64.shl (local.get $mid) (i64.const 32))))
    (local.set $phi
      (i64.add
        (i64.add (i64.shr_u (local.get $mid) (i64.const 32)) (i64.shr_u (local.get $p1) (i64.const 32)))
        (i64.add (i64.shr_u (local.get $p2) (i64.const 32)) (local.get $p3))))
    (local.set $nlo (i64.add (local.get $lo0) (local.get $plo)))
    (local.set $hi0
      (i64.add
        (i64.add (local.get $hi0) (local.get $phi))
        (i64.extend_i32_u (i64.lt_u (local.get $nlo) (local.get $lo0)))))
    (local.set $lo0 (local.get $nlo))
    (local.set $ma (local.get $a3l))
    (local.set $mb (local.get $b2_19))
    (local.set $a0 (i64.and (local.get $ma) (i64.const 4294967295)))
    (local.set $a1 (i64.shr_u (local.get $ma) (i64.const 32)))
    (local.set $b0 (i64.and (local.get $mb) (i64.const 4294967295)))
    (local.set $b1 (i64.shr_u (local.get $mb) (i64.const 32)))
    (local.set $p0 (i64.mul (local.get $a0) (local.get $b0)))
    (local.set $p1 (i64.mul (local.get $a0) (local.get $b1)))
    (local.set $p2 (i64.mul (local.get $a1) (local.get $b0)))
    (local.set $p3 (i64.mul (local.get $a1) (local.get $b1)))
    (local.set $mid
      (i64.add
        (i64.add (i64.shr_u (local.get $p0) (i64.const 32)) (i64.and (local.get $p1) (i64.const 4294967295)))
        (i64.and (local.get $p2) (i64.const 4294967295))))
    (local.set $plo
      (i64.or
        (i64.and (local.get $p0) (i64.const 4294967295))
        (i64.shl (local.get $mid) (i64.const 32))))
    (local.set $phi
      (i64.add
        (i64.add (i64.shr_u (local.get $mid) (i64.const 32)) (i64.shr_u (local.get $p1) (i64.const 32)))
        (i64.add (i64.shr_u (local.get $p2) (i64.const 32)) (local.get $p3))))
    (local.set $nlo (i64.add (local.get $lo0) (local.get $plo)))
    (local.set $hi0
      (i64.add
        (i64.add (local.get $hi0) (local.get $phi))
        (i64.extend_i32_u (i64.lt_u (local.get $nlo) (local.get $lo0)))))
    (local.set $lo0 (local.get $nlo))
    (local.set $ma (local.get $a4l))
    (local.set $mb (local.get $b1_19))
    (local.set $a0 (i64.and (local.get $ma) (i64.const 4294967295)))
    (local.set $a1 (i64.shr_u (local.get $ma) (i64.const 32)))
    (local.set $b0 (i64.and (local.get $mb) (i64.const 4294967295)))
    (local.set $b1 (i64.shr_u (local.get $mb) (i64.const 32)))
    (local.set $p0 (i64.mul (local.get $a0) (local.get $b0)))
    (local.set $p1 (i64.mul (local.get $a0) (local.get $b1)))
    (local.set $p2 (i64.mul (local.get $a1) (local.get $b0)))
    (local.set $p3 (i64.mul (local.get $a1) (local.get $b1)))
    (local.set $mid
      (i64.add
        (i64.add (i64.shr_u (local.get $p0) (i64.const 32)) (i64.and (local.get $p1) (i64.const 4294967295)))
        (i64.and (local.get $p2) (i64.const 4294967295))))
    (local.set $plo
      (i64.or
        (i64.and (local.get $p0) (i64.const 4294967295))
        (i64.shl (local.get $mid) (i64.const 32))))
    (local.set $phi
      (i64.add
        (i64.add (i64.shr_u (local.get $mid) (i64.const 32)) (i64.shr_u (local.get $p1) (i64.const 32)))
        (i64.add (i64.shr_u (local.get $p2) (i64.const 32)) (local.get $p3))))
    (local.set $nlo (i64.add (local.get $lo0) (local.get $plo)))
    (local.set $hi0
      (i64.add
        (i64.add (local.get $hi0) (local.get $phi))
        (i64.extend_i32_u (i64.lt_u (local.get $nlo) (local.get $lo0)))))
    (local.set $lo0 (local.get $nlo))
    (local.set $lo1 (i64.const 0))
    (local.set $hi1 (i64.const 0))
    (local.set $ma (local.get $a0l))
    (local.set $mb (local.get $b1l))
    (local.set $a0 (i64.and (local.get $ma) (i64.const 4294967295)))
    (local.set $a1 (i64.shr_u (local.get $ma) (i64.const 32)))
    (local.set $b0 (i64.and (local.get $mb) (i64.const 4294967295)))
    (local.set $b1 (i64.shr_u (local.get $mb) (i64.const 32)))
    (local.set $p0 (i64.mul (local.get $a0) (local.get $b0)))
    (local.set $p1 (i64.mul (local.get $a0) (local.get $b1)))
    (local.set $p2 (i64.mul (local.get $a1) (local.get $b0)))
    (local.set $p3 (i64.mul (local.get $a1) (local.get $b1)))
    (local.set $mid
      (i64.add
        (i64.add (i64.shr_u (local.get $p0) (i64.const 32)) (i64.and (local.get $p1) (i64.const 4294967295)))
        (i64.and (local.get $p2) (i64.const 4294967295))))
    (local.set $plo
      (i64.or
        (i64.and (local.get $p0) (i64.const 4294967295))
        (i64.shl (local.get $mid) (i64.const 32))))
    (local.set $phi
      (i64.add
        (i64.add (i64.shr_u (local.get $mid) (i64.const 32)) (i64.shr_u (local.get $p1) (i64.const 32)))
        (i64.add (i64.shr_u (local.get $p2) (i64.const 32)) (local.get $p3))))
    (local.set $nlo (i64.add (local.get $lo1) (local.get $plo)))
    (local.set $hi1
      (i64.add
        (i64.add (local.get $hi1) (local.get $phi))
        (i64.extend_i32_u (i64.lt_u (local.get $nlo) (local.get $lo1)))))
    (local.set $lo1 (local.get $nlo))
    (local.set $ma (local.get $a1l))
    (local.set $mb (local.get $b0l))
    (local.set $a0 (i64.and (local.get $ma) (i64.const 4294967295)))
    (local.set $a1 (i64.shr_u (local.get $ma) (i64.const 32)))
    (local.set $b0 (i64.and (local.get $mb) (i64.const 4294967295)))
    (local.set $b1 (i64.shr_u (local.get $mb) (i64.const 32)))
    (local.set $p0 (i64.mul (local.get $a0) (local.get $b0)))
    (local.set $p1 (i64.mul (local.get $a0) (local.get $b1)))
    (local.set $p2 (i64.mul (local.get $a1) (local.get $b0)))
    (local.set $p3 (i64.mul (local.get $a1) (local.get $b1)))
    (local.set $mid
      (i64.add
        (i64.add (i64.shr_u (local.get $p0) (i64.const 32)) (i64.and (local.get $p1) (i64.const 4294967295)))
        (i64.and (local.get $p2) (i64.const 4294967295))))
    (local.set $plo
      (i64.or
        (i64.and (local.get $p0) (i64.const 4294967295))
        (i64.shl (local.get $mid) (i64.const 32))))
    (local.set $phi
      (i64.add
        (i64.add (i64.shr_u (local.get $mid) (i64.const 32)) (i64.shr_u (local.get $p1) (i64.const 32)))
        (i64.add (i64.shr_u (local.get $p2) (i64.const 32)) (local.get $p3))))
    (local.set $nlo (i64.add (local.get $lo1) (local.get $plo)))
    (local.set $hi1
      (i64.add
        (i64.add (local.get $hi1) (local.get $phi))
        (i64.extend_i32_u (i64.lt_u (local.get $nlo) (local.get $lo1)))))
    (local.set $lo1 (local.get $nlo))
    (local.set $ma (local.get $a2l))
    (local.set $mb (local.get $b4_19))
    (local.set $a0 (i64.and (local.get $ma) (i64.const 4294967295)))
    (local.set $a1 (i64.shr_u (local.get $ma) (i64.const 32)))
    (local.set $b0 (i64.and (local.get $mb) (i64.const 4294967295)))
    (local.set $b1 (i64.shr_u (local.get $mb) (i64.const 32)))
    (local.set $p0 (i64.mul (local.get $a0) (local.get $b0)))
    (local.set $p1 (i64.mul (local.get $a0) (local.get $b1)))
    (local.set $p2 (i64.mul (local.get $a1) (local.get $b0)))
    (local.set $p3 (i64.mul (local.get $a1) (local.get $b1)))
    (local.set $mid
      (i64.add
        (i64.add (i64.shr_u (local.get $p0) (i64.const 32)) (i64.and (local.get $p1) (i64.const 4294967295)))
        (i64.and (local.get $p2) (i64.const 4294967295))))
    (local.set $plo
      (i64.or
        (i64.and (local.get $p0) (i64.const 4294967295))
        (i64.shl (local.get $mid) (i64.const 32))))
    (local.set $phi
      (i64.add
        (i64.add (i64.shr_u (local.get $mid) (i64.const 32)) (i64.shr_u (local.get $p1) (i64.const 32)))
        (i64.add (i64.shr_u (local.get $p2) (i64.const 32)) (local.get $p3))))
    (local.set $nlo (i64.add (local.get $lo1) (local.get $plo)))
    (local.set $hi1
      (i64.add
        (i64.add (local.get $hi1) (local.get $phi))
        (i64.extend_i32_u (i64.lt_u (local.get $nlo) (local.get $lo1)))))
    (local.set $lo1 (local.get $nlo))
    (local.set $ma (local.get $a3l))
    (local.set $mb (local.get $b3_19))
    (local.set $a0 (i64.and (local.get $ma) (i64.const 4294967295)))
    (local.set $a1 (i64.shr_u (local.get $ma) (i64.const 32)))
    (local.set $b0 (i64.and (local.get $mb) (i64.const 4294967295)))
    (local.set $b1 (i64.shr_u (local.get $mb) (i64.const 32)))
    (local.set $p0 (i64.mul (local.get $a0) (local.get $b0)))
    (local.set $p1 (i64.mul (local.get $a0) (local.get $b1)))
    (local.set $p2 (i64.mul (local.get $a1) (local.get $b0)))
    (local.set $p3 (i64.mul (local.get $a1) (local.get $b1)))
    (local.set $mid
      (i64.add
        (i64.add (i64.shr_u (local.get $p0) (i64.const 32)) (i64.and (local.get $p1) (i64.const 4294967295)))
        (i64.and (local.get $p2) (i64.const 4294967295))))
    (local.set $plo
      (i64.or
        (i64.and (local.get $p0) (i64.const 4294967295))
        (i64.shl (local.get $mid) (i64.const 32))))
    (local.set $phi
      (i64.add
        (i64.add (i64.shr_u (local.get $mid) (i64.const 32)) (i64.shr_u (local.get $p1) (i64.const 32)))
        (i64.add (i64.shr_u (local.get $p2) (i64.const 32)) (local.get $p3))))
    (local.set $nlo (i64.add (local.get $lo1) (local.get $plo)))
    (local.set $hi1
      (i64.add
        (i64.add (local.get $hi1) (local.get $phi))
        (i64.extend_i32_u (i64.lt_u (local.get $nlo) (local.get $lo1)))))
    (local.set $lo1 (local.get $nlo))
    (local.set $ma (local.get $a4l))
    (local.set $mb (local.get $b2_19))
    (local.set $a0 (i64.and (local.get $ma) (i64.const 4294967295)))
    (local.set $a1 (i64.shr_u (local.get $ma) (i64.const 32)))
    (local.set $b0 (i64.and (local.get $mb) (i64.const 4294967295)))
    (local.set $b1 (i64.shr_u (local.get $mb) (i64.const 32)))
    (local.set $p0 (i64.mul (local.get $a0) (local.get $b0)))
    (local.set $p1 (i64.mul (local.get $a0) (local.get $b1)))
    (local.set $p2 (i64.mul (local.get $a1) (local.get $b0)))
    (local.set $p3 (i64.mul (local.get $a1) (local.get $b1)))
    (local.set $mid
      (i64.add
        (i64.add (i64.shr_u (local.get $p0) (i64.const 32)) (i64.and (local.get $p1) (i64.const 4294967295)))
        (i64.and (local.get $p2) (i64.const 4294967295))))
    (local.set $plo
      (i64.or
        (i64.and (local.get $p0) (i64.const 4294967295))
        (i64.shl (local.get $mid) (i64.const 32))))
    (local.set $phi
      (i64.add
        (i64.add (i64.shr_u (local.get $mid) (i64.const 32)) (i64.shr_u (local.get $p1) (i64.const 32)))
        (i64.add (i64.shr_u (local.get $p2) (i64.const 32)) (local.get $p3))))
    (local.set $nlo (i64.add (local.get $lo1) (local.get $plo)))
    (local.set $hi1
      (i64.add
        (i64.add (local.get $hi1) (local.get $phi))
        (i64.extend_i32_u (i64.lt_u (local.get $nlo) (local.get $lo1)))))
    (local.set $lo1 (local.get $nlo))
    (local.set $lo2 (i64.const 0))
    (local.set $hi2 (i64.const 0))
    (local.set $ma (local.get $a0l))
    (local.set $mb (local.get $b2l))
    (local.set $a0 (i64.and (local.get $ma) (i64.const 4294967295)))
    (local.set $a1 (i64.shr_u (local.get $ma) (i64.const 32)))
    (local.set $b0 (i64.and (local.get $mb) (i64.const 4294967295)))
    (local.set $b1 (i64.shr_u (local.get $mb) (i64.const 32)))
    (local.set $p0 (i64.mul (local.get $a0) (local.get $b0)))
    (local.set $p1 (i64.mul (local.get $a0) (local.get $b1)))
    (local.set $p2 (i64.mul (local.get $a1) (local.get $b0)))
    (local.set $p3 (i64.mul (local.get $a1) (local.get $b1)))
    (local.set $mid
      (i64.add
        (i64.add (i64.shr_u (local.get $p0) (i64.const 32)) (i64.and (local.get $p1) (i64.const 4294967295)))
        (i64.and (local.get $p2) (i64.const 4294967295))))
    (local.set $plo
      (i64.or
        (i64.and (local.get $p0) (i64.const 4294967295))
        (i64.shl (local.get $mid) (i64.const 32))))
    (local.set $phi
      (i64.add
        (i64.add (i64.shr_u (local.get $mid) (i64.const 32)) (i64.shr_u (local.get $p1) (i64.const 32)))
        (i64.add (i64.shr_u (local.get $p2) (i64.const 32)) (local.get $p3))))
    (local.set $nlo (i64.add (local.get $lo2) (local.get $plo)))
    (local.set $hi2
      (i64.add
        (i64.add (local.get $hi2) (local.get $phi))
        (i64.extend_i32_u (i64.lt_u (local.get $nlo) (local.get $lo2)))))
    (local.set $lo2 (local.get $nlo))
    (local.set $ma (local.get $a1l))
    (local.set $mb (local.get $b1l))
    (local.set $a0 (i64.and (local.get $ma) (i64.const 4294967295)))
    (local.set $a1 (i64.shr_u (local.get $ma) (i64.const 32)))
    (local.set $b0 (i64.and (local.get $mb) (i64.const 4294967295)))
    (local.set $b1 (i64.shr_u (local.get $mb) (i64.const 32)))
    (local.set $p0 (i64.mul (local.get $a0) (local.get $b0)))
    (local.set $p1 (i64.mul (local.get $a0) (local.get $b1)))
    (local.set $p2 (i64.mul (local.get $a1) (local.get $b0)))
    (local.set $p3 (i64.mul (local.get $a1) (local.get $b1)))
    (local.set $mid
      (i64.add
        (i64.add (i64.shr_u (local.get $p0) (i64.const 32)) (i64.and (local.get $p1) (i64.const 4294967295)))
        (i64.and (local.get $p2) (i64.const 4294967295))))
    (local.set $plo
      (i64.or
        (i64.and (local.get $p0) (i64.const 4294967295))
        (i64.shl (local.get $mid) (i64.const 32))))
    (local.set $phi
      (i64.add
        (i64.add (i64.shr_u (local.get $mid) (i64.const 32)) (i64.shr_u (local.get $p1) (i64.const 32)))
        (i64.add (i64.shr_u (local.get $p2) (i64.const 32)) (local.get $p3))))
    (local.set $nlo (i64.add (local.get $lo2) (local.get $plo)))
    (local.set $hi2
      (i64.add
        (i64.add (local.get $hi2) (local.get $phi))
        (i64.extend_i32_u (i64.lt_u (local.get $nlo) (local.get $lo2)))))
    (local.set $lo2 (local.get $nlo))
    (local.set $ma (local.get $a2l))
    (local.set $mb (local.get $b0l))
    (local.set $a0 (i64.and (local.get $ma) (i64.const 4294967295)))
    (local.set $a1 (i64.shr_u (local.get $ma) (i64.const 32)))
    (local.set $b0 (i64.and (local.get $mb) (i64.const 4294967295)))
    (local.set $b1 (i64.shr_u (local.get $mb) (i64.const 32)))
    (local.set $p0 (i64.mul (local.get $a0) (local.get $b0)))
    (local.set $p1 (i64.mul (local.get $a0) (local.get $b1)))
    (local.set $p2 (i64.mul (local.get $a1) (local.get $b0)))
    (local.set $p3 (i64.mul (local.get $a1) (local.get $b1)))
    (local.set $mid
      (i64.add
        (i64.add (i64.shr_u (local.get $p0) (i64.const 32)) (i64.and (local.get $p1) (i64.const 4294967295)))
        (i64.and (local.get $p2) (i64.const 4294967295))))
    (local.set $plo
      (i64.or
        (i64.and (local.get $p0) (i64.const 4294967295))
        (i64.shl (local.get $mid) (i64.const 32))))
    (local.set $phi
      (i64.add
        (i64.add (i64.shr_u (local.get $mid) (i64.const 32)) (i64.shr_u (local.get $p1) (i64.const 32)))
        (i64.add (i64.shr_u (local.get $p2) (i64.const 32)) (local.get $p3))))
    (local.set $nlo (i64.add (local.get $lo2) (local.get $plo)))
    (local.set $hi2
      (i64.add
        (i64.add (local.get $hi2) (local.get $phi))
        (i64.extend_i32_u (i64.lt_u (local.get $nlo) (local.get $lo2)))))
    (local.set $lo2 (local.get $nlo))
    (local.set $ma (local.get $a3l))
    (local.set $mb (local.get $b4_19))
    (local.set $a0 (i64.and (local.get $ma) (i64.const 4294967295)))
    (local.set $a1 (i64.shr_u (local.get $ma) (i64.const 32)))
    (local.set $b0 (i64.and (local.get $mb) (i64.const 4294967295)))
    (local.set $b1 (i64.shr_u (local.get $mb) (i64.const 32)))
    (local.set $p0 (i64.mul (local.get $a0) (local.get $b0)))
    (local.set $p1 (i64.mul (local.get $a0) (local.get $b1)))
    (local.set $p2 (i64.mul (local.get $a1) (local.get $b0)))
    (local.set $p3 (i64.mul (local.get $a1) (local.get $b1)))
    (local.set $mid
      (i64.add
        (i64.add (i64.shr_u (local.get $p0) (i64.const 32)) (i64.and (local.get $p1) (i64.const 4294967295)))
        (i64.and (local.get $p2) (i64.const 4294967295))))
    (local.set $plo
      (i64.or
        (i64.and (local.get $p0) (i64.const 4294967295))
        (i64.shl (local.get $mid) (i64.const 32))))
    (local.set $phi
      (i64.add
        (i64.add (i64.shr_u (local.get $mid) (i64.const 32)) (i64.shr_u (local.get $p1) (i64.const 32)))
        (i64.add (i64.shr_u (local.get $p2) (i64.const 32)) (local.get $p3))))
    (local.set $nlo (i64.add (local.get $lo2) (local.get $plo)))
    (local.set $hi2
      (i64.add
        (i64.add (local.get $hi2) (local.get $phi))
        (i64.extend_i32_u (i64.lt_u (local.get $nlo) (local.get $lo2)))))
    (local.set $lo2 (local.get $nlo))
    (local.set $ma (local.get $a4l))
    (local.set $mb (local.get $b3_19))
    (local.set $a0 (i64.and (local.get $ma) (i64.const 4294967295)))
    (local.set $a1 (i64.shr_u (local.get $ma) (i64.const 32)))
    (local.set $b0 (i64.and (local.get $mb) (i64.const 4294967295)))
    (local.set $b1 (i64.shr_u (local.get $mb) (i64.const 32)))
    (local.set $p0 (i64.mul (local.get $a0) (local.get $b0)))
    (local.set $p1 (i64.mul (local.get $a0) (local.get $b1)))
    (local.set $p2 (i64.mul (local.get $a1) (local.get $b0)))
    (local.set $p3 (i64.mul (local.get $a1) (local.get $b1)))
    (local.set $mid
      (i64.add
        (i64.add (i64.shr_u (local.get $p0) (i64.const 32)) (i64.and (local.get $p1) (i64.const 4294967295)))
        (i64.and (local.get $p2) (i64.const 4294967295))))
    (local.set $plo
      (i64.or
        (i64.and (local.get $p0) (i64.const 4294967295))
        (i64.shl (local.get $mid) (i64.const 32))))
    (local.set $phi
      (i64.add
        (i64.add (i64.shr_u (local.get $mid) (i64.const 32)) (i64.shr_u (local.get $p1) (i64.const 32)))
        (i64.add (i64.shr_u (local.get $p2) (i64.const 32)) (local.get $p3))))
    (local.set $nlo (i64.add (local.get $lo2) (local.get $plo)))
    (local.set $hi2
      (i64.add
        (i64.add (local.get $hi2) (local.get $phi))
        (i64.extend_i32_u (i64.lt_u (local.get $nlo) (local.get $lo2)))))
    (local.set $lo2 (local.get $nlo))
    (local.set $lo3 (i64.const 0))
    (local.set $hi3 (i64.const 0))
    (local.set $ma (local.get $a0l))
    (local.set $mb (local.get $b3l))
    (local.set $a0 (i64.and (local.get $ma) (i64.const 4294967295)))
    (local.set $a1 (i64.shr_u (local.get $ma) (i64.const 32)))
    (local.set $b0 (i64.and (local.get $mb) (i64.const 4294967295)))
    (local.set $b1 (i64.shr_u (local.get $mb) (i64.const 32)))
    (local.set $p0 (i64.mul (local.get $a0) (local.get $b0)))
    (local.set $p1 (i64.mul (local.get $a0) (local.get $b1)))
    (local.set $p2 (i64.mul (local.get $a1) (local.get $b0)))
    (local.set $p3 (i64.mul (local.get $a1) (local.get $b1)))
    (local.set $mid
      (i64.add
        (i64.add (i64.shr_u (local.get $p0) (i64.const 32)) (i64.and (local.get $p1) (i64.const 4294967295)))
        (i64.and (local.get $p2) (i64.const 4294967295))))
    (local.set $plo
      (i64.or
        (i64.and (local.get $p0) (i64.const 4294967295))
        (i64.shl (local.get $mid) (i64.const 32))))
    (local.set $phi
      (i64.add
        (i64.add (i64.shr_u (local.get $mid) (i64.const 32)) (i64.shr_u (local.get $p1) (i64.const 32)))
        (i64.add (i64.shr_u (local.get $p2) (i64.const 32)) (local.get $p3))))
    (local.set $nlo (i64.add (local.get $lo3) (local.get $plo)))
    (local.set $hi3
      (i64.add
        (i64.add (local.get $hi3) (local.get $phi))
        (i64.extend_i32_u (i64.lt_u (local.get $nlo) (local.get $lo3)))))
    (local.set $lo3 (local.get $nlo))
    (local.set $ma (local.get $a1l))
    (local.set $mb (local.get $b2l))
    (local.set $a0 (i64.and (local.get $ma) (i64.const 4294967295)))
    (local.set $a1 (i64.shr_u (local.get $ma) (i64.const 32)))
    (local.set $b0 (i64.and (local.get $mb) (i64.const 4294967295)))
    (local.set $b1 (i64.shr_u (local.get $mb) (i64.const 32)))
    (local.set $p0 (i64.mul (local.get $a0) (local.get $b0)))
    (local.set $p1 (i64.mul (local.get $a0) (local.get $b1)))
    (local.set $p2 (i64.mul (local.get $a1) (local.get $b0)))
    (local.set $p3 (i64.mul (local.get $a1) (local.get $b1)))
    (local.set $mid
      (i64.add
        (i64.add (i64.shr_u (local.get $p0) (i64.const 32)) (i64.and (local.get $p1) (i64.const 4294967295)))
        (i64.and (local.get $p2) (i64.const 4294967295))))
    (local.set $plo
      (i64.or
        (i64.and (local.get $p0) (i64.const 4294967295))
        (i64.shl (local.get $mid) (i64.const 32))))
    (local.set $phi
      (i64.add
        (i64.add (i64.shr_u (local.get $mid) (i64.const 32)) (i64.shr_u (local.get $p1) (i64.const 32)))
        (i64.add (i64.shr_u (local.get $p2) (i64.const 32)) (local.get $p3))))
    (local.set $nlo (i64.add (local.get $lo3) (local.get $plo)))
    (local.set $hi3
      (i64.add
        (i64.add (local.get $hi3) (local.get $phi))
        (i64.extend_i32_u (i64.lt_u (local.get $nlo) (local.get $lo3)))))
    (local.set $lo3 (local.get $nlo))
    (local.set $ma (local.get $a2l))
    (local.set $mb (local.get $b1l))
    (local.set $a0 (i64.and (local.get $ma) (i64.const 4294967295)))
    (local.set $a1 (i64.shr_u (local.get $ma) (i64.const 32)))
    (local.set $b0 (i64.and (local.get $mb) (i64.const 4294967295)))
    (local.set $b1 (i64.shr_u (local.get $mb) (i64.const 32)))
    (local.set $p0 (i64.mul (local.get $a0) (local.get $b0)))
    (local.set $p1 (i64.mul (local.get $a0) (local.get $b1)))
    (local.set $p2 (i64.mul (local.get $a1) (local.get $b0)))
    (local.set $p3 (i64.mul (local.get $a1) (local.get $b1)))
    (local.set $mid
      (i64.add
        (i64.add (i64.shr_u (local.get $p0) (i64.const 32)) (i64.and (local.get $p1) (i64.const 4294967295)))
        (i64.and (local.get $p2) (i64.const 4294967295))))
    (local.set $plo
      (i64.or
        (i64.and (local.get $p0) (i64.const 4294967295))
        (i64.shl (local.get $mid) (i64.const 32))))
    (local.set $phi
      (i64.add
        (i64.add (i64.shr_u (local.get $mid) (i64.const 32)) (i64.shr_u (local.get $p1) (i64.const 32)))
        (i64.add (i64.shr_u (local.get $p2) (i64.const 32)) (local.get $p3))))
    (local.set $nlo (i64.add (local.get $lo3) (local.get $plo)))
    (local.set $hi3
      (i64.add
        (i64.add (local.get $hi3) (local.get $phi))
        (i64.extend_i32_u (i64.lt_u (local.get $nlo) (local.get $lo3)))))
    (local.set $lo3 (local.get $nlo))
    (local.set $ma (local.get $a3l))
    (local.set $mb (local.get $b0l))
    (local.set $a0 (i64.and (local.get $ma) (i64.const 4294967295)))
    (local.set $a1 (i64.shr_u (local.get $ma) (i64.const 32)))
    (local.set $b0 (i64.and (local.get $mb) (i64.const 4294967295)))
    (local.set $b1 (i64.shr_u (local.get $mb) (i64.const 32)))
    (local.set $p0 (i64.mul (local.get $a0) (local.get $b0)))
    (local.set $p1 (i64.mul (local.get $a0) (local.get $b1)))
    (local.set $p2 (i64.mul (local.get $a1) (local.get $b0)))
    (local.set $p3 (i64.mul (local.get $a1) (local.get $b1)))
    (local.set $mid
      (i64.add
        (i64.add (i64.shr_u (local.get $p0) (i64.const 32)) (i64.and (local.get $p1) (i64.const 4294967295)))
        (i64.and (local.get $p2) (i64.const 4294967295))))
    (local.set $plo
      (i64.or
        (i64.and (local.get $p0) (i64.const 4294967295))
        (i64.shl (local.get $mid) (i64.const 32))))
    (local.set $phi
      (i64.add
        (i64.add (i64.shr_u (local.get $mid) (i64.const 32)) (i64.shr_u (local.get $p1) (i64.const 32)))
        (i64.add (i64.shr_u (local.get $p2) (i64.const 32)) (local.get $p3))))
    (local.set $nlo (i64.add (local.get $lo3) (local.get $plo)))
    (local.set $hi3
      (i64.add
        (i64.add (local.get $hi3) (local.get $phi))
        (i64.extend_i32_u (i64.lt_u (local.get $nlo) (local.get $lo3)))))
    (local.set $lo3 (local.get $nlo))
    (local.set $ma (local.get $a4l))
    (local.set $mb (local.get $b4_19))
    (local.set $a0 (i64.and (local.get $ma) (i64.const 4294967295)))
    (local.set $a1 (i64.shr_u (local.get $ma) (i64.const 32)))
    (local.set $b0 (i64.and (local.get $mb) (i64.const 4294967295)))
    (local.set $b1 (i64.shr_u (local.get $mb) (i64.const 32)))
    (local.set $p0 (i64.mul (local.get $a0) (local.get $b0)))
    (local.set $p1 (i64.mul (local.get $a0) (local.get $b1)))
    (local.set $p2 (i64.mul (local.get $a1) (local.get $b0)))
    (local.set $p3 (i64.mul (local.get $a1) (local.get $b1)))
    (local.set $mid
      (i64.add
        (i64.add (i64.shr_u (local.get $p0) (i64.const 32)) (i64.and (local.get $p1) (i64.const 4294967295)))
        (i64.and (local.get $p2) (i64.const 4294967295))))
    (local.set $plo
      (i64.or
        (i64.and (local.get $p0) (i64.const 4294967295))
        (i64.shl (local.get $mid) (i64.const 32))))
    (local.set $phi
      (i64.add
        (i64.add (i64.shr_u (local.get $mid) (i64.const 32)) (i64.shr_u (local.get $p1) (i64.const 32)))
        (i64.add (i64.shr_u (local.get $p2) (i64.const 32)) (local.get $p3))))
    (local.set $nlo (i64.add (local.get $lo3) (local.get $plo)))
    (local.set $hi3
      (i64.add
        (i64.add (local.get $hi3) (local.get $phi))
        (i64.extend_i32_u (i64.lt_u (local.get $nlo) (local.get $lo3)))))
    (local.set $lo3 (local.get $nlo))
    (local.set $lo4 (i64.const 0))
    (local.set $hi4 (i64.const 0))
    (local.set $ma (local.get $a0l))
    (local.set $mb (local.get $b4l))
    (local.set $a0 (i64.and (local.get $ma) (i64.const 4294967295)))
    (local.set $a1 (i64.shr_u (local.get $ma) (i64.const 32)))
    (local.set $b0 (i64.and (local.get $mb) (i64.const 4294967295)))
    (local.set $b1 (i64.shr_u (local.get $mb) (i64.const 32)))
    (local.set $p0 (i64.mul (local.get $a0) (local.get $b0)))
    (local.set $p1 (i64.mul (local.get $a0) (local.get $b1)))
    (local.set $p2 (i64.mul (local.get $a1) (local.get $b0)))
    (local.set $p3 (i64.mul (local.get $a1) (local.get $b1)))
    (local.set $mid
      (i64.add
        (i64.add (i64.shr_u (local.get $p0) (i64.const 32)) (i64.and (local.get $p1) (i64.const 4294967295)))
        (i64.and (local.get $p2) (i64.const 4294967295))))
    (local.set $plo
      (i64.or
        (i64.and (local.get $p0) (i64.const 4294967295))
        (i64.shl (local.get $mid) (i64.const 32))))
    (local.set $phi
      (i64.add
        (i64.add (i64.shr_u (local.get $mid) (i64.const 32)) (i64.shr_u (local.get $p1) (i64.const 32)))
        (i64.add (i64.shr_u (local.get $p2) (i64.const 32)) (local.get $p3))))
    (local.set $nlo (i64.add (local.get $lo4) (local.get $plo)))
    (local.set $hi4
      (i64.add
        (i64.add (local.get $hi4) (local.get $phi))
        (i64.extend_i32_u (i64.lt_u (local.get $nlo) (local.get $lo4)))))
    (local.set $lo4 (local.get $nlo))
    (local.set $ma (local.get $a1l))
    (local.set $mb (local.get $b3l))
    (local.set $a0 (i64.and (local.get $ma) (i64.const 4294967295)))
    (local.set $a1 (i64.shr_u (local.get $ma) (i64.const 32)))
    (local.set $b0 (i64.and (local.get $mb) (i64.const 4294967295)))
    (local.set $b1 (i64.shr_u (local.get $mb) (i64.const 32)))
    (local.set $p0 (i64.mul (local.get $a0) (local.get $b0)))
    (local.set $p1 (i64.mul (local.get $a0) (local.get $b1)))
    (local.set $p2 (i64.mul (local.get $a1) (local.get $b0)))
    (local.set $p3 (i64.mul (local.get $a1) (local.get $b1)))
    (local.set $mid
      (i64.add
        (i64.add (i64.shr_u (local.get $p0) (i64.const 32)) (i64.and (local.get $p1) (i64.const 4294967295)))
        (i64.and (local.get $p2) (i64.const 4294967295))))
    (local.set $plo
      (i64.or
        (i64.and (local.get $p0) (i64.const 4294967295))
        (i64.shl (local.get $mid) (i64.const 32))))
    (local.set $phi
      (i64.add
        (i64.add (i64.shr_u (local.get $mid) (i64.const 32)) (i64.shr_u (local.get $p1) (i64.const 32)))
        (i64.add (i64.shr_u (local.get $p2) (i64.const 32)) (local.get $p3))))
    (local.set $nlo (i64.add (local.get $lo4) (local.get $plo)))
    (local.set $hi4
      (i64.add
        (i64.add (local.get $hi4) (local.get $phi))
        (i64.extend_i32_u (i64.lt_u (local.get $nlo) (local.get $lo4)))))
    (local.set $lo4 (local.get $nlo))
    (local.set $ma (local.get $a2l))
    (local.set $mb (local.get $b2l))
    (local.set $a0 (i64.and (local.get $ma) (i64.const 4294967295)))
    (local.set $a1 (i64.shr_u (local.get $ma) (i64.const 32)))
    (local.set $b0 (i64.and (local.get $mb) (i64.const 4294967295)))
    (local.set $b1 (i64.shr_u (local.get $mb) (i64.const 32)))
    (local.set $p0 (i64.mul (local.get $a0) (local.get $b0)))
    (local.set $p1 (i64.mul (local.get $a0) (local.get $b1)))
    (local.set $p2 (i64.mul (local.get $a1) (local.get $b0)))
    (local.set $p3 (i64.mul (local.get $a1) (local.get $b1)))
    (local.set $mid
      (i64.add
        (i64.add (i64.shr_u (local.get $p0) (i64.const 32)) (i64.and (local.get $p1) (i64.const 4294967295)))
        (i64.and (local.get $p2) (i64.const 4294967295))))
    (local.set $plo
      (i64.or
        (i64.and (local.get $p0) (i64.const 4294967295))
        (i64.shl (local.get $mid) (i64.const 32))))
    (local.set $phi
      (i64.add
        (i64.add (i64.shr_u (local.get $mid) (i64.const 32)) (i64.shr_u (local.get $p1) (i64.const 32)))
        (i64.add (i64.shr_u (local.get $p2) (i64.const 32)) (local.get $p3))))
    (local.set $nlo (i64.add (local.get $lo4) (local.get $plo)))
    (local.set $hi4
      (i64.add
        (i64.add (local.get $hi4) (local.get $phi))
        (i64.extend_i32_u (i64.lt_u (local.get $nlo) (local.get $lo4)))))
    (local.set $lo4 (local.get $nlo))
    (local.set $ma (local.get $a3l))
    (local.set $mb (local.get $b1l))
    (local.set $a0 (i64.and (local.get $ma) (i64.const 4294967295)))
    (local.set $a1 (i64.shr_u (local.get $ma) (i64.const 32)))
    (local.set $b0 (i64.and (local.get $mb) (i64.const 4294967295)))
    (local.set $b1 (i64.shr_u (local.get $mb) (i64.const 32)))
    (local.set $p0 (i64.mul (local.get $a0) (local.get $b0)))
    (local.set $p1 (i64.mul (local.get $a0) (local.get $b1)))
    (local.set $p2 (i64.mul (local.get $a1) (local.get $b0)))
    (local.set $p3 (i64.mul (local.get $a1) (local.get $b1)))
    (local.set $mid
      (i64.add
        (i64.add (i64.shr_u (local.get $p0) (i64.const 32)) (i64.and (local.get $p1) (i64.const 4294967295)))
        (i64.and (local.get $p2) (i64.const 4294967295))))
    (local.set $plo
      (i64.or
        (i64.and (local.get $p0) (i64.const 4294967295))
        (i64.shl (local.get $mid) (i64.const 32))))
    (local.set $phi
      (i64.add
        (i64.add (i64.shr_u (local.get $mid) (i64.const 32)) (i64.shr_u (local.get $p1) (i64.const 32)))
        (i64.add (i64.shr_u (local.get $p2) (i64.const 32)) (local.get $p3))))
    (local.set $nlo (i64.add (local.get $lo4) (local.get $plo)))
    (local.set $hi4
      (i64.add
        (i64.add (local.get $hi4) (local.get $phi))
        (i64.extend_i32_u (i64.lt_u (local.get $nlo) (local.get $lo4)))))
    (local.set $lo4 (local.get $nlo))
    (local.set $ma (local.get $a4l))
    (local.set $mb (local.get $b0l))
    (local.set $a0 (i64.and (local.get $ma) (i64.const 4294967295)))
    (local.set $a1 (i64.shr_u (local.get $ma) (i64.const 32)))
    (local.set $b0 (i64.and (local.get $mb) (i64.const 4294967295)))
    (local.set $b1 (i64.shr_u (local.get $mb) (i64.const 32)))
    (local.set $p0 (i64.mul (local.get $a0) (local.get $b0)))
    (local.set $p1 (i64.mul (local.get $a0) (local.get $b1)))
    (local.set $p2 (i64.mul (local.get $a1) (local.get $b0)))
    (local.set $p3 (i64.mul (local.get $a1) (local.get $b1)))
    (local.set $mid
      (i64.add
        (i64.add (i64.shr_u (local.get $p0) (i64.const 32)) (i64.and (local.get $p1) (i64.const 4294967295)))
        (i64.and (local.get $p2) (i64.const 4294967295))))
    (local.set $plo
      (i64.or
        (i64.and (local.get $p0) (i64.const 4294967295))
        (i64.shl (local.get $mid) (i64.const 32))))
    (local.set $phi
      (i64.add
        (i64.add (i64.shr_u (local.get $mid) (i64.const 32)) (i64.shr_u (local.get $p1) (i64.const 32)))
        (i64.add (i64.shr_u (local.get $p2) (i64.const 32)) (local.get $p3))))
    (local.set $nlo (i64.add (local.get $lo4) (local.get $plo)))
    (local.set $hi4
      (i64.add
        (i64.add (local.get $hi4) (local.get $phi))
        (i64.extend_i32_u (i64.lt_u (local.get $nlo) (local.get $lo4)))))
    (local.set $lo4 (local.get $nlo))

    (local.set $r0 (i64.and (local.get $lo0) (i64.const 2251799813685247)))
    (local.set $c (i64.or (i64.shr_u (local.get $lo0) (i64.const 51)) (i64.shl (local.get $hi0) (i64.const 13))))

    (local.set $nlo (i64.add (local.get $lo1) (local.get $c)))
    (local.set $hi1 (i64.add (local.get $hi1) (i64.extend_i32_u (i64.lt_u (local.get $nlo) (local.get $c)))))
    (local.set $r1 (i64.and (local.get $nlo) (i64.const 2251799813685247)))
    (local.set $c (i64.or (i64.shr_u (local.get $nlo) (i64.const 51)) (i64.shl (local.get $hi1) (i64.const 13))))

    (local.set $nlo (i64.add (local.get $lo2) (local.get $c)))
    (local.set $hi2 (i64.add (local.get $hi2) (i64.extend_i32_u (i64.lt_u (local.get $nlo) (local.get $c)))))
    (local.set $r2 (i64.and (local.get $nlo) (i64.const 2251799813685247)))
    (local.set $c (i64.or (i64.shr_u (local.get $nlo) (i64.const 51)) (i64.shl (local.get $hi2) (i64.const 13))))

    (local.set $nlo (i64.add (local.get $lo3) (local.get $c)))
    (local.set $hi3 (i64.add (local.get $hi3) (i64.extend_i32_u (i64.lt_u (local.get $nlo) (local.get $c)))))
    (local.set $r3 (i64.and (local.get $nlo) (i64.const 2251799813685247)))
    (local.set $c (i64.or (i64.shr_u (local.get $nlo) (i64.const 51)) (i64.shl (local.get $hi3) (i64.const 13))))

    (local.set $nlo (i64.add (local.get $lo4) (local.get $c)))
    (local.set $hi4 (i64.add (local.get $hi4) (i64.extend_i32_u (i64.lt_u (local.get $nlo) (local.get $c)))))
    (local.set $r4 (i64.and (local.get $nlo) (i64.const 2251799813685247)))
    (local.set $c (i64.or (i64.shr_u (local.get $nlo) (i64.const 51)) (i64.shl (local.get $hi4) (i64.const 13))))

    (local.set $r0 (i64.add (local.get $r0) (i64.mul (local.get $c) (i64.const 19))))
    (i64.store (local.get $dst) (local.get $r0))
    (i64.store (i32.add (local.get $dst) (i32.const 8)) (local.get $r1))
    (i64.store (i32.add (local.get $dst) (i32.const 16)) (local.get $r2))
    (i64.store (i32.add (local.get $dst) (i32.const 24)) (local.get $r3))
    (i64.store (i32.add (local.get $dst) (i32.const 32)) (local.get $r4))
    (call $fe_reduce (local.get $dst)))

  (func $fe_add (param $dst i32) (param $ap i32) (param $bp i32)
    (local $i i32)
    (local.set $i (i32.const 0))
    (loop $add_l
      (i64.store
        (i32.add (local.get $dst) (local.get $i))
        (i64.add
          (i64.load (i32.add (local.get $ap) (local.get $i)))
          (i64.load (i32.add (local.get $bp) (local.get $i)))))
      (local.set $i (i32.add (local.get $i) (i32.const 8)))
      (br_if $add_l (i32.lt_u (local.get $i) (i32.const 40))))
    (call $fe_reduce (local.get $dst)))

  (func $fe_sub (param $dst i32) (param $ap i32) (param $bp i32)
    (i64.store (local.get $dst)
      (i64.sub (i64.add (i64.load (local.get $ap)) (i64.const 4503599627370458)) (i64.load (local.get $bp))))
    (i64.store (i32.add (local.get $dst) (i32.const 8))
      (i64.sub (i64.add (i64.load (i32.add (local.get $ap) (i32.const 8))) (i64.const 4503599627370494)) (i64.load (i32.add (local.get $bp) (i32.const 8)))))
    (i64.store (i32.add (local.get $dst) (i32.const 16))
      (i64.sub (i64.add (i64.load (i32.add (local.get $ap) (i32.const 16))) (i64.const 4503599627370494)) (i64.load (i32.add (local.get $bp) (i32.const 16)))))
    (i64.store (i32.add (local.get $dst) (i32.const 24))
      (i64.sub (i64.add (i64.load (i32.add (local.get $ap) (i32.const 24))) (i64.const 4503599627370494)) (i64.load (i32.add (local.get $bp) (i32.const 24)))))
    (i64.store (i32.add (local.get $dst) (i32.const 32))
      (i64.sub (i64.add (i64.load (i32.add (local.get $ap) (i32.const 32))) (i64.const 4503599627370494)) (i64.load (i32.add (local.get $bp) (i32.const 32)))))
    (call $fe_reduce (local.get $dst)))

  (func (export "run") (param $iters i32) (result i64)
    (local $it i32) (local $i i32) (local $h i64)
    ;; Copy initial x (0..39) and y (40..79) from data region.
    (local.set $i (i32.const 0))
    (loop $init
      (i64.store (local.get $i) (i64.load (i32.add (i32.const 256) (local.get $i))))
      (local.set $i (i32.add (local.get $i) (i32.const 8)))
      (br_if $init (i32.lt_u (local.get $i) (i32.const 80))))
    (i64.store (i32.const 168) (i64.const 0))
    (i64.store (i32.const 176) (i64.const 0))
    (i64.store (i32.const 184) (i64.const 0))
    (i64.store (i32.const 192) (i64.const 0))

    (if (i32.gt_s (local.get $iters) (i32.const 0))
      (then
        (local.set $it (i32.const 0))
        (loop $iter
          (call $fe_mul (i32.const 80) (i32.const 0) (i32.const 40))
          (call $fe_mul (i32.const 120) (i32.const 0) (i32.const 0))
          (call $fe_add (i32.const 0) (i32.const 80) (i32.const 120))
          (call $fe_sub (i32.const 40) (i32.const 120) (i32.const 40))
          (if (i32.eq (i32.and (local.get $it) (i32.const 3)) (i32.const 3))
            (then
              (call $fe_mul (i32.const 40) (i32.const 40) (i32.const 40)))
            (else
              (i64.store (i32.const 160) (i64.extend_i32_u (i32.add (local.get $it) (i32.const 9))))
              (call $fe_mul (i32.const 40) (i32.const 40) (i32.const 160))))
          (local.set $it (i32.add (local.get $it) (i32.const 1)))
          (br_if $iter (i32.lt_s (local.get $it) (local.get $iters))))))

    (call $fe_reduce (i32.const 0))
    (call $fe_reduce (i32.const 40))
    (local.set $h (i64.const -3750763034362895579))
    (local.set $i (i32.const 0))
    (loop $hash
      (local.set $h
        (i64.mul
          (i64.xor (local.get $h) (i64.extend_i32_u (i32.load8_u (local.get $i))))
          (i64.const 1099511628211)))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $hash (i32.lt_u (local.get $i) (i32.const 80))))
    (local.get $h))
)
