;; SHA-256 compression benchmark (NIST FIPS 180-4, Wasm 1.0 MVP)
;; Clean-room implementation; constants mathematically derived in ref_algos.py.
(module
  (memory (export "memory") 1)
  (data (i32.const 512) "\98\2f\8a\42\91\44\37\71\cf\fb\c0\b5\a5\db\b5\e9\5b\c2\56\39\f1\11\f1\59\a4\82\3f\92\d5\5e\1c\ab\98\aa\07\d8\01\5b\83\12\be\85\31\24\c3\7d\0c\55\74\5d\be\72\fe\b1\de\80\a7\06\dc\9b\74\f1\9b\c1\c1\69\9b\e4\86\47\be\ef\c6\9d\c1\0f\cc\a1\0c\24\6f\2c\e9\2d\aa\84\74\4a\dc\a9\b0\5c\da\88\f9\76\52\51\3e\98\6d\c6\31\a8\c8\27\03\b0\c7\7f\59\bf\f3\0b\e0\c6\47\91\a7\d5\51\63\ca\06\67\29\29\14\85\0a\b7\27\38\21\1b\2e\fc\6d\2c\4d\13\0d\38\53\54\73\0a\65\bb\0a\6a\76\2e\c9\c2\81\85\2c\72\92\a1\e8\bf\a2\4b\66\1a\a8\70\8b\4b\c2\a3\51\6c\c7\19\e8\92\d1\24\06\99\d6\85\35\0e\f4\70\a0\6a\10\16\c1\a4\19\08\6c\37\1e\4c\77\48\27\b5\bc\b0\34\b3\0c\1c\39\4a\aa\d8\4e\4f\ca\9c\5b\f3\6f\2e\68\ee\82\8f\74\6f\63\a5\78\14\78\c8\84\08\02\c7\8c\fa\ff\be\90\eb\6c\50\a4\f7\a3\f9\be\f2\78\71\c6")
  (data (i32.const 768) "\67\e6\09\6a\85\ae\67\bb\72\f3\6e\3c\3a\f5\4f\a5\7f\52\0e\51\8c\68\05\9b\ab\d9\83\1f\19\cd\e0\5b")
  (data (i32.const 800) "\11\36\5b\80\a5\ca\ef\14\39\5e\83\a8\cd\f2\17\3c\61\86\ab\d0\f5\1a\3f\64\89\ae\d3\f8\1d\42\67\8c\b1\d6\fb\20\45\6a\8f\b4\d9\fe\23\48\6d\92\b7\dc\01\26\4b\70\95\ba\df\04\29\4e\73\98\bd\e2\07\2c")

  (func $load_be32 (param $addr i32) (result i32)
    (i32.or
      (i32.or
        (i32.shl (i32.load8_u (local.get $addr)) (i32.const 24))
        (i32.shl (i32.load8_u (i32.add (local.get $addr) (i32.const 1))) (i32.const 16)))
      (i32.or
        (i32.shl (i32.load8_u (i32.add (local.get $addr) (i32.const 2))) (i32.const 8))
        (i32.load8_u (i32.add (local.get $addr) (i32.const 3))))))

  (func $store_be32 (param $addr i32) (param $val i32)
    (i32.store8 (local.get $addr) (i32.shr_u (local.get $val) (i32.const 24)))
    (i32.store8 (i32.add (local.get $addr) (i32.const 1)) (i32.shr_u (local.get $val) (i32.const 16)))
    (i32.store8 (i32.add (local.get $addr) (i32.const 2)) (i32.shr_u (local.get $val) (i32.const 8)))
    (i32.store8 (i32.add (local.get $addr) (i32.const 3)) (local.get $val)))

  (func $compress
    (local $i i32) (local $w15 i32) (local $w2 i32) (local $s0 i32) (local $s1 i32)
    (local $a i32) (local $b i32) (local $c i32) (local $d i32)
    (local $e i32) (local $f i32) (local $g i32) (local $h i32)
    (local $t1 i32) (local $t2 i32) (local $ch i32) (local $maj i32)
    (local $off i32)

    ;; Load 16 big-endian words into W[0..15]
    (local.set $i (i32.const 0))
    (loop $load_w
      (local.set $off (i32.shl (local.get $i) (i32.const 2)))
      (i32.store
        (i32.add (i32.const 128) (local.get $off))
        (call $load_be32 (i32.add (i32.const 64) (local.get $off))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $load_w (i32.lt_u (local.get $i) (i32.const 16))))

    ;; Extend message schedule W[16..63]
    (local.set $i (i32.const 16))
    (loop $sched
      (local.set $off (i32.shl (local.get $i) (i32.const 2)))
      (local.set $w15 (i32.load (i32.add (i32.const 68) (local.get $off))))   ;; 128 - 15*4 = 68
      (local.set $w2  (i32.load (i32.add (i32.const 120) (local.get $off))))  ;; 128 - 2*4  = 120
      (local.set $s0
        (i32.xor
          (i32.xor
            (i32.rotr (local.get $w15) (i32.const 7))
            (i32.rotr (local.get $w15) (i32.const 18)))
          (i32.shr_u (local.get $w15) (i32.const 3))))
      (local.set $s1
        (i32.xor
          (i32.xor
            (i32.rotr (local.get $w2) (i32.const 17))
            (i32.rotr (local.get $w2) (i32.const 19)))
          (i32.shr_u (local.get $w2) (i32.const 10))))
      (i32.store
        (i32.add (i32.const 128) (local.get $off))
        (i32.add
          (i32.add
            (i32.load (i32.add (i32.const 64) (local.get $off)))   ;; 128 - 16*4 = 64
            (local.get $s0))
          (i32.add
            (i32.load (i32.add (i32.const 100) (local.get $off)))  ;; 128 - 7*4  = 100
            (local.get $s1))))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $sched (i32.lt_u (local.get $i) (i32.const 64))))

    (local.set $a (i32.load (i32.const 0)))
    (local.set $b (i32.load (i32.const 4)))
    (local.set $c (i32.load (i32.const 8)))
    (local.set $d (i32.load (i32.const 12)))
    (local.set $e (i32.load (i32.const 16)))
    (local.set $f (i32.load (i32.const 20)))
    (local.set $g (i32.load (i32.const 24)))
    (local.set $h (i32.load (i32.const 28)))

    (local.set $i (i32.const 0))
    (loop $rounds
      (local.set $off (i32.shl (local.get $i) (i32.const 2)))
      (local.set $s1
        (i32.xor
          (i32.xor
            (i32.rotr (local.get $e) (i32.const 6))
            (i32.rotr (local.get $e) (i32.const 11)))
          (i32.rotr (local.get $e) (i32.const 25))))
      (local.set $ch
        (i32.xor
          (i32.and (local.get $e) (local.get $f))
          (i32.and (i32.xor (local.get $e) (i32.const -1)) (local.get $g))))
      (local.set $t1
        (i32.add
          (i32.add (local.get $h) (local.get $s1))
          (i32.add
            (local.get $ch)
            (i32.add
              (i32.load (i32.add (i32.const 512) (local.get $off)))
              (i32.load (i32.add (i32.const 128) (local.get $off)))))))
      (local.set $s0
        (i32.xor
          (i32.xor
            (i32.rotr (local.get $a) (i32.const 2))
            (i32.rotr (local.get $a) (i32.const 13)))
          (i32.rotr (local.get $a) (i32.const 22))))
      (local.set $maj
        (i32.xor
          (i32.xor
            (i32.and (local.get $a) (local.get $b))
            (i32.and (local.get $a) (local.get $c)))
          (i32.and (local.get $b) (local.get $c))))
      (local.set $t2 (i32.add (local.get $s0) (local.get $maj)))
      (local.set $h (local.get $g))
      (local.set $g (local.get $f))
      (local.set $f (local.get $e))
      (local.set $e (i32.add (local.get $d) (local.get $t1)))
      (local.set $d (local.get $c))
      (local.set $c (local.get $b))
      (local.set $b (local.get $a))
      (local.set $a (i32.add (local.get $t1) (local.get $t2)))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $rounds (i32.lt_u (local.get $i) (i32.const 64))))

    (i32.store (i32.const 0)  (i32.add (i32.load (i32.const 0))  (local.get $a)))
    (i32.store (i32.const 4)  (i32.add (i32.load (i32.const 4))  (local.get $b)))
    (i32.store (i32.const 8)  (i32.add (i32.load (i32.const 8))  (local.get $c)))
    (i32.store (i32.const 12) (i32.add (i32.load (i32.const 12)) (local.get $d)))
    (i32.store (i32.const 16) (i32.add (i32.load (i32.const 16)) (local.get $e)))
    (i32.store (i32.const 20) (i32.add (i32.load (i32.const 20)) (local.get $f)))
    (i32.store (i32.const 24) (i32.add (i32.load (i32.const 24)) (local.get $g)))
    (i32.store (i32.const 28) (i32.add (i32.load (i32.const 28)) (local.get $h))))

  (func (export "run") (param $iters i32) (result i64)
    (local $i i32) (local $w0 i32)
    ;; Initialize state and working block from immutable templates (no memory.copy)
    (local.set $i (i32.const 0))
    (loop $init_st
      (i32.store (local.get $i) (i32.load (i32.add (i32.const 768) (local.get $i))))
      (local.set $i (i32.add (local.get $i) (i32.const 4)))
      (br_if $init_st (i32.lt_u (local.get $i) (i32.const 32))))
    (local.set $i (i32.const 0))
    (loop $init_buf
      (i32.store (i32.add (i32.const 64) (local.get $i)) (i32.load (i32.add (i32.const 800) (local.get $i))))
      (local.set $i (i32.add (local.get $i) (i32.const 4)))
      (br_if $init_buf (i32.lt_u (local.get $i) (i32.const 64))))

    (local.set $i (i32.const 0))
    (block $done
      (br_if $done (i32.le_s (local.get $iters) (i32.const 0)))
      (loop $iter
        (call $compress)
        (local.set $w0 (call $load_be32 (i32.const 64)))
        (call $store_be32 (i32.const 64) (i32.xor (local.get $w0) (i32.load (i32.const 0))))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br_if $iter (i32.lt_s (local.get $i) (local.get $iters)))))

    (i64.or
      (i64.shl (i64.extend_i32_u (i32.load (i32.const 0))) (i64.const 32))
      (i64.extend_i32_u (i32.load (i32.const 28)))))
)
