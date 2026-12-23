;; LZ4-style block compress + decompress + FNV-1a roundtrip (Wasm 1.0 MVP)
;; Clean-room implementation matching ref_algos.py bit-for-bit.
(module
  (memory (export "memory") 1)
  (data (i32.const 12288) "\62\6c\6f\63\6b\3d\30\30\31\3b\73\74\61\74\65\3d\52\45\41\44\59\3b\61\63\63\74\3d\30\78\64\65\61\64\62\65\65\66\3b\61\6d\74\3d\34\32\30\30\30\3b\74\61\67\3d\61\6c\70\68\61\5f\72\65\63\6f\72\64\3b\0a\62\6c\6f\63\6b\3d\30\30\32\3b\73\74\61\74\65\3d\52\45\41\44\59\3b\61\63\63\74\3d\30\78\64\65\61\64\62\65\65\66\3b\61\6d\74\3d\34\32\30\30\30\3b\74\61\67\3d\61\6c\70\68\61\5f\72\65\63\6f\72\64\3b\0a\62\6c\6f\63\6b\3d\30\30\33\3b\73\74\61\74\65\3d\43\4f\4d\4d\49\54\3b\61\63\63\74\3d\30\78\63\61\66\65\62\61\62\65\3b\61\6d\74\3d\39\39\31\30\30\3b\74\61\67\3d\62\65\74\61\5f\72\65\63\6f\72\64\3b\3b\0a\62\6c\6f\63\6b\3d\30\30\34\3b\73\74\61\74\65\3d\52\45\41\44\59\3b\61\63\63\74\3d\30\78\64\65\61\64\62\65\65\66\3b\61\6d\74\3d\34\32\30\30\30\3b\74\61\67\3d\61\6c\70\68\61\5f\72\65\63\6f\72\64\3b\0a\32\4b\3b\56\59\4d\38\4a\39\54\4d\5b\38\39\6e\43\68\55\43\54\57\6e\4f\5c\36\57\35\47\3c\49\60\46\62\6c\6f\63\6b\3d\30\30\32\3b\73\74\61\74\65\3d\52\45\41\44\59\3b\61\63\63\74\3d\30\78\64\65\61\64\62\65\65\66\3b\61\6d\74\3d\34\32\30\30\30\3b\74\61\67\3d\61\6c\70\68\61\5f\72\65\63\6f\72\64\3b\0a\62\6c\6f\63\6b\3d\30\30\33\3b\73\74\61\74\65\3d\43\4f\4d\4d\49\54\3b\61\63\63\74\3d\30\78\63\61\66\65\62\61\62\65\3b\61\6d\74\3d\39\39\31\30\30\3b\74\61\67\3d\62\65\74\61\5f\72\65\63\6f\72\64\3b\3b\0a\62\6c\6f\63\6b\3d\30\30\34\3b\73\74\61\74\65\3d\52\45\41\44\59\3b\61\63\63\74\3d\30\78\64\65\61\64\62\65\65\66\3b\61\6d\74\3d\34\32\30\30\30\3b\74\61\67\3d\61\6c\70\68\61\5f\72\65\63\6f\72\64\3b\0a\62\6c\6f\63\6b\3d\30\30\31\3b\73\74\61\74\65\3d\52\45\41\44\59\3b\61\63\63\74\3d\30\78\64\65\61\64\62\65\65\66\3b\61\6d\74\3d\34\32\30\30\30\3b\74\61\67\3d\61\6c\70\68\61\5f\72\65\63\6f\72\64\3b\0a\37\6e\4d\53\4e\37\56\46\6e\57\57\6f\5f\6b\3f\3c\5b\6b\6b\58\69\6a\50\54\51\57\35\6e\46\58\4b\6c\62\6c\6f\63\6b\3d\30\30\33\3b\73\74\61\74\65\3d\43\4f\4d\4d\49\54\3b\61\63\63\74\3d\30\78\63\61\66\65\62\61\62\65\3b\61\6d\74\3d\39\39\31\30\30\3b\74\61\67\3d\62\65\74\61\5f\72\65\63\6f\72\64\3b\3b\0a\62\6c\6f\63\6b\3d\30\30\34\3b\73\74\61\74\65\3d\52\45\41\44\59\3b\61\63\63\74\3d\30\78\64\65\61\64\62\65\65\66\3b\61\6d\74\3d\34\32\30\30\30\3b\74\61\67\3d\61\6c\70\68\61\5f\72\65\63\6f\72\64\3b\0a\62\6c\6f\63\6b\3d\30\30\31\3b\73\74\61\74\65\3d\52\45\41\44\59\3b\61\63\63\74\3d\30\78\64\65\61\64\62\65\65\66\3b\61\6d\74\3d\34\32\30\30\30\3b\74\61\67\3d\61\6c\70\68\61\5f\72\65\63\6f\72\64\3b\0a\62\6c\6f\63\6b\3d\30\30\32\3b\73\74\61\74\65\3d\52\45\41\44\59\3b\61\63\63\74\3d\30\78\64\65\61\64\62\65\65\66\3b\61\6d\74\3d\34\32\30\30\30\3b\74\61\67\3d\61\6c\70\68\61\5f\72\65\63\6f\72\64\3b\0a\33\66\5c\39\6b\55\3b\5d\44\54\3e\5b\56\6b\5a\33\61\6c\4d\6e\45\3c\44\53\3e\36\4a\4f\56\4b\52\4b\62\6c\6f\63\6b\3d\30\30\34\3b\73\74\61\74\65\3d\52\45\41\44\59\3b\61\63\63\74\3d\30\78\64\65\61\64\62\65\65\66\3b\61\6d\74\3d\34\32\30\30\30\3b\74\61\67\3d\61\6c\70\68\61\5f\72\65\63\6f\72\64\3b\0a\62\6c\6f\63\6b\3d\30\30\31\3b\73\74\61\74\65\3d\52\45\41\44\59\3b\61\63\63\74\3d\30\78\64\65\61\64\62\65\65\66\3b\61\6d\74\3d\34\32\30\30\30\3b\74\61\67\3d\61\6c\70\68\61\5f\72\65\63\6f\72\64\3b\0a\62\6c\6f\63\6b\3d\30\30\32\3b\73\74\61\74\65\3d\52\45\41\44\59\3b\61\63\63\74\3d\30\78\64\65\61\64\62\65\65\66\3b\61\6d\74\3d\34\32\30\30\30\3b\74\61\67\3d\61\6c\70\68\61\5f\72\65\63\6f\72\64\3b\0a\62\6c\6f\63\6b\3d\30\30\33\3b\73\74\61\74\65\3d\43\4f\4d\4d\49\54\3b\61\63\63\74\3d\30\78\63\61\66\65\62\61\62\65\3b\61\6d\74\3d\39\39\31\30\30\3b\74\61\67\3d\62\65\74\61\5f\72\65\63\6f\72\64\3b\3b\0a\64\6c\52\56\37\44\49\4d\5f\3c\57\35\45\57\67\5a\36\5c\62\49\6a\60\50\54\50\62\44\54\3b\54\52\3f\62\6c\6f\63\6b\3d\30\30\31\3b\73\74\61\74\65\3d\52\45\41\44\59\3b\61\63\63\74\3d\30\78\64\65\61\64\62\65\65\66\3b\61\6d\74\3d\34\32\30\30\30\3b\74\61\67\3d\61\6c\70\68\61\5f\72\65\63\6f\72\64\3b\0a\62\6c\6f\63\6b\3d\30\30\32\3b\73\74\61\74\65\3d\52\45\41\44\59\3b\61\63\63\74\3d\30\78\64\65\61\64\62\65\65\66\3b\61\6d\74\3d\34\32\30\30\30\3b\74\61\67\3d\61\6c\70\68\61\5f\72\65\63\6f\72\64\3b\0a\62\6c\6f\63\6b\3d\30\30\33\3b\73\74\61\74\65\3d\43\4f\4d\4d\49\54\3b\61\63\63\74\3d\30\78\63\61\66\65\62\61\62\65\3b\61\6d\74\3d\39\39\31\30\30\3b\74\61\67\3d\62\65\74\61\5f\72\65\63\6f\72\64\3b\3b\0a\62\6c\6f\63\6b\3d\30\30\34\3b\73\74\61\74\65\3d\52\45\41\44\59\3b\61\63\63\74\3d\30\78\64\65\61\64\62\65\65\66\3b\61\6d\74\3d\34\32\30\30\30\3b\74\61\67\3d\61\6c\70\68\61\5f\72\65\63\6f\72\64\3b\0a\66\6c\53\62\4b\40\48\6e\5e\54\4e\5c\42\54\54\5c\35\6f\56\48\69\37\3f\6d\56\58\4a\31\34\68\6c\62\62\6c\6f\63\6b\3d\30\30\32\3b\73\74\61\74\65\3d\52\45\41\44\59\3b\61\63\63\74\3d\30\78\64\65\61\64\62\65\65\66\3b\61\6d\74\3d\34\32\30\30\30\3b\74\61\67\3d\61\6c\70\68\61\5f\72\65\63\6f\72\64\3b\0a\62\6c\6f\63\6b\3d\30\30\33\3b\73\74\61\74\65\3d\43\4f\4d\4d\49\54\3b\61\63\63\74\3d\30\78\63\61\66\65\62\61\62\65\3b\61\6d\74\3d\39\39\31\30\30\3b\74\61\67\3d\62\65\74\61\5f\72\65\63\6f\72\64\3b\3b\0a\62\6c\6f\63\6b\3d\30\30\34\3b\73\74\61\74\65\3d\52\45\41\44\59\3b\61\63\63\74\3d\30\78\64\65\61\64\62\65\65\66\3b\61\6d\74\3d\34\32\30\30\30\3b\74\61\67\3d\61\6c\70\68\61\5f\72\65\63\6f\72\64\3b\0a\62\6c\6f\63\6b\3d\30\30\31\3b\73\74\61\74\65\3d\52\45\41\44\59\3b\61\63\63\74\3d\30\78\64\65\61\64\62\65\65\66\3b\61\6d\74\3d\34\32\30\30\30\3b\74\61\67\3d\61\6c\70\68\61\5f\72\65\63\6f\72\64\3b\0a\34\47\36\40\4e\6b\66\35\60\36\66\3a\55\46\56\5f\5b\4f\4f\33\5e\42\45\4f\5e\6a\5c\67\6f\3d\47\48\62\6c\6f\63\6b\3d\30\30\33\3b\73\74\61\74\65\3d\43\4f\4d\4d\49\54\3b\61\63\63\74\3d\30\78\63\61\66\65\62\61\62\65\3b\61\6d\74\3d\39\39\31\30\30\3b\74\61\67\3d\62\65\74\61\5f\72\65\63\6f\72\64\3b\3b\0a\62\6c\6f\63\6b\3d\30\30\34\3b\73\74\61\74\65\3d\52\45\41\44\59\3b\61\63\63\74\3d\30\78\64\65\61\64\62\65\65\66\3b\61\6d\74\3d\34\32\30\30\30\3b\74\61\67\3d\61\6c\70\68\61\5f\72\65\63\6f\72\64\3b\0a\62\6c\6f\63\6b\3d\30\30\31\3b\73\74\61\74\65\3d\52\45\41\44\59\3b\61\63\63\74\3d\30\78\64\65\61\64\62\65\65\66\3b\61\6d\74\3d\34\32\30\30\30\3b\74\61\67\3d\61\6c\70\68\61\5f\72\65\63\6f\72\64\3b\0a\62\6c\6f\63\6b\3d\30\30\32\3b\73\74\61\74\65\3d\52\45\41\44\59\3b\61\63\63\74\3d\30\78\64\65\61\64\62\65\65\66\3b\61\6d\74\3d\34\32\30\30\30\3b\74\61\67\3d\61\6c\70\68\61\5f\72\65\63\6f\72\64\3b\0a\6a")

  (func $load_le32 (param $addr i32) (result i32)
    (i32.or
      (i32.or
        (i32.load8_u (local.get $addr))
        (i32.shl (i32.load8_u (i32.add (local.get $addr) (i32.const 1))) (i32.const 8)))
      (i32.or
        (i32.shl (i32.load8_u (i32.add (local.get $addr) (i32.const 2))) (i32.const 16))
        (i32.shl (i32.load8_u (i32.add (local.get $addr) (i32.const 3))) (i32.const 24)))))

  (func $compress (result i32)
    (local $i i32) (local $pos i32) (local $anchor i32) (local $op i32)
    (local $h i32) (local $ref i32) (local $lit_len i32) (local $mp i32) (local $rp i32)
    (local $ml_code i32) (local $tok_lit i32) (local $tok_ml i32) (local $rem i32) (local $off i32)
    ;; Initialize hash table to -1
    (local.set $i (i32.const 0))
    (loop $clr
      (i32.store (i32.add (i32.const 16384) (local.get $i)) (i32.const -1))
      (local.set $i (i32.add (local.get $i) (i32.const 4)))
      (br_if $clr (i32.lt_u (local.get $i) (i32.const 16384))))

    (local.set $pos (i32.const 0))
    (local.set $anchor (i32.const 0))
    (local.set $op (i32.const 4096))
    (block $main_done
      (loop $main
        (br_if $main_done (i32.ge_u (local.get $pos) (i32.const 2036)))
        (local.set $h
          (i32.shr_u
            (i32.mul (call $load_le32 (local.get $pos)) (i32.const -1640531535))
            (i32.const 20)))
        (local.set $ref (i32.load (i32.add (i32.const 16384) (i32.shl (local.get $h) (i32.const 2)))))
        (i32.store (i32.add (i32.const 16384) (i32.shl (local.get $h) (i32.const 2))) (local.get $pos))
        (if (i32.and
              (i32.ge_s (local.get $ref) (i32.const 0))
              (i32.le_s (i32.sub (local.get $pos) (local.get $ref)) (i32.const 65535)))
          (then
            (if (i32.eq (call $load_le32 (local.get $ref)) (call $load_le32 (local.get $pos)))
              (then
            (local.set $lit_len (i32.sub (local.get $pos) (local.get $anchor)))
            (local.set $mp (i32.add (local.get $pos) (i32.const 4)))
            (local.set $rp (i32.add (local.get $ref) (i32.const 4)))
            (block $ext_done
              (loop $ext
                (br_if $ext_done (i32.ge_u (local.get $mp) (i32.const 2043)))
                (br_if $ext_done (i32.ne (i32.load8_u (local.get $rp)) (i32.load8_u (local.get $mp))))
                (local.set $mp (i32.add (local.get $mp) (i32.const 1)))
                (local.set $rp (i32.add (local.get $rp) (i32.const 1)))
                (br $ext)))
            (local.set $ml_code (i32.sub (i32.sub (local.get $mp) (local.get $pos)) (i32.const 4)))
            (local.set $tok_lit
              (select (local.get $lit_len) (i32.const 15) (i32.lt_u (local.get $lit_len) (i32.const 15))))
            (local.set $tok_ml
              (select (local.get $ml_code) (i32.const 15) (i32.lt_u (local.get $ml_code) (i32.const 15))))
            (i32.store8 (local.get $op) (i32.or (i32.shl (local.get $tok_lit) (i32.const 4)) (local.get $tok_ml)))
            (local.set $op (i32.add (local.get $op) (i32.const 1)))
            (if (i32.ge_u (local.get $lit_len) (i32.const 15))
              (then
                (local.set $rem (i32.sub (local.get $lit_len) (i32.const 15)))
                (block $ll_done
                  (loop $ll
                    (br_if $ll_done (i32.lt_u (local.get $rem) (i32.const 255)))
                    (i32.store8 (local.get $op) (i32.const 255))
                    (local.set $op (i32.add (local.get $op) (i32.const 1)))
                    (local.set $rem (i32.sub (local.get $rem) (i32.const 255)))
                    (br $ll)))
                (i32.store8 (local.get $op) (local.get $rem))
                (local.set $op (i32.add (local.get $op) (i32.const 1)))))
            (local.set $i (local.get $anchor))
            (block $cp_done
              (loop $cp
                (br_if $cp_done (i32.ge_u (local.get $i) (local.get $pos)))
                (i32.store8 (local.get $op) (i32.load8_u (local.get $i)))
                (local.set $op (i32.add (local.get $op) (i32.const 1)))
                (local.set $i (i32.add (local.get $i) (i32.const 1)))
                (br $cp)))
            (local.set $off (i32.sub (local.get $pos) (local.get $ref)))
            (i32.store8 (local.get $op) (local.get $off))
            (i32.store8 (i32.add (local.get $op) (i32.const 1)) (i32.shr_u (local.get $off) (i32.const 8)))
            (local.set $op (i32.add (local.get $op) (i32.const 2)))
            (if (i32.ge_u (local.get $ml_code) (i32.const 15))
              (then
                (local.set $rem (i32.sub (local.get $ml_code) (i32.const 15)))
                (block $ml_done
                  (loop $ml
                    (br_if $ml_done (i32.lt_u (local.get $rem) (i32.const 255)))
                    (i32.store8 (local.get $op) (i32.const 255))
                    (local.set $op (i32.add (local.get $op) (i32.const 1)))
                    (local.set $rem (i32.sub (local.get $rem) (i32.const 255)))
                    (br $ml)))
                (i32.store8 (local.get $op) (local.get $rem))
                (local.set $op (i32.add (local.get $op) (i32.const 1)))))
            (local.set $pos (local.get $mp))
            (local.set $anchor (local.get $pos)))
              (else
                (local.set $pos (i32.add (local.get $pos) (i32.const 1))))))
          (else
            (local.set $pos (i32.add (local.get $pos) (i32.const 1)))))
        (br $main)))

    ;; Trailing literals
    (local.set $lit_len (i32.sub (i32.const 2048) (local.get $anchor)))
    (local.set $tok_lit
      (select (local.get $lit_len) (i32.const 15) (i32.lt_u (local.get $lit_len) (i32.const 15))))
    (i32.store8 (local.get $op) (i32.shl (local.get $tok_lit) (i32.const 4)))
    (local.set $op (i32.add (local.get $op) (i32.const 1)))
    (if (i32.ge_u (local.get $lit_len) (i32.const 15))
      (then
        (local.set $rem (i32.sub (local.get $lit_len) (i32.const 15)))
        (block $tl_done
          (loop $tl
            (br_if $tl_done (i32.lt_u (local.get $rem) (i32.const 255)))
            (i32.store8 (local.get $op) (i32.const 255))
            (local.set $op (i32.add (local.get $op) (i32.const 1)))
            (local.set $rem (i32.sub (local.get $rem) (i32.const 255)))
            (br $tl)))
        (i32.store8 (local.get $op) (local.get $rem))
        (local.set $op (i32.add (local.get $op) (i32.const 1)))))
    (local.set $i (local.get $anchor))
    (block $tc_done
      (loop $tc
        (br_if $tc_done (i32.ge_u (local.get $i) (i32.const 2048)))
        (i32.store8 (local.get $op) (i32.load8_u (local.get $i)))
        (local.set $op (i32.add (local.get $op) (i32.const 1)))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br $tc)))
    (i32.sub (local.get $op) (i32.const 4096)))

  (func $decompress (param $clen i32)
    (local $ip i32) (local $iend i32) (local $op i32) (local $tok i32)
    (local $lit_len i32) (local $b i32) (local $off i32) (local $ml i32) (local $mp i32)
    (local.set $ip (i32.const 4096))
    (local.set $iend (i32.add (i32.const 4096) (local.get $clen)))
    (local.set $op (i32.const 8192))
    (block $done
      (loop $dec
        (br_if $done (i32.ge_u (local.get $ip) (local.get $iend)))
        (local.set $tok (i32.load8_u (local.get $ip)))
        (local.set $ip (i32.add (local.get $ip) (i32.const 1)))
        (local.set $lit_len (i32.shr_u (local.get $tok) (i32.const 4)))
        (if (i32.eq (local.get $lit_len) (i32.const 15))
          (then
            (block $ll_done
              (loop $ll
                (local.set $b (i32.load8_u (local.get $ip)))
                (local.set $ip (i32.add (local.get $ip) (i32.const 1)))
                (local.set $lit_len (i32.add (local.get $lit_len) (local.get $b)))
                (br_if $ll_done (i32.ne (local.get $b) (i32.const 255)))
                (br $ll)))))
        (block $cl_done
          (loop $cl
            (br_if $cl_done (i32.eqz (local.get $lit_len)))
            (i32.store8 (local.get $op) (i32.load8_u (local.get $ip)))
            (local.set $op (i32.add (local.get $op) (i32.const 1)))
            (local.set $ip (i32.add (local.get $ip) (i32.const 1)))
            (local.set $lit_len (i32.sub (local.get $lit_len) (i32.const 1)))
            (br $cl)))
        (br_if $done (i32.ge_u (local.get $ip) (local.get $iend)))
        (local.set $off
          (i32.or
            (i32.load8_u (local.get $ip))
            (i32.shl (i32.load8_u (i32.add (local.get $ip) (i32.const 1))) (i32.const 8))))
        (local.set $ip (i32.add (local.get $ip) (i32.const 2)))
        (local.set $ml (i32.add (i32.and (local.get $tok) (i32.const 15)) (i32.const 4)))
        (if (i32.eq (i32.and (local.get $tok) (i32.const 15)) (i32.const 15))
          (then
            (block $ml_done
              (loop $ml_loop
                (local.set $b (i32.load8_u (local.get $ip)))
                (local.set $ip (i32.add (local.get $ip) (i32.const 1)))
                (local.set $ml (i32.add (local.get $ml) (local.get $b)))
                (br_if $ml_done (i32.ne (local.get $b) (i32.const 255)))
                (br $ml_loop)))))
        (local.set $mp (i32.sub (local.get $op) (local.get $off)))
        (block $cm_done
          (loop $cm
            (br_if $cm_done (i32.eqz (local.get $ml)))
            (i32.store8 (local.get $op) (i32.load8_u (local.get $mp)))
            (local.set $op (i32.add (local.get $op) (i32.const 1)))
            (local.set $mp (i32.add (local.get $mp) (i32.const 1)))
            (local.set $ml (i32.sub (local.get $ml) (i32.const 1)))
            (br $cm)))
        (br $dec))))

  (func (export "run") (param $iters i32) (result i64)
    (local $it i32) (local $i i32) (local $clen i32) (local $mismatch i32)
    (local $h i64) (local $acc i64)
    ;; Copy template src
    (local.set $i (i32.const 0))
    (loop $init
      (i32.store (local.get $i) (i32.load (i32.add (i32.const 12288) (local.get $i))))
      (local.set $i (i32.add (local.get $i) (i32.const 4)))
      (br_if $init (i32.lt_u (local.get $i) (i32.const 2048))))
    (local.set $acc (i64.const -3750763034362895579))
    (local.set $it (i32.const 0))
    (block $done
      (br_if $done (i32.le_s (local.get $iters) (i32.const 0)))
      (loop $iter
        (i32.store8 (i32.const 0) (i32.and (i32.add (i32.const 98) (local.get $it)) (i32.const 127)))
        (local.set $clen (call $compress))
        (call $decompress (local.get $clen))
        (local.set $mismatch (i32.const 0))
        (local.set $h (i64.const -3750763034362895579))
        (local.set $i (i32.const 0))
        (loop $verify
          (if (i32.ne
                (i32.load8_u (i32.add (i32.const 8192) (local.get $i)))
                (i32.load8_u (local.get $i)))
            (then (local.set $mismatch (i32.const 1))))
          (local.set $h
            (i64.mul
              (i64.xor (local.get $h) (i64.extend_i32_u (i32.load8_u (i32.add (i32.const 8192) (local.get $i)))))
              (i64.const 1099511628211)))
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br_if $verify (i32.lt_u (local.get $i) (i32.const 2048))))
        (local.set $acc
          (i64.mul
            (i64.xor
              (i64.xor (local.get $acc) (local.get $h))
              (i64.or
                (i64.shl (i64.extend_i32_u (local.get $clen)) (i64.const 32))
                (i64.extend_i32_u (local.get $mismatch))))
            (i64.const 1099511628211)))
        (local.set $it (i32.add (local.get $it) (i32.const 1)))
        (br_if $iter (i32.lt_s (local.get $it) (local.get $iters)))))
    (local.get $acc))
)
