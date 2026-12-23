;; Structural JSON tokenizer/validator with br_table FSM (RFC 8259, Wasm 1.0 MVP)
;; Clean-room implementation matching ref_algos.py bit-for-bit.
(module
  (memory (export "memory") 1)
  (data (i32.const 0) "\7b\22\76\65\72\22\3a\31\2c\22\72\6f\77\73\22\3a\5b\7b\22\69\64\22\3a\30\2c\22\6f\6b\22\3a\74\72\75\65\2c\22\76\61\6c\22\3a\2d\31\32\33\2e\35\65\2b\32\2c\22\61\72\72\22\3a\5b\31\2c\32\2c\33\2c\6e\75\6c\6c\5d\7d\2c\7b\22\69\64\22\3a\31\2c\22\6f\6b\22\3a\66\61\6c\73\65\2c\22\76\61\6c\22\3a\2d\31\30\36\2e\35\65\2b\32\2c\22\61\72\72\22\3a\5b\31\2c\32\2c\33\2c\22\69\74\65\6d\5f\31\5c\22\6f\6b\22\5d\7d\2c\7b\22\69\64\22\3a\32\2c\22\6f\6b\22\3a\74\72\75\65\2c\22\76\61\6c\22\3a\2d\38\39\2e\35\65\2b\32\2c\22\61\72\72\22\3a\5b\31\2c\32\2c\33\2c\22\69\74\65\6d\5f\32\5c\22\6f\6b\22\5d\7d\2c\7b\22\69\64\22\3a\33\2c\22\6f\6b\22\3a\66\61\6c\73\65\2c\22\76\61\6c\22\3a\2d\37\32\2e\35\65\2b\32\2c\22\61\72\72\22\3a\5b\31\2c\32\2c\33\2c\6e\75\6c\6c\5d\7d\2c\7b\22\69\64\22\3a\34\2c\22\6f\6b\22\3a\74\72\75\65\2c\22\76\61\6c\22\3a\2d\35\35\2e\35\65\2b\32\2c\22\61\72\72\22\3a\5b\31\2c\32\2c\33\2c\22\69\74\65\6d\5f\34\5c\22\6f\6b\22\5d\7d\2c\7b\22\69\64\22\3a\35\2c\22\6f\6b\22\3a\66\61\6c\73\65\2c\22\76\61\6c\22\3a\2d\33\38\2e\35\65\2b\32\2c\22\61\72\72\22\3a\5b\31\2c\32\2c\33\2c\22\69\74\65\6d\5f\35\5c\22\6f\6b\22\5d\7d\2c\7b\22\69\64\22\3a\36\2c\22\6f\6b\22\3a\74\72\75\65\2c\22\76\61\6c\22\3a\2d\32\31\2e\35\65\2b\32\2c\22\61\72\72\22\3a\5b\31\2c\32\2c\33\2c\6e\75\6c\6c\5d\7d\2c\7b\22\69\64\22\3a\37\2c\22\6f\6b\22\3a\66\61\6c\73\65\2c\22\76\61\6c\22\3a\2d\34\2e\35\65\2b\32\2c\22\61\72\72\22\3a\5b\31\2c\32\2c\33\2c\22\69\74\65\6d\5f\37\5c\22\6f\6b\22\5d\7d\2c\7b\22\69\64\22\3a\38\2c\22\6f\6b\22\3a\74\72\75\65\2c\22\76\61\6c\22\3a\31\33\2e\35\65\2b\32\2c\22\61\72\72\22\3a\5b\31\2c\32\2c\33\2c\22\69\74\65\6d\5f\38\5c\22\6f\6b\22\5d\7d\2c\7b\22\69\64\22\3a\39\2c\22\6f\6b\22\3a\66\61\6c\73\65\2c\22\76\61\6c\22\3a\33\30\2e\35\65\2b\32\2c\22\61\72\72\22\3a\5b\31\2c\32\2c\33\2c\6e\75\6c\6c\5d\7d\2c\7b\22\69\64\22\3a\31\30\2c\22\6f\6b\22\3a\74\72\75\65\2c\22\76\61\6c\22\3a\34\37\2e\35\65\2b\32\2c\22\61\72\72\22\3a\5b\31\2c\32\2c\33\2c\22\69\74\65\6d\5f\31\30\5c\22\6f\6b\22\5d\7d\2c\7b\22\69\64\22\3a\31\31\2c\22\6f\6b\22\3a\66\61\6c\73\65\2c\22\76\61\6c\22\3a\36\34\2e\35\65\2b\32\2c\22\61\72\72\22\3a\5b\31\2c\32\2c\33\2c\22\69\74\65\6d\5f\31\31\5c\22\6f\6b\22\5d\7d\2c\7b\22\69\64\22\3a\31\32\2c\22\6f\6b\22\3a\74\72\75\65\2c\22\76\61\6c\22\3a\38\31\2e\35\65\2b\32\2c\22\61\72\72\22\3a\5b\31\2c\32\2c\33\2c\6e\75\6c\6c\5d\7d\2c\7b\22\69\64\22\3a\31\33\2c\22\6f\6b\22\3a\66\61\6c\73\65\2c\22\76\61\6c\22\3a\39\38\2e\35\65\2b\32\2c\22\61\72\72\22\3a\5b\31\2c\32\2c\33\2c\22\69\74\65\6d\5f\31\33\5c\22\6f\6b\22\5d\7d\2c\7b\22\69\64\22\3a\31\34\2c\22\6f\6b\22\3a\74\72\75\65\2c\22\76\61\6c\22\3a\31\31\35\2e\35\65\2b\32\2c\22\61\72\72\22\3a\5b\31\2c\32\2c\33\2c\22\69\74\65\6d\5f\31\34\5c\22\6f\6b\22\5d\7d\2c\7b\22\69\64\22\3a\31\35\2c\22\6f\6b\22\3a\66\61\6c\73\65\2c\22\76\61\6c\22\3a\31\33\32\2e\35\65\2b\32\2c\22\61\72\72\22\3a\5b\31\2c\32\2c\33\2c\6e\75\6c\6c\5d\7d\5d\7d\0a")
  (data (i32.const 2048) "\0e\0e\0e\0e\0e\0e\0e\0e\0e\00\00\0e\0e\00\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\00\0e\07\0e\0e\0e\0e\0e\0e\0e\0e\0f\06\09\0f\0e\0a\0a\0a\0a\0a\0a\0a\0a\0a\0a\05\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0f\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\03\08\04\0e\0e\0e\0e\0e\0e\0e\0f\0c\0e\0e\0e\0e\0e\0e\0e\0d\0e\0e\0e\0e\0e\0b\0e\0e\0e\0e\0e\0e\01\0e\02\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e\0e")

  (func $scan_once (result i64)
    (local $pos i32) (local $b i32) (local $cls i32) (local $state i32)
    (local $sp i32) (local $tokens i32) (local $max_depth i32) (local $valid i32)
    (local $h i64) (local $top i32)
    (local.set $pos (i32.const 0))
    (local.set $state (i32.const 0))
    (local.set $sp (i32.const 0))
    (local.set $tokens (i32.const 0))
    (local.set $max_depth (i32.const 0))
    (local.set $valid (i32.const 1))
    (local.set $h (i64.const -3750763034362895579))

    (block $done
      (loop $scan
        (br_if $done (i32.ge_u (local.get $pos) (i32.const 960)))
        (local.set $b (i32.load8_u (local.get $pos)))
        (local.set $cls (i32.load8_u (i32.add (i32.const 2048) (local.get $b))))
        (local.set $pos (i32.add (local.get $pos) (i32.const 1)))

        (block $next_byte
          (block $st_ident
            (block $st_num
              (block $st_esc
                (block $st_str
                  (block $st_norm
                    (br_table $st_norm $st_str $st_esc $st_num $st_ident $st_norm (local.get $state)))
                  ;; State 0: NORMAL
                  (block $n_bad
                    (block $n_ident
                      (block $n_num
                        (block $n_quote
                          (block $n_punct
                            (block $n_rbrack
                              (block $n_lbrack
                                (block $n_rbrace
                                  (block $n_lbrace
                                    (br_table
                                      $next_byte $n_lbrace $n_rbrace $n_lbrack $n_rbrack
                                      $n_punct $n_punct $n_quote $n_bad $n_num
                                      $n_num $n_ident $n_ident $n_ident $n_bad $n_bad
                                      $n_bad (local.get $cls)))
                                  ;; '{'
                                  (i32.store (i32.add (i32.const 4096) (i32.shl (local.get $sp) (i32.const 2))) (i32.const 1))
                                  (local.set $sp (i32.add (local.get $sp) (i32.const 1)))
                                  (if (i32.gt_u (local.get $sp) (local.get $max_depth))
                                    (then (local.set $max_depth (local.get $sp))))
                                  (local.set $tokens (i32.add (local.get $tokens) (i32.const 1)))
                                  (local.set $h (i64.mul (i64.xor (local.get $h) (i64.const 1)) (i64.const 1099511628211)))
                                  (br $next_byte))
                                ;; '}'
                                (if (i32.eqz (local.get $sp))
                                  (then (local.set $valid (i32.const 0)))
                                  (else
                                    (local.set $sp (i32.sub (local.get $sp) (i32.const 1)))
                                    (local.set $top (i32.load (i32.add (i32.const 4096) (i32.shl (local.get $sp) (i32.const 2)))))
                                    (if (i32.ne (local.get $top) (i32.const 1))
                                      (then (local.set $valid (i32.const 0))))))
                                (local.set $tokens (i32.add (local.get $tokens) (i32.const 1)))
                                (local.set $h (i64.mul (i64.xor (local.get $h) (i64.const 2)) (i64.const 1099511628211)))
                                (br $next_byte))
                              ;; '['
                              (i32.store (i32.add (i32.const 4096) (i32.shl (local.get $sp) (i32.const 2))) (i32.const 2))
                              (local.set $sp (i32.add (local.get $sp) (i32.const 1)))
                              (if (i32.gt_u (local.get $sp) (local.get $max_depth))
                                (then (local.set $max_depth (local.get $sp))))
                              (local.set $tokens (i32.add (local.get $tokens) (i32.const 1)))
                              (local.set $h (i64.mul (i64.xor (local.get $h) (i64.const 3)) (i64.const 1099511628211)))
                              (br $next_byte))
                            ;; ']'
                            (if (i32.eqz (local.get $sp))
                              (then (local.set $valid (i32.const 0)))
                              (else
                                (local.set $sp (i32.sub (local.get $sp) (i32.const 1)))
                                (local.set $top (i32.load (i32.add (i32.const 4096) (i32.shl (local.get $sp) (i32.const 2)))))
                                (if (i32.ne (local.get $top) (i32.const 2))
                                  (then (local.set $valid (i32.const 0))))))
                            (local.set $tokens (i32.add (local.get $tokens) (i32.const 1)))
                            (local.set $h (i64.mul (i64.xor (local.get $h) (i64.const 4)) (i64.const 1099511628211)))
                            (br $next_byte))
                          ;; ':' or ','
                          (local.set $tokens (i32.add (local.get $tokens) (i32.const 1)))
                          (local.set $h (i64.mul (i64.xor (local.get $h) (i64.extend_i32_u (local.get $cls))) (i64.const 1099511628211)))
                          (br $next_byte))
                        ;; '"'
                        (local.set $state (i32.const 1))
                        (local.set $tokens (i32.add (local.get $tokens) (i32.const 1)))
                        (local.set $h (i64.mul (i64.xor (local.get $h) (i64.const 7)) (i64.const 1099511628211)))
                        (br $next_byte))
                      ;; number start
                      (local.set $state (i32.const 3))
                      (local.set $tokens (i32.add (local.get $tokens) (i32.const 1)))
                      (local.set $h (i64.mul (i64.xor (local.get $h) (i64.const 10)) (i64.const 1099511628211)))
                      (br $next_byte))
                    ;; ident start (t/f/n)
                    (local.set $state (i32.const 4))
                    (local.set $tokens (i32.add (local.get $tokens) (i32.const 1)))
                    (local.set $h (i64.mul (i64.xor (local.get $h) (i64.extend_i32_u (local.get $cls))) (i64.const 1099511628211)))
                    (br $next_byte))
                  (local.set $valid (i32.const 0))
                  (br $next_byte))

                ;; State 1: IN_STRING
                (if (i32.eq (local.get $cls) (i32.const 8))
                  (then (local.set $state (i32.const 2)))
                  (else
                    (if (i32.eq (local.get $cls) (i32.const 7))
                      (then
                        (local.set $state (i32.const 0))
                        (local.set $h (i64.mul (i64.xor (local.get $h) (i64.const 83)) (i64.const 1099511628211)))))))
                (br $next_byte))

              ;; State 2: ESCAPE
              (local.set $state (i32.const 1))
              (br $next_byte))

            ;; State 3: IN_NUMBER
            (if (i32.or
                  (i32.or (i32.eq (local.get $cls) (i32.const 10)) (i32.eq (local.get $cls) (i32.const 15)))
                  (i32.eq (local.get $cls) (i32.const 9)))
              (then (br $next_byte)))
            (local.set $state (i32.const 0))
            (br_if $next_byte (i32.eqz (local.get $cls)))
            (if (i32.eq (local.get $cls) (i32.const 2))
              (then
                (if (i32.eqz (local.get $sp))
                  (then (local.set $valid (i32.const 0)))
                  (else
                    (local.set $sp (i32.sub (local.get $sp) (i32.const 1)))
                    (if (i32.ne (i32.load (i32.add (i32.const 4096) (i32.shl (local.get $sp) (i32.const 2)))) (i32.const 1))
                      (then (local.set $valid (i32.const 0))))))
                (local.set $tokens (i32.add (local.get $tokens) (i32.const 1)))
                (local.set $h (i64.mul (i64.xor (local.get $h) (i64.const 2)) (i64.const 1099511628211)))
                (br $next_byte)))
            (if (i32.eq (local.get $cls) (i32.const 4))
              (then
                (if (i32.eqz (local.get $sp))
                  (then (local.set $valid (i32.const 0)))
                  (else
                    (local.set $sp (i32.sub (local.get $sp) (i32.const 1)))
                    (if (i32.ne (i32.load (i32.add (i32.const 4096) (i32.shl (local.get $sp) (i32.const 2)))) (i32.const 2))
                      (then (local.set $valid (i32.const 0))))))
                (local.set $tokens (i32.add (local.get $tokens) (i32.const 1)))
                (local.set $h (i64.mul (i64.xor (local.get $h) (i64.const 4)) (i64.const 1099511628211)))
                (br $next_byte)))
            (if (i32.or (i32.eq (local.get $cls) (i32.const 5)) (i32.eq (local.get $cls) (i32.const 6)))
              (then
                (local.set $tokens (i32.add (local.get $tokens) (i32.const 1)))
                (local.set $h (i64.mul (i64.xor (local.get $h) (i64.extend_i32_u (local.get $cls))) (i64.const 1099511628211)))
                (br $next_byte)))
            (local.set $valid (i32.const 0))
            (br $next_byte))

          ;; State 4: IN_IDENT
          (if (i32.ge_u (local.get $cls) (i32.const 11))
            (then (br $next_byte)))
          (local.set $state (i32.const 0))
          (br_if $next_byte (i32.eqz (local.get $cls)))
          (if (i32.eq (local.get $cls) (i32.const 2))
            (then
              (if (i32.eqz (local.get $sp))
                (then (local.set $valid (i32.const 0)))
                (else
                  (local.set $sp (i32.sub (local.get $sp) (i32.const 1)))
                  (if (i32.ne (i32.load (i32.add (i32.const 4096) (i32.shl (local.get $sp) (i32.const 2)))) (i32.const 1))
                    (then (local.set $valid (i32.const 0))))))
              (local.set $tokens (i32.add (local.get $tokens) (i32.const 1)))
              (local.set $h (i64.mul (i64.xor (local.get $h) (i64.const 2)) (i64.const 1099511628211)))
              (br $next_byte)))
          (if (i32.eq (local.get $cls) (i32.const 4))
            (then
              (if (i32.eqz (local.get $sp))
                (then (local.set $valid (i32.const 0)))
                (else
                  (local.set $sp (i32.sub (local.get $sp) (i32.const 1)))
                  (if (i32.ne (i32.load (i32.add (i32.const 4096) (i32.shl (local.get $sp) (i32.const 2)))) (i32.const 2))
                    (then (local.set $valid (i32.const 0))))))
              (local.set $tokens (i32.add (local.get $tokens) (i32.const 1)))
              (local.set $h (i64.mul (i64.xor (local.get $h) (i64.const 4)) (i64.const 1099511628211)))
              (br $next_byte)))
          (if (i32.or (i32.eq (local.get $cls) (i32.const 5)) (i32.eq (local.get $cls) (i32.const 6)))
            (then
              (local.set $tokens (i32.add (local.get $tokens) (i32.const 1)))
              (local.set $h (i64.mul (i64.xor (local.get $h) (i64.extend_i32_u (local.get $cls))) (i64.const 1099511628211)))
              (br $next_byte)))
          (local.set $valid (i32.const 0)))
        (br $scan)))

    (if (i32.or (i32.ne (local.get $sp) (i32.const 0)) (i32.ne (local.get $state) (i32.const 0)))
      (then (local.set $valid (i32.const 0))))
    (i64.xor
      (local.get $h)
      (i64.or
        (i64.or
          (i64.shl (i64.extend_i32_u (local.get $valid)) (i64.const 48))
          (i64.shl (i64.extend_i32_u (local.get $tokens)) (i64.const 16)))
        (i64.extend_i32_u (local.get $max_depth)))))

  (func (export "run") (param $iters i32) (result i64)
    (local $i i32) (local $acc i64)
    (local.set $acc (i64.const 0))
    (local.set $i (i32.const 0))
    (block $done
      (br_if $done (i32.le_s (local.get $iters) (i32.const 0)))
      (loop $iter
        (local.set $acc
          (i64.mul (i64.xor (local.get $acc) (call $scan_once)) (i64.const 1099511628211)))
        (local.set $i (i32.add (local.get $i) (i32.const 1)))
        (br_if $iter (i32.lt_s (local.get $i) (local.get $iters)))))
    (local.get $acc))
)
