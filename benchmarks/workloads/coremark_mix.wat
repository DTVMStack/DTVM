;; CoreMark-inspired synthetic mix (linked-list sort + 16x16 matmul + CRC16 FSM)
;; Clean-room Wasm 1.0 MVP module. NOT official EEMBC CoreMark.
(module
  (memory (export "memory") 1)
  (data (i32.const 4096) "\30\31\32\2c\34\2d\36\2c\38\39\30\2e\32\33\34\2c\36\37\38\65\30\31\32\2c\34\35\36\2c\38\39\30\2c\32\33\34\2c\36\37\38\2c\30\31\32\2c\34\35\36\2c\38\39\30\2c\32\33\34\2c\36\37\38\2c\30\31\32\2c")

  (func $crc16_byte (param $b i32) (param $crc i32) (result i32)
    (local $i i32)
    (local.set $crc (i32.xor (local.get $crc) (i32.shl (i32.and (local.get $b) (i32.const 255)) (i32.const 8))))
    (local.set $i (i32.const 0))
    (loop $bit
      (if (i32.and (local.get $crc) (i32.const 32768))
        (then (local.set $crc (i32.xor (i32.shl (local.get $crc) (i32.const 1)) (i32.const 4129))))
        (else (local.set $crc (i32.shl (local.get $crc) (i32.const 1)))))
      (local.set $crc (i32.and (local.get $crc) (i32.const 65535)))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $bit (i32.lt_u (local.get $i) (i32.const 8))))
    (local.get $crc))

  (func $crc16_u16 (param $val i32) (param $crc i32) (result i32)
    (call $crc16_byte
      (i32.shr_u (local.get $val) (i32.const 8))
      (call $crc16_byte (local.get $val) (local.get $crc))))

  (func (export "run") (param $iters i32) (result i64)
    (local $it i32) (local $i i32) (local $r i32) (local $c i32) (local $k i32)
    (local $head i32) (local $cur i32) (local $nxt_idx i32) (local $key i32)
    (local $crc i32) (local $list_crc i32) (local $mat_sum i32) (local $acc i32)
    (local $state i32) (local $tokens i32) (local $b i32) (local $last_it i32)

    (local.set $crc (i32.const 65535))
    (local.set $last_it (i32.const 0))
    (local.set $it (i32.const 0))
    (block $done
      (br_if $done (i32.le_s (local.get $iters) (i32.const 0)))
      (loop $iter
        ;; Part A: array-backed singly linked list insertion sort (64 nodes)
        (local.set $head (i32.const -1))
        (local.set $i (i32.const 0))
        (loop $sort
          (local.set $key
            (i32.and
              (i32.add (i32.add (i32.mul (local.get $i) (i32.const 29)) (i32.mul (local.get $it) (i32.const 7))) (i32.const 13))
              (i32.const 255)))
          (i32.store (i32.shl (local.get $i) (i32.const 2)) (local.get $key))
          (i32.store (i32.add (i32.const 256) (i32.shl (local.get $i) (i32.const 2))) (i32.const -1))
          (if (i32.eq (local.get $head) (i32.const -1))
            (then (local.set $b (i32.const 1)))
            (else (local.set $b (i32.lt_s (local.get $key) (i32.load (i32.shl (local.get $head) (i32.const 2)))))))
          (if (local.get $b)
            (then
              (i32.store (i32.add (i32.const 256) (i32.shl (local.get $i) (i32.const 2))) (local.get $head))
              (local.set $head (local.get $i)))
            (else
              (local.set $cur (local.get $head))
              (block $ins_done
                (loop $ins
                  (local.set $nxt_idx (i32.load (i32.add (i32.const 256) (i32.shl (local.get $cur) (i32.const 2)))))
                  (br_if $ins_done (i32.eq (local.get $nxt_idx) (i32.const -1)))
                  (br_if $ins_done (i32.gt_s (i32.load (i32.shl (local.get $nxt_idx) (i32.const 2))) (local.get $key)))
                  (local.set $cur (local.get $nxt_idx))
                  (br $ins)))
              (i32.store
                (i32.add (i32.const 256) (i32.shl (local.get $i) (i32.const 2)))
                (i32.load (i32.add (i32.const 256) (i32.shl (local.get $cur) (i32.const 2)))))
              (i32.store (i32.add (i32.const 256) (i32.shl (local.get $cur) (i32.const 2))) (local.get $i))))
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br_if $sort (i32.lt_u (local.get $i) (i32.const 64))))

        (local.set $list_crc (local.get $crc))
        (local.set $cur (local.get $head))
        (block $walk_done
          (loop $walk
            (br_if $walk_done (i32.eq (local.get $cur) (i32.const -1)))
            (local.set $list_crc
              (call $crc16_u16 (i32.load (i32.shl (local.get $cur) (i32.const 2))) (local.get $list_crc)))
            (local.set $cur (i32.load (i32.add (i32.const 256) (i32.shl (local.get $cur) (i32.const 2)))))
            (br $walk)))

        ;; Part B: 16x16 integer matrix multiply-accumulate
        (local.set $r (i32.const 0))
        (loop $init_m
          (local.set $c (i32.const 0))
          (loop $init_mc
            (local.set $k (i32.shl (i32.add (i32.shl (local.get $r) (i32.const 4)) (local.get $c)) (i32.const 2)))
            (i32.store
              (i32.add (i32.const 1024) (local.get $k))
              (i32.sub
                (i32.and (i32.add (i32.add (i32.mul (local.get $r) (i32.const 17)) (i32.mul (local.get $c) (i32.const 31))) (local.get $it)) (i32.const 127))
                (i32.const 64)))
            (i32.store
              (i32.add (i32.const 2048) (local.get $k))
              (i32.sub
                (i32.and (i32.add (i32.add (i32.mul (local.get $r) (i32.const 13)) (i32.mul (local.get $c) (i32.const 19))) (i32.const 5)) (i32.const 127))
                (i32.const 64)))
            (local.set $c (i32.add (local.get $c) (i32.const 1)))
            (br_if $init_mc (i32.lt_u (local.get $c) (i32.const 16))))
          (local.set $r (i32.add (local.get $r) (i32.const 1)))
          (br_if $init_m (i32.lt_u (local.get $r) (i32.const 16))))

        (local.set $mat_sum (i32.const 0))
        (local.set $r (i32.const 0))
        (loop $mm_r
          (local.set $c (i32.const 0))
          (loop $mm_c
            (local.set $acc (i32.const 0))
            (local.set $k (i32.const 0))
            (loop $mm_k
              (local.set $acc
                (i32.add
                  (local.get $acc)
                  (i32.mul
                    (i32.load (i32.add (i32.const 1024) (i32.shl (i32.add (i32.shl (local.get $r) (i32.const 4)) (local.get $k)) (i32.const 2))))
                    (i32.load (i32.add (i32.const 2048) (i32.shl (i32.add (i32.shl (local.get $k) (i32.const 4)) (local.get $c)) (i32.const 2)))))))
              (local.set $k (i32.add (local.get $k) (i32.const 1)))
              (br_if $mm_k (i32.lt_u (local.get $k) (i32.const 16))))
            (local.set $mat_sum (i32.add (local.get $mat_sum) (local.get $acc)))
            (local.set $c (i32.add (local.get $c) (i32.const 1)))
            (br_if $mm_c (i32.lt_u (local.get $c) (i32.const 16))))
          (local.set $r (i32.add (local.get $r) (i32.const 1)))
          (br_if $mm_r (i32.lt_u (local.get $r) (i32.const 16))))

        ;; Part C: br_table numeric token FSM
        (local.set $state (i32.const 0))
        (local.set $tokens (i32.const 0))
        (local.set $i (i32.const 0))
        (loop $fsm
          (local.set $b (i32.load8_u (i32.add (i32.const 4096) (local.get $i))))
          (if (i32.and (i32.ge_u (local.get $b) (i32.const 48)) (i32.le_u (local.get $b) (i32.const 57)))
            (then
              (block $dig_done
                (block $s_exp
                  (block $s_frac
                    (block $s_int
                      (block $s_start
                        (br_table $s_start $s_int $s_frac $s_exp $s_exp (local.get $state)))
                      (local.set $state (i32.const 1))
                      (local.set $tokens (i32.add (local.get $tokens) (i32.const 1)))
                      (br $dig_done))
                    (br $dig_done))
                  (br $dig_done))
                (local.set $state (i32.const 3))))
            (else
              (if (i32.eq (local.get $b) (i32.const 45))
                (then
                  (local.set $state (select (i32.const 1) (i32.const 3) (i32.eqz (local.get $state))))
                  (local.set $tokens (i32.add (local.get $tokens) (i32.const 1))))
                (else
                  (if (i32.eq (local.get $b) (i32.const 46))
                    (then (local.set $state (i32.const 2)))
                    (else
                      (if (i32.eq (local.get $b) (i32.const 101))
                        (then (local.set $state (i32.const 3)))
                        (else (local.set $state (i32.const 0))))))))))
          (local.set $i (i32.add (local.get $i) (i32.const 1)))
          (br_if $fsm (i32.lt_u (local.get $i) (i32.const 64))))

        (local.set $crc
          (i32.and
            (i32.xor
              (i32.xor (local.get $list_crc) (i32.and (local.get $mat_sum) (i32.const 65535)))
              (i32.and (local.get $tokens) (i32.const 65535)))
            (i32.const 65535)))
        (local.set $crc (call $crc16_u16 (local.get $crc) (i32.and (local.get $it) (i32.const 65535))))
        (local.set $last_it (local.get $it))
        (local.set $it (i32.add (local.get $it) (i32.const 1)))
        (br_if $iter (i32.lt_s (local.get $it) (local.get $iters)))))

    (i64.or
      (i64.shl (i64.extend_i32_u (local.get $crc)) (i64.const 32))
      (i64.extend_i32_u
        (i32.xor (local.get $last_it) (i32.mul (local.get $crc) (i32.const -1640531535))))))
)
