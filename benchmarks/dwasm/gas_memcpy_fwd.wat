;; Realistic gas-metered dWasm benchmark: forward word memory copy + checksum.
;; Bottom-tested countdown loop (rem >u 0, step -1) with stepped pointers
;; src += 4, dst += 4 and constant gas cost 19/iter.
(module
  (memory 1 1)
  (func $gas (export "__instrumented_use_gas") (param i64))

  (func (export "bench") (param $rounds i32) (result i32)
    (local $r i32)
    (local $rem i32)
    (local $src i32)
    (local $dst i32)
    (local $v i32)
    (local $csum i32)

    ;; Seed 4096 words (16 KiB) at offset 0.
    (local.set $dst (i32.const 0))
    (local.set $rem (i32.const 4096))
    (loop $init
      (call $gas (i64.const 11))
      (i32.store (local.get $dst)
                 (i32.xor (local.get $dst) (i32.const 0x2468ace1)))
      (local.set $dst (i32.add (local.get $dst) (i32.const 4)))
      (local.set $rem (i32.sub (local.get $rem) (i32.const 1)))
      (br_if $init (i32.gt_u (local.get $rem) (i32.const 0))))

    ;; Repeated forward 16 KiB word copy + checksum.
    (block $outer_done
      (loop $outer
        (br_if $outer_done (i32.ge_u (local.get $r) (local.get $rounds)))
        (call $gas (i64.const 5))
        (local.set $src (i32.const 0))
        (local.set $dst (i32.const 16384))
        (local.set $rem (i32.const 4096))
        (loop $copy
          (call $gas (i64.const 19))
          (local.set $v (i32.load (local.get $src)))
          (i32.store (local.get $dst) (local.get $v))
          (local.set $csum (i32.add (local.get $csum) (local.get $v)))
          (local.set $src (i32.add (local.get $src) (i32.const 4)))
          (local.set $dst (i32.add (local.get $dst) (i32.const 4)))
          (local.set $rem (i32.sub (local.get $rem) (i32.const 1)))
          (br_if $copy (i32.gt_u (local.get $rem) (i32.const 0))))
        (local.set $r (i32.add (local.get $r) (i32.const 1)))
        (br $outer)))
    (local.get $csum))
)
