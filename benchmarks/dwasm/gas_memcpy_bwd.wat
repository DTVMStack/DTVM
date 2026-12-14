;; Realistic gas-metered dWasm benchmark: backward overlapping word copy.
;; Bottom-tested local.tee countdown (rem != 0, step -1) with negative-stride
;; pointers src -= 4, dst -= 4 and constant gas cost 19/iter.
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

    ;; Seed 4100 words starting at offset 0.
    (local.set $dst (i32.const 0))
    (local.set $rem (i32.const 4100))
    (loop $init
      (call $gas (i64.const 11))
      (i32.store (local.get $dst)
                 (i32.add (local.get $dst) (i32.const 1337)))
      (local.set $dst (i32.add (local.get $dst) (i32.const 4)))
      (br_if $init (local.tee $rem (i32.sub (local.get $rem) (i32.const 1)))))

    ;; Repeated backward overlapping copy of 4096 words shifted up by 4 bytes.
    (block $outer_done
      (loop $outer
        (br_if $outer_done (i32.ge_u (local.get $r) (local.get $rounds)))
        (call $gas (i64.const 5))
        (local.set $src (i32.const 16380))
        (local.set $dst (i32.const 16384))
        (local.set $rem (i32.const 4096))
        (loop $bwd
          (call $gas (i64.const 19))
          (local.set $v (i32.load (local.get $src)))
          (i32.store (local.get $dst) (local.get $v))
          (local.set $csum (i32.xor (local.get $csum) (local.get $v)))
          (local.set $src (i32.sub (local.get $src) (i32.const 4)))
          (local.set $dst (i32.sub (local.get $dst) (i32.const 4)))
          (br_if $bwd (local.tee $rem (i32.sub (local.get $rem) (i32.const 1)))))
        (local.set $r (i32.add (local.get $r) (i32.const 1)))
        (br $outer)))
    (local.get $csum))
)
