;; Repeated first-match queries over a bucket chain. Accumulate the returned
;; addresses to observe every query, including the choice among duplicate keys.
(module
  (memory 1)
  (func (export "put") (param i32 i32)
    local.get 0 local.get 1 i32.store)

  ;; Nodes 8, 16, ..., 512 have even keys 2..128. Use either pointers to
  ;; 16-bit keys or inline 32-bit keys spanning the signed boundary.
  (func (export "reset") (param $inline i32)
    (local $p i32) (local $q i32) (local $key i32)
    i32.const 8 local.set $p
    i32.const 32768 local.set $q
    loop $init
      local.get $p i32.const 2 i32.shr_u local.set $key
      local.get $p local.get $p i32.const 8 i32.add i32.store
      local.get $p
      local.get $key i32.const 0x7fffffc0 i32.add
      local.get $q local.get $inline select i32.store offset=4
      local.get $q local.get $key i32.store16 offset=2
      local.get $q i32.const 4 i32.add local.set $q
      local.get $p i32.const 8 i32.add local.tee $p i32.const 512 i32.le_u
      br_if $init
    end
    i32.const 512 i32.const 0 i32.store)

  (func (export "indirect") (param $head i32) (param $count i32)
      (param $base i32) (param $mask i32) (result i32)
    (local $node i32) (local $key i32) (local $sum i32)
    loop $outer
      local.get $head local.set $node
      local.get $count local.get $mask i32.and local.get $base i32.add local.set $key
      block $found
        loop $scan
          local.get $node i32.load offset=4 i32.load16_u offset=2
          local.get $key i32.eq br_if $found
          local.get $node i32.load local.tee $node br_if $scan
        end
      end
      local.get $sum local.get $node i32.add local.set $sum
      local.get $count i32.const 1 i32.sub local.tee $count br_if $outer
    end
    local.get $sum)

  (func (export "inline") (param $head i32) (param $count i32)
      (param $base i32) (param $mask i32) (result i32)
    (local $node i32) (local $key i32) (local $sum i32)
    loop $outer
      local.get $head local.set $node
      local.get $count local.get $mask i32.and local.get $base i32.add local.set $key
      block $found
        loop $scan
          local.get $node i32.load offset=4 local.get $key i32.eq br_if $found
          local.get $node i32.load local.tee $node br_if $scan
        end
      end
      local.get $sum local.get $node i32.add local.set $sum
      local.get $count i32.const 1 i32.sub local.tee $count br_if $outer
    end
    local.get $sum)

  ;; An aliasing store changes the answer after the first outer iteration.
  (func (export "mutate") (param $head i32) (param $count i32)
      (param $key i32) (param $alias i32) (result i32)
    (local $node i32) (local $sum i32)
    loop $outer
      local.get $head local.set $node
      block $found
        loop $scan
          local.get $node i32.load offset=4 i32.load16_u offset=2
          local.get $key i32.eq br_if $found
          local.get $node i32.load local.tee $node br_if $scan
        end
      end
      local.get $sum local.get $node i32.add local.set $sum
      local.get $alias local.get $key i32.store16
      local.get $count i32.const 1 i32.sub local.tee $count br_if $outer
    end
    local.get $sum)

  ;; No stores, but only one of the two roots reaches the requested node.
  (func (export "swap") (param $head i32) (param $count i32)
      (param $key i32) (param $other i32) (result i32)
    (local $node i32) (local $sum i32)
    loop $outer
      local.get $head local.set $node
      block $found
        loop $scan
          local.get $node i32.load offset=4 i32.load16_u offset=2
          local.get $key i32.eq br_if $found
          local.get $node i32.load local.tee $node br_if $scan
        end
      end
      local.get $sum local.get $node i32.add local.set $sum
      local.get $head local.get $other local.set $head local.set $other
      local.get $count i32.const 1 i32.sub local.tee $count br_if $outer
    end
    local.get $sum))

;; Every address contributes once. Odd keys miss inside the range, and keys
;; below 2 or above 128 miss outside it. High bits must survive comparison.
(invoke "reset" (i32.const 0))
(assert_return (invoke "indirect" (i32.const 8) (i32.const 256) (i32.const 0) (i32.const 255)) (i32.const 16640))
(assert_return (invoke "indirect" (i32.const 8) (i32.const 64) (i32.const 65538) (i32.const 0)) (i32.const 0))
(assert_return (invoke "swap" (i32.const 16) (i32.const 64) (i32.const 2) (i32.const 8)) (i32.const 256))
(assert_return (invoke "mutate" (i32.const 8) (i32.const 64) (i32.const 129) (i32.const 32770)) (i32.const 504))

;; The first node now shares the last node's payload. Use the first match.
(invoke "put" (i32.const 12) (i32.const 33020))
(assert_return (invoke "indirect" (i32.const 8) (i32.const 64) (i32.const 128) (i32.const 0)) (i32.const 512))
(assert_return (invoke "indirect" (i32.const 8) (i32.const 256) (i32.const 0) (i32.const 255)) (i32.const 16128))

;; Even on a cycle the last node can be reached without following its link.
(invoke "reset" (i32.const 0))
(invoke "put" (i32.const 512) (i32.const 8))
(assert_return (invoke "indirect" (i32.const 8) (i32.const 64) (i32.const 128) (i32.const 0)) (i32.const 32768))

;; A speculative check of the last payload must fail silently. Only the
;; second query needs those out-of-bounds bytes. Recover after the trap.
(invoke "put" (i32.const 512) (i32.const 0))
(invoke "put" (i32.const 516) (i32.const 65533))
(assert_return (invoke "indirect" (i32.const 8) (i32.const 64) (i32.const 126) (i32.const 0)) (i32.const 32256))
(assert_trap (invoke "indirect" (i32.const 8) (i32.const 64) (i32.const 128) (i32.const 0)) "out of bounds memory access")
(invoke "put" (i32.const 516) (i32.const 65532))
(invoke "put" (i32.const 65532) (i32.const 0xffff0000))
(assert_return (invoke "indirect" (i32.const 8) (i32.const 64) (i32.const 65535) (i32.const 0)) (i32.const 32768))

(invoke "reset" (i32.const 1))
(assert_return (invoke "inline" (i32.const 8) (i32.const 256) (i32.const 0x7fffffc0) (i32.const 255)) (i32.const 16640))
(assert_return (invoke "inline" (i32.const 8) (i32.const 64) (i32.const 0x80000000) (i32.const 0)) (i32.const 16384))
(assert_return (invoke "inline" (i32.const 8) (i32.const 64) (i32.const 0) (i32.const 0)) (i32.const 0))
(invoke "put" (i32.const 12) (i32.const 0x80000000))
(assert_return (invoke "inline" (i32.const 8) (i32.const 64) (i32.const 0x80000000) (i32.const 0)) (i32.const 512))
(assert_return (invoke "inline" (i32.const 8) (i32.const 256) (i32.const 0x7fffffc0) (i32.const 255)) (i32.const 16384))
