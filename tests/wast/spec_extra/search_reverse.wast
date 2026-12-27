;; Search first, then reverse every link including the unmatched suffix.
(module
  (memory 1)
  (func (export "put") (param i32 i32)
    local.get 0 local.get 1 i32.store)
  (func (export "read") (param i32) (result i32)
    local.get 0 i32.load)
  (func (export "find") (param $head i32) (param $key i32) (result i32)
    (local $node i32) (local $old i32) (local $prev i32)
    local.get $head local.set $node
    block $done
      local.get $node i32.eqz br_if $done
      loop $scan
        local.get $node i32.load offset=4 i32.load16_u offset=2
        local.get $key i32.eq br_if $done
        local.get $node i32.load local.tee $node br_if $scan
      end
    end
    block $end
      local.get $head i32.eqz br_if $end
      loop $reverse
        local.get $head local.tee $old i32.load local.set $head
        local.get $old local.get $prev i32.store
        local.get $old local.set $prev
        local.get $head br_if $reverse
      end
    end
    local.get $node))
(assert_return (invoke "find" (i32.const 0) (i32.const 0)) (i32.const 0))

;; The second payload reads the low bits of the first link. Clearing that
;; link while searching would change a successful match to a miss.
(invoke "put" (i32.const 8) (i32.const 16))
(invoke "put" (i32.const 20) (i32.const 6))
(assert_return (invoke "find" (i32.const 8) (i32.const 16)) (i32.const 16))
(assert_return (invoke "read" (i32.const 8)) (i32.const 0))
(assert_return (invoke "read" (i32.const 16)) (i32.const 8))

;; A fault during search leaves all links intact.
(invoke "put" (i32.const 12) (i32.const -1))
(assert_trap (invoke "find" (i32.const 16) (i32.const 1)) "out of bounds memory access")
(assert_return (invoke "read" (i32.const 16)) (i32.const 8))
(assert_return (invoke "read" (i32.const 8)) (i32.const 0))

;; On an early match the suffix payload must never be dereferenced.
(assert_return (invoke "find" (i32.const 16) (i32.const 0)) (i32.const 16))
(assert_return (invoke "read" (i32.const 16)) (i32.const 0))
(assert_return (invoke "read" (i32.const 8)) (i32.const 16))

;; A fault during reversal must expose the completed prefix stores.
(invoke "put" (i32.const 32) (i32.const 65533))
(assert_trap (invoke "find" (i32.const 32) (i32.const 0)) "out of bounds memory access")
(assert_return (invoke "read" (i32.const 32)) (i32.const 0))

;; A cycle does terminate when the search hits. Reversal revisits the head.
(invoke "put" (i32.const 40) (i32.const 48))
(invoke "put" (i32.const 48) (i32.const 40))
(invoke "put" (i32.const 52) (i32.const 38))
(assert_return (invoke "find" (i32.const 40) (i32.const 48)) (i32.const 48))
(assert_return (invoke "read" (i32.const 40)) (i32.const 48))
(assert_return (invoke "read" (i32.const 48)) (i32.const 40))

;; Two overlapping link fields. The first store changes the next link to zero.
(invoke "put" (i32.const 80) (i32.const 78))
(invoke "put" (i32.const 84) (i32.const 0))
(assert_return (invoke "find" (i32.const 80) (i32.const 0)) (i32.const 80))
(assert_return (invoke "read" (i32.const 78)) (i32.const 80))
(assert_return (invoke "read" (i32.const 80)) (i32.const 0))

;; Sixteen advances reach a different address on the second walk.
;; The link at 511 overlaps the head's first three bytes. Its value
;; changes from 8432 to 240 when reversal writes zero at 512.
(invoke "put" (i32.const 508) (i32.const 0xf0000000))
(invoke "put" (i32.const 512) (i32.const 32))
(invoke "put" (i32.const 32) (i32.const 1024))
(invoke "put" (i32.const 1024) (i32.const 1032))
(invoke "put" (i32.const 1032) (i32.const 1040))
(invoke "put" (i32.const 1040) (i32.const 1048))
(invoke "put" (i32.const 1048) (i32.const 1056))
(invoke "put" (i32.const 1056) (i32.const 1064))
(invoke "put" (i32.const 1064) (i32.const 1072))
(invoke "put" (i32.const 1072) (i32.const 1080))
(invoke "put" (i32.const 1080) (i32.const 1088))
(invoke "put" (i32.const 1088) (i32.const 1096))
(invoke "put" (i32.const 1096) (i32.const 1104))
(invoke "put" (i32.const 1104) (i32.const 1112))
(invoke "put" (i32.const 1112) (i32.const 1120))
(invoke "put" (i32.const 1120) (i32.const 511))
(assert_return (invoke "read" (i32.const 511)) (i32.const 8432))
(assert_return (invoke "find" (i32.const 512) (i32.const -1)) (i32.const 0))
(assert_return (invoke "read" (i32.const 240)) (i32.const 511))
(assert_return (invoke "read" (i32.const 8432)) (i32.const 0))

;; The same overlap changes the cursor after just four advances. The
;; search stops at the fifth node while the shorter hint is still packed.
(invoke "put" (i32.const 508) (i32.const 0xf0000000))
(invoke "put" (i32.const 512) (i32.const 32))
(invoke "put" (i32.const 32) (i32.const 1024))
(invoke "put" (i32.const 1024) (i32.const 511))
(invoke "put" (i32.const 240) (i32.const 0))
(invoke "put" (i32.const 8436) (i32.const 4096))
(invoke "put" (i32.const 4098) (i32.const 7))
(assert_return (invoke "read" (i32.const 511)) (i32.const 8432))
(assert_return (invoke "find" (i32.const 512) (i32.const 7)) (i32.const 8432))
(assert_return (invoke "read" (i32.const 240)) (i32.const 511))
(assert_return (invoke "read" (i32.const 8432)) (i32.const 0))
