;; A search, a full link reversal, then a move of the match's successor
;; immediately after the new head. Each iteration searches for a new key.
(module
  (memory 1)
  (func (export "put") (param i32 i32)
    local.get 0 local.get 1 i32.store)
  (func (export "read") (param i32) (result i32)
    local.get 0 i32.load)
  (func (export "walk") (param $head i32) (param $count i32) (result i32)
    (local $node i32) (local $next i32) (local $prev i32) (local $old i32)
    loop $outer
      local.get $head local.set $node
      block $found
        loop $scan
          local.get $node i32.load offset=4 i32.load16_u offset=2
          local.get $count i32.const 65535 i32.and i32.eq br_if $found
          local.get $node i32.load local.tee $node br_if $scan
        end
      end
      i32.const 0 local.set $prev
      loop $reverse
        local.get $head local.tee $old i32.load local.set $head
        local.get $old local.get $prev i32.store
        local.get $old local.set $prev
        local.get $head br_if $reverse
      end
      local.get $prev local.set $head
      block $done
        local.get $node i32.eqz br_if $done
        local.get $node i32.load local.tee $next i32.eqz br_if $done
        local.get $node local.get $next i32.load i32.store
        local.get $next local.get $head i32.load i32.store
        local.get $head local.get $next i32.store
      end
      local.get $count i32.const 1 i32.sub local.tee $count br_if $outer
    end
    local.get $node)
  (func (export "invalidate") (param $head i32) (param $count i32) (result i32)
    (local $node i32) (local $next i32) (local $prev i32) (local $old i32)
    loop $outer
      local.get $head local.set $node
      block $found
        loop $scan
          local.get $node i32.load offset=4 i32.load16_u offset=2
          local.get $count i32.eq br_if $found
          local.get $node i32.load local.tee $node br_if $scan
        end
      end
      i32.const 0 local.set $prev
      loop $reverse
        local.get $head local.tee $old i32.load local.set $head
        local.get $old local.get $prev i32.store
        local.get $old local.set $prev
        local.get $head br_if $reverse
      end
      local.get $prev local.set $head
      ;; Poison a payload pointer after the first traversal.
      i32.const 28 i32.const -1 i32.store
      local.get $count i32.const 1 i32.sub local.tee $count br_if $outer
    end
    local.get $node)
  ;; For targeted searches, let all nodes share an unmatched payload.
  (func (export "blank")
    (local $p i32)
    i32.const 8 local.set $p
    loop $loop
      local.get $p i32.const 65528 i32.store offset=4
      local.get $p i32.const 8 i32.add local.tee $p i32.const 256 i32.le_u
      br_if $loop
    end)
  ;; Construct 32 nodes at offsets 8, 16, ..., 256 with keys 1, 2, ..., 32.
  (func (export "reset")
    (local $p i32) (local $q i32)
    i32.const 8 local.set $p
    i32.const 32768 local.set $q
    loop $loop
      local.get $p local.get $p i32.const 8 i32.add i32.store
      local.get $p local.get $q i32.store offset=4
      local.get $q local.get $p i32.const 3 i32.shr_u i32.store16 offset=2
      local.get $q i32.const 4 i32.add local.set $q
      local.get $p i32.const 8 i32.add local.tee $p i32.const 256 i32.le_u
      br_if $loop
    end
    i32.const 256 i32.const 0 i32.store))

;; Initial misses, then matches and repeated successor moves.
(invoke "reset")
(assert_return (invoke "walk" (i32.const 8) (i32.const 102)) (i32.const 8))
(assert_return (invoke "read" (i32.const 8)) (i32.const 40))
(assert_return (invoke "read" (i32.const 248)) (i32.const 16))
(assert_return (invoke "read" (i32.const 256)) (i32.const 24))
(assert_return (invoke "read" (i32.const 24)) (i32.const 0))

;; The first search hits at the head. On the second search, node 24
;; reads the low half of the reversed head link (248). A premature
;; reversal would zero that link before the comparison.
(invoke "reset")
(invoke "put" (i32.const 32770) (i32.const 249))
(invoke "put" (i32.const 28) (i32.const 254))
(assert_return (invoke "walk" (i32.const 8) (i32.const 249)) (i32.const 0))
(assert_return (invoke "read" (i32.const 24)) (i32.const 248))
(assert_return (invoke "read" (i32.const 32)) (i32.const 256))

;; The first search must not touch the invalid suffix payload. The
;; second must trap before any stores from the next reversal.
(invoke "reset")
(invoke "put" (i32.const 32770) (i32.const 102))
(invoke "put" (i32.const 28) (i32.const 65533))
(assert_trap (invoke "walk" (i32.const 8) (i32.const 102)) "out of bounds memory access")
(assert_return (invoke "read" (i32.const 256)) (i32.const 248))
(assert_return (invoke "read" (i32.const 8)) (i32.const 0))

;; A cycle can revisit the original head during reversal and leave it
;; nonterminal even after the walk returns.
(invoke "reset")
(invoke "put" (i32.const 256) (i32.const 72))
(assert_return (invoke "walk" (i32.const 8) (i32.const 1)) (i32.const 8))
(assert_return (invoke "read" (i32.const 8)) (i32.const 16))
(assert_return (invoke "read" (i32.const 72)) (i32.const 256))

;; All records pass the entry checks. An extra store invalidates the
;; proof. The second lookup must trap before reversing a single link.
(invoke "reset")
(assert_trap (invoke "invalidate" (i32.const 8) (i32.const 102)) "out of bounds memory access")
(assert_return (invoke "read" (i32.const 28)) (i32.const -1))
(assert_return (invoke "read" (i32.const 256)) (i32.const 248))
(assert_return (invoke "read" (i32.const 8)) (i32.const 0))

;; After 31 misses the final search starts at 256 and hits the last
;; node, 8. That node is now the new head. Detaching 16 changes the
;; head link before reinsertion, so forwarding its old link is wrong.
(invoke "reset")
(invoke "blank")
(invoke "put" (i32.const 12) (i32.const 32768))
(assert_return (invoke "walk" (i32.const 8) (i32.const 32)) (i32.const 8))
(assert_return (invoke "read" (i32.const 8)) (i32.const 16))
(assert_return (invoke "read" (i32.const 16)) (i32.const 24))
(assert_return (invoke "read" (i32.const 256)) (i32.const 0))

;; The penultimate search hits 248 and moves 240 after 256. The last
;; search must see 240 as the second node and move 256 after 8.
(invoke "reset")
(invoke "blank")
(invoke "put" (i32.const 252) (i32.const 32772))
(invoke "put" (i32.const 244) (i32.const 32768))
(assert_return (invoke "walk" (i32.const 8) (i32.const 32)) (i32.const 240))
(assert_return (invoke "read" (i32.const 8)) (i32.const 256))
(assert_return (invoke "read" (i32.const 256)) (i32.const 16))
(assert_return (invoke "read" (i32.const 232)) (i32.const 248))
(assert_return (invoke "read" (i32.const 248)) (i32.const 240))
(assert_return (invoke "read" (i32.const 240)) (i32.const 0))
