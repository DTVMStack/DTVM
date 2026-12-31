;; Six chains have distinct logical cursors but share their terminal key.
;; A union of observed keys can exclude a key only for a completed root.
(module
  (memory 1)
  (func $request (export "request") (param $n i32) (param $root i32) (param $key i32)
    local.get $n i32.const 3 i32.shl local.tee $n
    local.get $root i32.store offset=8192
    local.get $n local.get $key i32.store offset=8196)

  ;; Install two distinct keys that share the primary filter bit with 95.
  (func (export "collide")
    i32.const 764 i32.const 0xffff0610 i32.store
    i32.const 1532 i32.const 0x11019c i32.store)

  ;; The first and last bits of the two folded slices alias.
  (func (export "fold")
    i32.const 708  i32.const 317  i32.store  ;; node 88, bit 1408
    i32.const 716  i32.const 652  i32.store  ;; node 89, bit 1471
    i32.const 1476 i32.const 1262 i32.store  ;; node 184, bit 1472
    i32.const 1484 i32.const 987  i32.store) ;; node 185, bit 1535

  ;; Populate all 32 prefix classes in the first shared root.
  (func (export "saturate")
    (local $i i32)
    loop $bits
      local.get $i i32.const 3 i32.shl
      local.get $i i32.const 16 i32.shl i32.const 42 i32.or
      i32.store offset=1548
      local.get $i i32.const 1 i32.add local.tee $i i32.const 32 i32.lt_u br_if $bits
    end)

  ;; Fill classes 32..63 without changing classes 0..31.
  (func (export "upper")
    (local $i i32)
    i32.const 32 local.set $i
    loop $bits
      local.get $i i32.const 3 i32.shl
      local.get $i i32.const 16 i32.shl i32.const 42 i32.or
      i32.store offset=1548
      local.get $i i32.const 1 i32.add local.tee $i i32.const 64 i32.lt_u br_if $bits
    end)

  (func (export "init")
    (local $i i32) (local $tail i32)
    ;; Nodes 1..576 are (next, key) pairs. Each run of 96 ends at null.
    i32.const 1 local.set $i
    loop $nodes
      local.get $i i32.const 96 i32.rem_u i32.eqz local.set $tail
      local.get $i i32.const 3 i32.shl
      i32.const 0 local.get $i i32.const 1 i32.add local.get $tail select i32.store
      local.get $i i32.const 3 i32.shl
      i32.const 777 local.get $i local.get $tail select i32.store offset=4
      local.get $i i32.const 1 i32.add local.tee $i i32.const 576 i32.le_u br_if $nodes
    end
    ;; Node 577 is outside all six chains. Its link leads past memory.
    i32.const 4616 i32.const 8192 i32.store
    i32.const 4620 i32.const 777 i32.store

    ;; Count down through distinct missing keys. Start A B C A B B C
    ;; so the third root competes with two reused roots at count 193.
    i32.const 199 local.set $i
    loop $requests
      local.get $i
      i32.const 199 local.get $i i32.sub i32.const 6 i32.rem_u
      i32.const 96 i32.mul i32.const 1 i32.add
      i32.const 1000 local.get $i i32.add call $request
      local.get $i i32.const 1 i32.sub local.tee $i br_if $requests
    end
    i32.const 196 i32.const 1   i32.const 1196 call $request
    i32.const 195 i32.const 97  i32.const 1195 call $request
    i32.const 194 i32.const 97  i32.const 1194 call $request
    i32.const 193 i32.const 193 i32.const 1193 call $request)

  ;; Switch from absent keys to six recurring hits with one shared key.
  (func (export "hits")
    (local $i i32)
    i32.const 160 local.set $i
    loop $fill
      local.get $i
      local.get $i i32.const 1 i32.sub i32.const 6 i32.rem_u
      i32.const 96 i32.mul i32.const 1 i32.add
      i32.const 777 call $request
      local.get $i i32.const 1 i32.sub local.tee $i br_if $fill
    end)

  (func (export "run") (param $count i32) (result i32)
    (local $sum i32) (local $cursor i32) (local $key i32) (local $index i32)
    loop $batch
      local.get $count i32.const 1023 i32.and i32.const 3 i32.shl local.tee $index
      i32.load offset=8196 local.set $key
      local.get $index i32.load offset=8192 local.set $cursor
      block $exit
        loop $scan
          local.get $cursor i32.const 3 i32.shl i32.load offset=4
          local.get $key i32.eq br_if $exit
          local.get $cursor i32.const 3 i32.shl i32.load
          local.tee $cursor i32.const 0 i32.ne br_if $scan
        end
      end
      local.get $sum local.get $cursor i32.add local.set $sum
      local.get $count i32.const 1 i32.sub local.tee $count br_if $batch
    end
    local.get $sum))

(invoke "init")
(assert_return (invoke "run" (i32.const 199)) (i32.const 0))

;; A shared key must return the tail of the requested chain.
(invoke "request" (i32.const 6) (i32.const 1)   (i32.const 777))
(invoke "request" (i32.const 5) (i32.const 97)  (i32.const 777))
(invoke "request" (i32.const 4) (i32.const 193) (i32.const 777))
(invoke "request" (i32.const 3) (i32.const 289) (i32.const 777))
(invoke "request" (i32.const 2) (i32.const 385) (i32.const 777))
(invoke "request" (i32.const 1) (i32.const 481) (i32.const 777))
(assert_return (invoke "run" (i32.const 199)) (i32.const 2016))

;; Key 575 occurs in the sixth chain only. A possible hit must still scan.
(invoke "request" (i32.const 2) (i32.const 385) (i32.const 575))
(invoke "request" (i32.const 1) (i32.const 481) (i32.const 575))
(assert_return (invoke "run" (i32.const 199)) (i32.const 1535))

;; A hit before the poisoned link must not publish a proof of absence.
;; The very next request for this unproven root must follow that link.
(invoke "request" (i32.const 2) (i32.const 577) (i32.const 777))
(invoke "request" (i32.const 1) (i32.const 577) (i32.const 777))
(assert_return (invoke "run" (i32.const 199)) (i32.const 2114))
(invoke "request" (i32.const 1) (i32.const 577) (i32.const 1001))
(assert_trap (invoke "run" (i32.const 199)) "out of bounds memory access")

;; Repeated hits on the unproven root must not expose stale evidence
;; when the next query switches back to a previously visited chain.
(invoke "request" (i32.const 3) (i32.const 577) (i32.const 777))
(invoke "request" (i32.const 1) (i32.const 97) (i32.const 190))
(assert_return (invoke "run" (i32.const 199)) (i32.const 1920))

;; Keep the same key across a root switch. Even when the scaled
;; addresses wrap to the same node, the returned logical roots differ.
(invoke "request" (i32.const 2) (i32.const 0x20000241) (i32.const 777))
(invoke "request" (i32.const 1) (i32.const 1) (i32.const 777))
(assert_return (invoke "run" (i32.const 199)) (i32.const 0x20000722))

;; Bits 31 and 17 in the prefix summary must both survive folding,
;; shortcuts and the first-hit renewal on an unregistered root.
(invoke "init")
(invoke "collide")
(invoke "request" (i32.const 6) (i32.const 1) (i32.const 0x100eb))
(invoke "request" (i32.const 5) (i32.const 1) (i32.const 0xffff0610))
(invoke "request" (i32.const 4) (i32.const 577) (i32.const 777))
(invoke "request" (i32.const 3) (i32.const 577) (i32.const 777))
(invoke "request" (i32.const 2) (i32.const 97) (i32.const 0x11019c))
(invoke "request" (i32.const 1) (i32.const 1) (i32.const 0xffff0610))
(assert_return (invoke "run" (i32.const 199)) (i32.const 1535))

;; The key is in the union but absent from root 1. Reuse the exact
;; miss only for root 1, then reuse the first hit only for root 97.
;; A key change must also retire the saved zero cursor.
(invoke "init")
(invoke "request" (i32.const 7) (i32.const 1) (i32.const 191))
(invoke "request" (i32.const 6) (i32.const 1) (i32.const 191))
(invoke "request" (i32.const 5) (i32.const 97) (i32.const 191))
(invoke "request" (i32.const 4) (i32.const 97) (i32.const 191))
(invoke "request" (i32.const 3) (i32.const 1) (i32.const 191))
(invoke "request" (i32.const 2) (i32.const 1) (i32.const 191))
(invoke "request" (i32.const 1) (i32.const 1) (i32.const 777))
(assert_return (invoke "run" (i32.const 199)) (i32.const 478))

;; Saturation must not prevent later roots from adding their full keys.
;; First and last prefix classes still hit. A different root does not
;; inherit that hit, and the same chain still requires its late trap.
(invoke "init")
(invoke "saturate")
(invoke "request" (i32.const 6) (i32.const 193) (i32.const 0x1f002a))
(invoke "request" (i32.const 5) (i32.const 193) (i32.const 42))
(invoke "request" (i32.const 4) (i32.const 1) (i32.const 42))
(invoke "request" (i32.const 3) (i32.const 481) (i32.const 575))
(invoke "request" (i32.const 2) (i32.const 193) (i32.const 575))
(invoke "request" (i32.const 1) (i32.const 577) (i32.const 777))
(assert_return (invoke "run" (i32.const 199)) (i32.const 1611))
(invoke "request" (i32.const 1) (i32.const 577) (i32.const 575))
(assert_trap (invoke "run" (i32.const 199)) "out of bounds memory access")

(invoke "init")
(invoke "saturate")
(invoke "request" (i32.const 3) (i32.const 193) (i32.const 0x20002a))
(invoke "request" (i32.const 2) (i32.const 193) (i32.const 0x3f002a))
(invoke "request" (i32.const 1) (i32.const 193) (i32.const 42))
(assert_return (invoke "run" (i32.const 199)) (i32.const 193))
;; A fresh invocation must recognize the newly present high classes.
(invoke "upper")
(assert_return (invoke "run" (i32.const 199)) (i32.const 674))

;; Expiring membership evidence cannot become a saved cursor. Preserve
;; the current prefix and use the first cursor for each distinct root.
(invoke "init")
(invoke "hits")
(assert_return (invoke "run" (i32.const 199)) (i32.const 53376))
(invoke "request" (i32.const 1) (i32.const 577) (i32.const 777))
(assert_return (invoke "run" (i32.const 199)) (i32.const 53857))
(invoke "request" (i32.const 1) (i32.const 577) (i32.const 575))
(assert_trap (invoke "run" (i32.const 199)) "out of bounds memory access")

;; An unregistered root near guest exit can reuse a completed miss.
;; Changing only the key must still discover the first matching node.
(invoke "init")
(invoke "request" (i32.const 8) (i32.const 482) (i32.const 999))
(invoke "request" (i32.const 7) (i32.const 482) (i32.const 999))
(invoke "request" (i32.const 6) (i32.const 482) (i32.const 482))
(assert_return (invoke "run" (i32.const 199)) (i32.const 482))

;; Key 97 defeats the union because it is present under another root.
;; Two adjacent misses can admit (1, 97). Neither a hit on a different
;; root nor a filtered absence may turn it into an answer for (97, 97).
(invoke "init")
(invoke "request" (i32.const 10) (i32.const 1)  (i32.const 97))
(invoke "request" (i32.const 9)  (i32.const 1)  (i32.const 97))
(invoke "request" (i32.const 8)  (i32.const 97) (i32.const 97))
(invoke "request" (i32.const 7)  (i32.const 1)  (i32.const 97))
(invoke "request" (i32.const 6)  (i32.const 1)  (i32.const 0x10000))
(invoke "request" (i32.const 5)  (i32.const 1)  (i32.const 97))
(invoke "request" (i32.const 4)  (i32.const 1)  (i32.const 95))
(invoke "request" (i32.const 3)  (i32.const 1)  (i32.const 95))
(invoke "request" (i32.const 2)  (i32.const 1)  (i32.const 97))
(invoke "request" (i32.const 1)  (i32.const 97) (i32.const 97))
(assert_return (invoke "run" (i32.const 199)) (i32.const 384))
;; Same physical node with a different logical cursor must return
;; the full index. A late trapping link must still be followed.
(invoke "request" (i32.const 1) (i32.const 0x80000061) (i32.const 97))
(assert_return (invoke "run" (i32.const 199)) (i32.const 0x80000180))
(invoke "request" (i32.const 1) (i32.const 577) (i32.const 97))
(assert_trap (invoke "run" (i32.const 199)) "out of bounds memory access")

;; Trial a miss without adjacent reuse. Hit the same key on another
;; root, protect the trial, spend two credits and switch the working set.
(invoke "init")
(invoke "request" (i32.const 12) (i32.const 1)  (i32.const 97))
(invoke "request" (i32.const 11) (i32.const 97) (i32.const 97))
(invoke "request" (i32.const 10) (i32.const 1)  (i32.const 97))
(invoke "request" (i32.const 9)  (i32.const 97) (i32.const 1))
(invoke "request" (i32.const 8)  (i32.const 1)  (i32.const 98))
(invoke "request" (i32.const 7)  (i32.const 1)  (i32.const 99))
(invoke "request" (i32.const 6)  (i32.const 97) (i32.const 99))
(invoke "request" (i32.const 5)  (i32.const 1)  (i32.const 99))
(invoke "request" (i32.const 4)  (i32.const 1)  (i32.const 1))
(invoke "request" (i32.const 3)  (i32.const 97) (i32.const 1))
(invoke "request" (i32.const 2)  (i32.const 1)  (i32.const 97))
(invoke "request" (i32.const 1)  (i32.const 97) (i32.const 97))
(assert_return (invoke "run" (i32.const 199)) (i32.const 294))
(invoke "request" (i32.const 1) (i32.const 577) (i32.const 97))
(assert_trap (invoke "run" (i32.const 199)) "out of bounds memory access")

;; Promote two misses then test both halves of the folded projection.
;; Neither a trial nor a hot pair can exclude a hit in another root.
(invoke "init")
(invoke "fold")
(invoke "request" (i32.const 10) (i32.const 1) (i32.const 1262))
(invoke "request" (i32.const 9) (i32.const 1) (i32.const 1262))
(invoke "request" (i32.const 8) (i32.const 97) (i32.const 652))
(invoke "request" (i32.const 7) (i32.const 97) (i32.const 652))
(invoke "request" (i32.const 6) (i32.const 1) (i32.const 1262))
(invoke "request" (i32.const 5) (i32.const 97) (i32.const 652))
(invoke "request" (i32.const 4) (i32.const 97) (i32.const 1262))
(invoke "request" (i32.const 3) (i32.const 1) (i32.const 652))
(invoke "request" (i32.const 2) (i32.const 1) (i32.const 317))
(invoke "request" (i32.const 1) (i32.const 97) (i32.const 987))
(assert_return (invoke "run" (i32.const 199)) (i32.const 546))
(invoke "request" (i32.const 1) (i32.const 577) (i32.const 652))
(assert_trap (invoke "run" (i32.const 199)) "out of bounds memory access")
