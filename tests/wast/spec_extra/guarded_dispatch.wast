;; A shared cursor advance has both a zero-byte exit and a delimiter exit.
;; The result records the last state, cursor and number of visits.
(module
  (memory 1)
  (data (i32.const 32) "aaa,")
  (data (i32.const 48) "abca")
  (data (i32.const 65533) "aa,")
  (func $scan (export "scan") (param $p i32) (param $state i32) (result i32)
    (local $ch i32) (local $count i32)
    local.get $p i32.load8_u local.set $ch
    block $done
      loop $next
        local.get $ch i32.const 44 i32.eq br_if $done
        block $advance
          local.get $state i32.eqz
          if
            i32.const 2 local.set $state
            br $advance
          end
          local.get $state i32.const 1 i32.eq
          if
            i32.const 3 local.set $state
            br $advance
          end
          local.get $state i32.const 2 i32.eq
          if
            local.get $ch i32.const 97 i32.eq
            if
              i32.const 2 local.set $state
              br $advance
            end
            i32.const 1 local.set $state
            br $advance
          end
          local.get $state i32.const 3 i32.eq
          if
            i32.const 4 local.set $state
            br $advance
          end
          local.get $ch local.set $state
        end
        i32.const 0 local.get $count i32.const 1 i32.add local.tee $count i32.store
        local.get $p i32.const 1 i32.add local.tee $p
        i32.load8_u local.tee $ch i32.eqz br_if $done
        local.get $state i32.const 4 i32.ne br_if $next
      end
    end
    local.get $state i32.const 24 i32.shl
    i32.const 0 i32.load i32.const 16 i32.shl i32.or
    local.get $p i32.or)
  ;; Alternate incoming edges, retaining any mismatch across tier changes.
  (func (export "repeat") (result i32)
    (local $n i32) (local $bad i32)
    i32.const 8192 local.set $n
    loop $again
      local.get $bad
      i32.const 32 local.get $n i32.const 1 i32.and call $scan
      i32.const 0x04020022 i32.const 0x02030023
      local.get $n i32.const 1 i32.and select
      i32.xor i32.or local.set $bad
      local.get $n i32.const 1 i32.sub local.tee $n br_if $again
    end
    local.get $bad)
  (func (export "past_end") (result i32)
    i32.const 65535 i32.const 97 i32.store8
    i32.const 65535 i32.const 0 call $scan))
(assert_return (invoke "scan" (i32.const 32) (i32.const 0)) (i32.const 0x02030023))
(assert_return (invoke "scan" (i32.const 32) (i32.const 1)) (i32.const 0x04020022))
(assert_return (invoke "scan" (i32.const 48) (i32.const 2)) (i32.const 0x04040034))
(assert_return (invoke "scan" (i32.const 48) (i32.const 9)) (i32.const 0x61040034))
(assert_return (invoke "scan" (i32.const 65533) (i32.const 0)) (i32.const 0x0202ffff))
(assert_return (invoke "repeat") (i32.const 0))
(assert_trap (invoke "past_end") "out of bounds memory access")
