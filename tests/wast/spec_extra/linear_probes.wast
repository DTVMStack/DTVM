;; Consecutive requests share a key and start until the last request.
;; The start and the key are independent inputs to each proof.
(module
  (memory 1)
  (func (export "init") (param $last i32) (param $key i32)
    (local $i i32)
    i32.const 65532 i32.const 7 i32.store
    i32.const 128 local.set $i
    loop $requests
      local.get $i i32.const 3 i32.shl i32.const 65408 i32.store offset=2048
      local.get $i i32.const 3 i32.shl i32.const 7 i32.store offset=2052
      local.get $i i32.const 1 i32.sub local.tee $i br_if $requests
    end
    i32.const 2056 local.get $last i32.store
    i32.const 2060 local.get $key i32.store)

  (func (export "array") (param $n i32) (result i32)
    (local $sum i32) (local $pos i32) (local $key i32) (local $i i32)
    loop $batch
      local.get $n i32.const 255 i32.and i32.const 3 i32.shl local.tee $i
      i32.load offset=2052 local.set $key
      local.get $i i32.load offset=2048 local.set $pos
      block $done
        loop $search
          local.get $pos i32.load local.get $key i32.eq br_if $done
          local.get $pos i32.const 4 i32.add local.tee $pos
          i32.const 65540 i32.ne br_if $search
        end
      end
      local.get $sum local.get $pos i32.add local.set $sum
      local.get $n i32.const 1 i32.sub local.tee $n br_if $batch
    end
    local.get $sum))
;; A match at the last word must not demand the next load.
(invoke "init" (i32.const 65408) (i32.const 7))
(assert_return (invoke "array" (i32.const 128)) (i32.const 8388096))
(invoke "init" (i32.const 65408) (i32.const 8))
(assert_trap (invoke "array" (i32.const 128)) "out of bounds memory access")
(invoke "init" (i32.const 65536) (i32.const 7))
(assert_trap (invoke "array" (i32.const 128)) "out of bounds memory access")

;; A probe cluster wraps across zero. Address zero can be a hit, and
;; an empty slot stops a miss. A new call must see changed table data.
(module
  (memory 1)
  (func (export "init") (param $key i32)
    (local $i i32)
    i32.const 0 local.get $key i32.store
    i32.const 960 local.set $i
    loop $fill
      local.get $i i32.const 3 i32.store
      local.get $i i32.const 4 i32.add local.tee $i
      i32.const 1024 i32.ne br_if $fill
    end
    i32.const 128 local.set $i
    loop $requests
      local.get $i i32.const 3 i32.shl i32.const 960 i32.store offset=2048
      local.get $i i32.const 3 i32.shl i32.const 9 i32.store offset=2052
      local.get $i i32.const 1 i32.sub local.tee $i br_if $requests
    end)
  (func (export "shallow")
    (local $n i32)
    ;; First 64 requests hit the first word. The rest cross zero.
    i32.const 128 local.set $n
    loop $fill
      local.get $n i32.const 3 i32.shl i32.const 3 i32.store offset=2052
      local.get $n i32.const 1 i32.sub local.tee $n i32.const 64 i32.gt_u
      br_if $fill
    end)
  (func (export "probe") (param $n i32) (result i32)
    (local $sum i32) (local $pos i32) (local $key i32)
    (local $i i32) (local $value i32)
    loop $batch
      local.get $n i32.const 255 i32.and i32.const 3 i32.shl local.tee $i
      i32.load offset=2052 local.set $key
      local.get $i i32.load offset=2048 local.set $pos
      block $done
        loop $search
          local.get $pos i32.load local.tee $value
          local.get $key i32.eq br_if $done
          local.get $value i32.eqz br_if $done
          local.get $pos i32.const 4 i32.add i32.const 1023 i32.and
          local.tee $pos i32.const 256 i32.ne br_if $search
        end
      end
      local.get $sum local.get $pos i32.add local.set $sum
      local.get $n i32.const 1 i32.sub local.tee $n br_if $batch
    end
    local.get $sum))
(invoke "init" (i32.const 9))
(assert_return (invoke "probe" (i32.const 128)) (i32.const 0))
(invoke "init" (i32.const 10))
(assert_return (invoke "probe" (i32.const 128)) (i32.const 512))
(invoke "shallow")
(assert_return (invoke "probe" (i32.const 128)) (i32.const 61696))
(invoke "init" (i32.const 9))
(invoke "shallow")
(assert_return (invoke "probe" (i32.const 128)) (i32.const 61440))

;; Complete one scan, then vary the start for the last request. The start
;; may be in the observed suffix, past the stop, outside the ring, at a
;; different byte alignment, or at an address that must still trap.
(module
  (memory 1)
  (func (export "init") (param $start i32) (param $key i32)
    (local $i i32)
    loop $fill
      local.get $i i32.const 3 i32.store
      local.get $i i32.const 4 i32.add local.tee $i
      i32.const 1024 i32.ne br_if $fill
    end
    i32.const 64 i32.const 9 i32.store
    ;; This unaligned match leaves the aligned words nonzero and unequal.
    i32.const 834 i32.const 9 i32.store
    i32.const 838 i32.const 3 i32.store16
    i32.const 1024 i32.const 9 i32.store
    i32.const 128 local.set $i
    loop $requests
      local.get $i i32.const 3 i32.shl i32.const 768 i32.store offset=2048
      local.get $i i32.const 3 i32.shl i32.const 9 i32.store offset=2052
      local.get $i i32.const 1 i32.sub local.tee $i br_if $requests
    end
    i32.const 2056 local.get $start i32.store
    i32.const 2060 local.get $key i32.store)
  ;; Fill and evict derived starts, then revisit a start that was evicted.
  (func (export "rotate")
    i32.const 2104 i32.const 832 i32.store
    i32.const 2096 i32.const 864 i32.store
    i32.const 2088 i32.const 896 i32.store
    i32.const 2080 i32.const 928 i32.store
    i32.const 2072 i32.const 864 i32.store
    i32.const 2064 i32.const 832 i32.store)
  ;; The previous scan has a long observed interval. Request starts
  ;; 32, 31, 8 and 7 strides before its terminal, then repeat the last.
  ;; The array exhausts with value 3. The ring wraps to a match at 64.
  (func (export "suffixes") (param $terminal i32)
    i32.const 2088 local.get $terminal i32.const 128 i32.sub i32.const 1023 i32.and i32.store
    i32.const 2080 local.get $terminal i32.const 124 i32.sub i32.const 1023 i32.and i32.store
    i32.const 2072 local.get $terminal i32.const 32 i32.sub i32.store
    i32.const 2064 local.get $terminal i32.const 28 i32.sub i32.store)
  ;; A start outside the ring and a start inside can share a residue.
  ;; They demand different first loads even with identical distances.
  (func (export "outside")
    i32.const 1856 i32.const 7 i32.store
    i32.const 832 i32.const 9 i32.store
    i32.const 2064 i32.const 1856 i32.store)
  (func (export "array") (param $n i32) (result i32)
    (local $sum i32) (local $pos i32) (local $key i32)
    (local $i i32) (local $value i32)
    loop $batch
      local.get $n i32.const 255 i32.and i32.const 3 i32.shl local.tee $i
      i32.load offset=2052 local.set $key
      local.get $i i32.load offset=2048 local.set $pos
      block $done
        loop $search
          local.get $pos i32.load local.tee $value
          local.get $key i32.eq br_if $done
          local.get $pos i32.const 4 i32.add
          local.tee $pos i32.const 1024 i32.ne br_if $search
        end
      end
      local.get $sum local.get $pos i32.add local.get $value i32.add local.set $sum
      local.get $n i32.const 1 i32.sub local.tee $n br_if $batch
    end
    local.get $sum)
  (func (export "probe") (param $n i32) (result i32)
    (local $sum i32) (local $pos i32) (local $key i32)
    (local $i i32) (local $value i32)
    loop $batch
      local.get $n i32.const 255 i32.and i32.const 3 i32.shl local.tee $i
      i32.load offset=2052 local.set $key
      local.get $i i32.load offset=2048 local.set $pos
      block $done
        loop $search
          local.get $pos i32.load local.tee $value
          local.get $key i32.eq br_if $done
          local.get $value i32.eqz br_if $done
          local.get $pos i32.const 4 i32.add i32.const 1023 i32.and
          local.tee $pos i32.const 256 i32.ne br_if $search
        end
      end
      local.get $sum local.get $pos i32.add local.get $value i32.add local.set $sum
      local.get $n i32.const 1 i32.sub local.tee $n br_if $batch
    end
    local.get $sum))
(invoke "init" (i32.const 832) (i32.const 9))
(assert_return (invoke "array" (i32.const 128)) (i32.const 131456))
(assert_return (invoke "probe" (i32.const 128)) (i32.const 9344))
(invoke "init" (i32.const 834) (i32.const 9))
(assert_return (invoke "array" (i32.const 128)) (i32.const 131272))
(assert_return (invoke "probe" (i32.const 128)) (i32.const 10114))
(invoke "init" (i32.const 844) (i32.const 3))
(assert_return (invoke "array" (i32.const 128)) (i32.const 131276))
(assert_return (invoke "probe" (i32.const 128)) (i32.const 10118))
(invoke "init" (i32.const 1024) (i32.const 9))
(assert_return (invoke "array" (i32.const 128)) (i32.const 131462))
(assert_return (invoke "probe" (i32.const 128)) (i32.const 10304))
(invoke "init" (i32.const 1856) (i32.const 9))
(assert_return (invoke "probe" (i32.const 128)) (i32.const 11127))
(invoke "init" (i32.const 65536) (i32.const 9))
(assert_trap (invoke "array" (i32.const 128)) "out of bounds memory access")
(assert_trap (invoke "probe" (i32.const 128)) "out of bounds memory access")
(invoke "init" (i32.const 832) (i32.const 9))
(invoke "outside")
(assert_return (invoke "probe" (i32.const 128)) (i32.const 106880))
(invoke "init" (i32.const 832) (i32.const 9))
(invoke "rotate")
(assert_return (invoke "array" (i32.const 128)) (i32.const 131456))
(assert_return (invoke "probe" (i32.const 128)) (i32.const 9344))
(invoke "init" (i32.const 834) (i32.const 9))
(invoke "rotate")
(assert_return (invoke "array" (i32.const 128)) (i32.const 131272))
(assert_return (invoke "probe" (i32.const 128)) (i32.const 10114))
(invoke "init" (i32.const 65536) (i32.const 9))
(invoke "rotate")
(assert_trap (invoke "array" (i32.const 128)) "out of bounds memory access")
(assert_trap (invoke "probe" (i32.const 128)) "out of bounds memory access")
(invoke "init" (i32.const 996) (i32.const 9))
(invoke "suffixes" (i32.const 1024))
(assert_return (invoke "array" (i32.const 128)) (i32.const 131456))
(invoke "init" (i32.const 36) (i32.const 9))
(invoke "suffixes" (i32.const 64))
(assert_return (invoke "probe" (i32.const 128)) (i32.const 9344))
