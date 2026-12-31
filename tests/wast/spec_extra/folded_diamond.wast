;; An implied comparison can remove the inner edge. Both remaining
;; arms operate on the compared locals, including when the result
;; overwrites one of the inputs.
(module
  (func (export "signed") (param $x i64) (param $y i64) (result i64)
    local.get $x local.get $y i64.lt_s
    if
      local.get $y local.get $x i64.le_s
      if
        unreachable
      end
      local.get $x local.get $y i64.xor local.set $x
    else
      local.get $x local.get $y i64.sub local.set $x
    end
    local.get $x)

  ;; Computing both sides would trap on a zero divisor.
  (func (export "division") (param $x i32) (param $y i32) (result i32)
    (local $result i32)
    local.get $x local.get $y i32.lt_u
    if
      local.get $x local.get $y i32.ne
      if
        local.get $x local.get $y i32.div_u local.set $result
      end
    else
      local.get $x local.get $y i32.add local.set $result
    end
    local.get $result))

(assert_return (invoke "signed" (i64.const -1) (i64.const 7)) (i64.const -8))
(assert_return (invoke "signed" (i64.const 7) (i64.const -1)) (i64.const 8))
(assert_return (invoke "signed" (i64.const 7) (i64.const 7)) (i64.const 0))
(assert_return (invoke "signed" (i64.const 0x7fffffffffffffff)
                                (i64.const -1)) (i64.const 0x8000000000000000))
(assert_return (invoke "division" (i32.const 42) (i32.const 0)) (i32.const 42))
(assert_return (invoke "division" (i32.const 1) (i32.const 2)) (i32.const 0))
