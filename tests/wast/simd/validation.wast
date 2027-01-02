(assert_malformed
  (module quote "(memory 1)(func (drop (v128.load offset=-1 (i32.const 0))))")
  "unknown operator")
(assert_invalid
  (module quote "(memory 1)(func (drop (v128.load offset=4294967296 (i32.const 0))))")
  "offset out of range")
(assert_invalid
  (module (memory 1) (func (drop (v128.load (local.get 2)))))
  "unknown local 2")
