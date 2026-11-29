(module
  ;; Keep the relocation targets past the first ten internal function IDs.
  (func)
  (func)
  (func)
  (func)
  (func)
  (func)
  (func)
  (func)
  (func)
  (func)

  (func $double (param i32) (result i32)
    (i32.mul (local.get 0) (i32.const 2)))

  (func $increment (param i32) (result i32)
    (i32.add (local.get 0) (i32.const 1)))

  (func (export "alternating_calls") (param i32) (result i32)
    (call $increment
      (call $double
        (call $increment
          (call $double (local.get 0))))))

  (func $sum (export "sum") (param i32) (result i32)
    (if (result i32) (i32.eqz (local.get 0))
      (then (i32.const 0))
      (else
        (i32.add (local.get 0)
          (call $sum (i32.sub (local.get 0) (i32.const 1)))))))

  (func (export "plain") (result i32) (i32.const 42)))

(assert_return (invoke "alternating_calls" (i32.const 10)) (i32.const 43))
(assert_return (invoke "plain") (i32.const 42))
(assert_return (invoke "sum" (i32.const 6)) (i32.const 21))
(assert_return (invoke "alternating_calls" (i32.const -1)) (i32.const -1))
