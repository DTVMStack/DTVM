(module
  (memory 1)
  (func (export "add32") (param i32) (result i32)
    (i32.reinterpret_f32 (f32.add (f32.reinterpret_i32 (local.get 0)) (f32.const 1))))
  (func (export "sub32") (param i32) (result i32)
    (i32.reinterpret_f32 (f32.sub (f32.reinterpret_i32 (local.get 0)) (f32.const 0))))
  (func (export "min32") (param i32) (result i32)
    (i32.reinterpret_f32 (f32.min (f32.const 0) (f32.reinterpret_i32 (local.get 0)))))
  (func (export "neg32") (param i32) (result i32)
    (i32.reinterpret_f32 (f32.neg (f32.reinterpret_i32 (local.get 0)))))
  (func (export "promote") (param i32) (result i64)
    (i64.reinterpret_f64 (f64.promote_f32 (f32.reinterpret_i32 (local.get 0)))))
  (func (export "demote") (param i64) (result i32)
    (i32.reinterpret_f32 (f32.demote_f64 (f64.reinterpret_i64 (local.get 0)))))
  (func (export "add64") (param i64) (result i64)
    (i64.reinterpret_f64 (f64.add (f64.reinterpret_i64 (local.get 0)) (f64.const 1))))
  (func (export "sqrt64") (param i64) (result i64)
    (i64.reinterpret_f64 (f64.sqrt (f64.reinterpret_i64 (local.get 0)))))
  (func (export "round64") (param i64) (result i64)
    (i64.reinterpret_f64 (f64.nearest (f64.reinterpret_i64 (local.get 0)))))
  (func (export "mul64") (param i64) (result i64)
    (i64.reinterpret_f64 (f64.mul (f64.reinterpret_i64 (local.get 0)) (f64.const 2))))
  (func (export "div32") (param i32) (result i32)
    (i32.reinterpret_f32 (f32.div (f32.reinterpret_i32 (local.get 0)) (f32.const 2))))
  ;; Take both paths in the same loop and observe bits across the backedge.
  (func (export "loop") (param $bits i32) (result i32)
    (local $n i32) (local $x f32)
    (local.set $n (i32.const 8))
    (loop $next
      (local.set $x (f32.add (local.get $x)
        (select (f32.reinterpret_i32 (local.get $bits)) (f32.const 1)
                (i32.eq (local.get $n) (i32.const 4)))))
      (br_if $next (local.tee $n (i32.sub (local.get $n) (i32.const 1)))))
    (i32.reinterpret_f32 (local.get $x)))
  (func (export "store") (param i32) (result i32)
    (i32.store (i32.const 0) (local.get 0))
    (i32.load (local.get 0)))
  (func (export "read") (param i32) (result i32)
    (i32.load (local.get 0)))
  (func (export "quotient") (param i64) (result i64)
    (i64.div_s (local.get 0) (i64.const -1)))
  (func (export "remainder") (param i64) (result i64)
    (i64.rem_s (local.get 0) (i64.const -1)))
  (func (export "rotate") (param i64) (result i64)
    (i64.rotl (local.get 0) (i64.const 65)))
  (func (export "saturate") (param i64) (result i32)
    (i32.trunc_sat_f64_u (f64.reinterpret_i64 (local.get 0))))
  ;; The i32 add wraps, but a memory instruction's static offset must not.
  (func (export "wrap") (param i32) (result i32)
    (i32.load (i32.add (local.get 0) (i32.const 1))))
  (func (export "offset") (param i32) (result i32)
    (i32.load offset=1 (local.get 0)))
  ;; Slot 1 links to logical slot 0x20000002 (physical slot 2).
  ;; Its invalid successor must be followed only on a miss.
  (func (export "lookup") (param $key i32) (result i32)
    (local $n i32) (local $node i32) (local $sum i32)
    (i32.store (i32.const 72) (i32.const 0x20000002))
    (i32.store (i32.const 80) (i32.const 8192))
    (i32.store (i32.const 84) (i32.const 42))
    (local.set $n (i32.const 129))
    loop $outer
      i32.const 1 local.set $node
      block $found
        loop $scan
          local.get $node i32.const 3 i32.shl i32.load offset=68
          local.get $key i32.eq br_if $found
          local.get $node i32.const 3 i32.shl i32.load offset=64
          local.tee $node br_if $scan
        end
      end
      local.get $sum local.get $node i32.add local.set $sum
      local.get $n i32.const 1 i32.sub local.tee $n br_if $outer
    end
    local.get $sum)
  (func (export "div") (param i32) (result i32)
    (i32.div_s (i32.const 42) (local.get 0))))
