;; WebAssembly 2.0 bulk-memory + saturating float-to-int workload
;; Exercises memory.init, data.drop, memory.fill, memory.copy (non-overlapping
;; and overlapping forward/backward), and i32/i64.trunc_sat_f64_s/u.
(module
  (memory (export "memory") 1)
  (data $seed "\29\72\bb\04\4d\96\df\28\71\ba\03\4c\95\de\27\70\b9\02\4b\94\dd\26\6f\b8\01\4a\93\dc\25\6e\b7\00\49\92\db\24\6d\b6\ff\48\91\da\23\6c\b5\fe\47\90\d9\22\6b\b4\fd\46\8f\d8\21\6a\b3\fc\45\8e\d7\20\69\b2\fb\44\8d\d6\1f\68\b1\fa\43\8c\d5\1e\67\b0\f9\42\8b\d4\1d\66\af\f8\41\8a\d3\1c\65\ae\f7\40\89\d2\1b\64\ad\f6\3f\88\d1\1a\63\ac\f5\3e\87\d0\19\62\ab\f4\3d\86\cf\18\61\aa\f3\3c\85\ce\17\60\a9\f2\3b\84\cd\16\5f\a8\f1\3a\83\cc\15\5e\a7\f0\39\82\cb\14\5d\a6\ef\38\81\ca\13\5c\a5\ee\37\80\c9\12\5b\a4\ed\36\7f\c8\11\5a\a3\ec\35\7e\c7\10\59\a2\eb\34\7d\c6\0f\58\a1\ea\33\7c\c5\0e\57\a0\e9\32\7b\c4\0d\56\9f\e8\31\7a\c3\0c\55\9e\e7\30\79\c2\0b\54\9d\e6\2f\78\c1\0a\53\9c\e5\2e\77\c0\09\52\9b\e4\2d\76\bf\08\51\9a\e3\2c\75\be\07\50\99\e2\2b\74\bd\06\4f\98\e1\2a\73\bc\05\4e\97\e0\29\72\bb\04\4d\96\df\28\71\ba\03\4c\95\de\27\70\b9\02\4b\94\dd\26\6f\b8\01\4a\93\dc\25\6e\b7\00\49\92\db\24\6d\b6\ff\48\91\da\23\6c\b5\fe\47\90\d9\22\6b\b4\fd\46\8f\d8\21\6a\b3\fc\45\8e\d7\20\69\b2\fb\44\8d\d6\1f\68\b1\fa\43\8c\d5\1e\67\b0\f9\42\8b\d4\1d\66\af\f8\41\8a\d3\1c\65\ae\f7\40\89\d2\1b\64\ad\f6\3f\88\d1\1a\63\ac\f5\3e\87\d0\19\62\ab\f4\3d\86\cf\18\61\aa\f3\3c\85\ce\17\60\a9\f2\3b\84\cd\16\5f\a8\f1\3a\83\cc\15\5e\a7\f0\39\82\cb\14\5d\a6\ef\38\81\ca\13\5c\a5\ee\37\80\c9\12\5b\a4\ed\36\7f\c8\11\5a\a3\ec\35\7e\c7\10\59\a2\eb\34\7d\c6\0f\58\a1\ea\33\7c\c5\0e\57\a0\e9\32\7b\c4\0d\56\9f\e8\31\7a\c3\0c\55\9e\e7\30\79\c2\0b\54\9d\e6\2f\78\c1\0a\53\9c\e5\2e\77\c0\09\52\9b\e4\2d\76\bf\08\51\9a\e3\2c\75\be\07\50\99\e2\2b\74\bd\06\4f\98\e1\2a\73\bc\05\4e\97\e0\29\72\bb\04\4d\96\df\28\71\ba\03\4c\95\de\27\70\b9\02\4b\94\dd\26\6f\b8\01\4a\93\dc\25\6e\b7\00\49\92\db\24\6d\b6\ff\48\91\da\23\6c\b5\fe\47\90\d9\22\6b\b4\fd\46\8f\d8\21\6a\b3\fc\45\8e\d7\20\69\b2\fb\44\8d\d6\1f\68\b1\fa\43\8c\d5\1e\67\b0\f9\42\8b\d4\1d\66\af\f8\41\8a\d3\1c\65\ae\f7\40\89\d2\1b\64\ad\f6\3f\88\d1\1a\63\ac\f5\3e\87\d0\19\62\ab\f4\3d\86\cf\18\61\aa\f3\3c\85\ce\17\60\a9\f2\3b\84\cd\16\5f\a8\f1\3a\83\cc\15\5e\a7\f0\39\82\cb\14\5d\a6\ef\38\81\ca\13\5c\a5\ee\37\80\c9\12\5b\a4\ed\36\7f\c8\11\5a\a3\ec\35\7e\c7\10\59\a2\eb\34\7d\c6\0f\58\a1\ea\33\7c\c5\0e\57\a0\e9\32\7b\c4\0d\56\9f\e8\31\7a\c3\0c\55\9e\e7\30\79\c2\0b\54\9d\e6\2f\78\c1\0a\53\9c\e5\2e\77\c0\09\52\9b\e4\2d\76\bf\08\51\9a\e3\2c\75\be\07\50\99\e2\2b\74\bd\06\4f\98\e1\2a\73\bc\05\4e\97\e0\29\72\bb\04\4d\96\df\28\71\ba\03\4c\95\de\27\70\b9\02\4b\94\dd\26\6f\b8\01\4a\93\dc\25\6e\b7\00\49\92\db\24\6d\b6\ff\48\91\da\23\6c\b5\fe\47\90\d9\22\6b\b4\fd\46\8f\d8\21\6a\b3\fc\45\8e\d7\20\69\b2\fb\44\8d\d6\1f\68\b1\fa\43\8c\d5\1e\67\b0\f9\42\8b\d4\1d\66\af\f8\41\8a\d3\1c\65\ae\f7\40\89\d2\1b\64\ad\f6\3f\88\d1\1a\63\ac\f5\3e\87\d0\19\62\ab\f4\3d\86\cf\18\61\aa\f3\3c\85\ce\17\60\a9\f2\3b\84\cd\16\5f\a8\f1\3a\83\cc\15\5e\a7\f0\39\82\cb\14\5d\a6\ef\38\81\ca\13\5c\a5\ee\37\80\c9\12\5b\a4\ed\36\7f\c8\11\5a\a3\ec\35\7e\c7\10\59\a2\eb\34\7d\c6\0f\58\a1\ea\33\7c\c5\0e\57\a0\e9\32\7b\c4\0d\56\9f\e8\31\7a\c3\0c\55\9e\e7\30\79\c2\0b\54\9d\e6\2f\78\c1\0a\53\9c\e5\2e\77\c0\09\52\9b\e4\2d\76\bf\08\51\9a\e3\2c\75\be\07\50\99\e2\2b\74\bd\06\4f\98\e1\2a\73\bc\05\4e\97\e0")
  (data $f64s "\00\00\00\00\00\00\00\00\00\00\00\00\00\00\00\80\00\00\00\00\00\40\45\40\00\00\00\00\00\40\45\c0\00\00\c0\ff\ff\ff\df\41\00\00\00\00\00\00\e0\41\00\00\00\00\00\00\e0\c1\00\00\20\00\00\00\e0\c1\00\00\e0\ff\ff\ff\ef\41\00\00\00\00\00\00\f0\41\00\00\00\00\00\00\e0\43\00\00\00\00\00\00\e0\c3\00\00\00\00\00\00\f0\43\ea\8c\a0\39\59\3e\29\46\00\00\00\00\00\00\f0\7f\00\00\00\00\00\00\f8\7f")

  (func (export "run") (param $iters i32) (result i64)
    (local $it i32) (local $idx i32) (local $off i32) (local $fill i32)
    (local $fv f64) (local $v32s i32) (local $v32u i32) (local $v64s i64) (local $v64u i64)
    (local $sat_acc i64) (local $b_idx i32) (local $h i64) (local $i i32)

    ;; Load passive f64 table once and drop it (re-entrancy guarded at 3072).
    (if (i32.eqz (i32.load (i32.const 3072)))
      (then
        (memory.init $f64s (i32.const 2048) (i32.const 0) (i32.const 128))
        (data.drop $f64s)
        (i32.store (i32.const 3072) (i32.const 1))))

    ;; Clear destination region so iters=0 is deterministic.
    (memory.fill (i32.const 1024) (i32.const 0) (i32.const 1024))
    (local.set $sat_acc (i64.const 0))

    (if (i32.gt_s (local.get $iters) (i32.const 0))
      (then
        (local.set $it (i32.const 0))
        (loop $iter
          ;; 1. memory.init src <- passive $seed (1024 bytes)
          (memory.init $seed (i32.const 0) (i32.const 0) (i32.const 1024))
          ;; 2. memory.fill dst with iteration-dependent pattern
          (local.set $fill (i32.and (i32.add (i32.mul (local.get $it) (i32.const 17)) (i32.const 90)) (i32.const 255)))
          (memory.fill (i32.const 1024) (local.get $fill) (i32.const 1024))
          ;; 3. memory.copy non-overlapping: dst[0..512] <- src[(it&3)*64 .. +512]
          (local.set $off (i32.shl (i32.and (local.get $it) (i32.const 3)) (i32.const 6)))
          (memory.copy (i32.const 1024) (local.get $off) (i32.const 512))
          ;; 4. memory.copy overlapping forward (dst > src): dst[19..531] <- dst[0..512]
          (memory.copy (i32.const 1043) (i32.const 1024) (i32.const 512))
          ;; 5. memory.copy overlapping backward (dst < src): dst[64..576] <- dst[77..589]
          (memory.copy (i32.const 1088) (i32.const 1101) (i32.const 512))
          ;; 6. memory.fill tail slice dst[896..1024]
          (memory.fill (i32.const 1920) (i32.xor (local.get $fill) (i32.const 165)) (i32.const 128))

          ;; 7. saturating float-to-int conversions over all 16 IEEE-754 f64 values
          (local.set $idx (i32.const 0))
          (loop $sat_loop
            (local.set $fv (f64.load (i32.add (i32.const 2048) (i32.shl (local.get $idx) (i32.const 3)))))
            (local.set $v32s (i32.trunc_sat_f64_s (local.get $fv)))
            (local.set $v32u (i32.trunc_sat_f64_u (local.get $fv)))
            (local.set $v64s (i64.trunc_sat_f64_s (local.get $fv)))
            (local.set $v64u (i64.trunc_sat_f64_u (local.get $fv)))
            (local.set $sat_acc
              (i64.add
                (i64.add (i64.add (local.get $sat_acc) (local.get $v64s)) (local.get $v64u))
                (i64.add
                  (i64.extend_i32_u (i32.xor (local.get $v32s) (local.get $v32u)))
                  (i64.extend_i32_u (local.get $idx)))))
            (local.set $b_idx (i32.add (i32.const 1024) (i32.and (i32.add (local.get $it) (local.get $idx)) (i32.const 63))))
            (i32.store8
              (local.get $b_idx)
              (i32.xor
                (i32.load8_u (local.get $b_idx))
                (i32.wrap_i64
                  (i64.shr_u
                    (local.get $sat_acc)
                    (i64.extend_i32_u (i32.shl (i32.and (local.get $idx) (i32.const 7)) (i32.const 3)))))))
            (local.set $idx (i32.add (local.get $idx) (i32.const 1)))
            (br_if $sat_loop (i32.lt_u (local.get $idx) (i32.const 16))))

          (local.set $it (i32.add (local.get $it) (i32.const 1)))
          (br_if $iter (i32.lt_s (local.get $it) (local.get $iters))))))

    (local.set $h (i64.const -3750763034362895579))
    (local.set $i (i32.const 1024))
    (loop $hash
      (local.set $h (i64.mul (i64.xor (local.get $h) (i64.load (local.get $i))) (i64.const 1099511628211)))
      (local.set $i (i32.add (local.get $i) (i32.const 8)))
      (br_if $hash (i32.lt_u (local.get $i) (i32.const 2048))))
    (i64.xor (local.get $h) (local.get $sat_acc)))
)
