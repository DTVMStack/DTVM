import sys
import subprocess as s
from pathlib import Path
for w in (32,64):
 f='f'+str(w);i='i'+str(w)
 for lit in ['-nan:0x123','nan:0x456','-0','inf','-1.25']:
  for mem in (False,True):
   mod='(memory 1)' if mem else ''
   init=f'({f}.store (i32.const 1) ({f}.const {lit}))' if mem else ''
   x=f'({f}.load (local.get $p))' if mem else f'({f}.const {lit})'
   wat=f'''(module {mod} (func (export "run") (param $n i32) (result {i})
   (local $x {f}) (local $p i32)
   {init} (local.set $p (i32.const 1))
   (loop $l (local.set $x ({f}.add (local.get $x) ({f}.mul (local.get $x) {x})))
   (br_if $l (local.tee $n (i32.sub (local.get $n) (i32.const 1)))))
   ({i}.reinterpret_{f} ({f}.neg (local.get $x)))))'''
   Path('build/extra774.wat').write_text(wat)
   s.check_call(['wat2wasm','build/extra774.wat','-o','build/extra774.wasm'])
   results=[s.check_output([b,'build/extra774.wasm','-m','singlepass','-f','run','--args=100']) for b in sys.argv[1:]]
   assert len(set(results))==1,results
   print(w,lit,mem,results[0])

for w in (32, 64):
    for value in ("nan:0x123", "-nan:0x456", "inf", "-0", "0.125"):
        for scale in ("0", "-1", "2"):
            wat = f"""(module (func (export "run") (param $n i32) (result i{w})
                (local $x f{w})
                (local.set $x (f{w}.const {value}))
                (loop $l
                  (local.set $x (f{w}.add
                    (f{w}.mul (local.get $x) (f{w}.const {scale})) (f{w}.const -0)))
                  (br_if $l (local.tee $n (i32.sub (local.get $n) (i32.const 1)))))
                (i{w}.reinterpret_f{w} (f{w}.neg (local.get $x)))))"""
            Path("build/update.wat").write_text(wat)
            s.check_call(["wat2wasm", "build/update.wat", "-o", "build/update.wasm"])
            results = [s.check_output([b, "build/update.wasm", "-m", "singlepass",
                                       "-f", "run", "--args=5"]) for b in sys.argv[1:]]
            assert len(set(results)) == 1, results
            print("update", w, value, scale, results[0])

for w in (32, 64):
    for value in ("nan:0x123", "-nan:0x456", "inf", "-0", "0.125"):
        wat = f"""(module (memory 1) (func (export "run") (param $n i32) (result i{w})
            (local $x f{w}) (local $y f{w})
            (f{w}.store (local.get $n) (f{w}.const {value}))
            (loop
              (local.set $x (f{w}.load (local.get $n)))
              (local.set $y (f{w}.add (local.get $x) (f{w}.const 1)))
              (f{w}.store (local.get $n)
                (f{w}.mul (f{w}.load (local.get $n)) (local.get $y))))
            (i{w}.xor (i{w}.reinterpret_f{w} (local.get $x))
                      (i{w}.reinterpret_f{w} (f{w}.load (local.get $n))))))"""
        Path("build/update.wat").write_text(wat)
        s.check_call(["wat2wasm", "build/update.wat", "-o", "build/update.wasm"])
        results = [s.check_output([b, "build/update.wasm", "-m", "singlepass",
                                   "-f", "run", "--args=5"]) for b in sys.argv[1:]]
        assert len(set(results)) == 1, results
        print("address", w, value, results[0])
import sys
import subprocess as s
from pathlib import Path
n=0
for w in [32,64]:
 fs=[]
 for v in [32,64]:
  for sign in ['u','s']:
   for val in ['0','-0','1','-2.5','0x1p-145','nan:0x123','inf','-inf','0x1p-110']:
    for num in [0,-1]:
     fs.append(f'(func (export "f{len(fs)}") (result i{w}) (i{w}.reinterpret_f{w} (f{w}.div (f{w}.convert_i{v}_{sign} (i{v}.const {num})) (f{w}.const {val}))))')
 Path('build/div5.wat').write_text('(module '+' '.join(fs)+')')
 s.check_call(['wat2wasm','build/div5.wat','-o','build/div5.wasm'])
 for i in range(len(fs)):
  out=[s.check_output([b,'build/div5.wasm','-m','singlepass','-f',f'f{i}']) for b in sys.argv[1:]]
  assert len(set(out))==1,(fs[i],out)
  print(w,i,out[0]); n+=1
print(n)

for w in (32, 64):
    for val in ("nan:0x123", "-nan:0x456", "inf", "-0", "0.125"):
        wat = f"""(module (memory 1)
          (func (export "run") (param $n i32) (result i{w})
            (local $x f{w}) (local $p i32)
            (local.set $p (i32.const 1))
            (f{w}.store (local.get $p) (f{w}.const {val}))
            (loop $l
              (f{w}.store offset=16 (local.get $p)
                (local.tee $x (f{w}.add (local.get $x)
                  (f{w}.mul (f{w}.load (local.get $p))
                            (f{w}.load (local.get $p))))))
              (br_if $l (local.tee $n (i32.sub (local.get $n) (i32.const 1)))))
            (i{w}.reinterpret_f{w} (f{w}.load offset=16 (local.get $p)))))"""
        Path("build/acc.wat").write_text(wat)
        s.check_call(["wat2wasm", "build/acc.wat", "-o", "build/acc.wasm"])
        out = [s.check_output([b, "build/acc.wasm", "-m", "singlepass",
                               "-f", "run", "--args=5"]) for b in sys.argv[1:]]
        assert len(set(out)) == 1, out
        print("acc", w, val, out[0])
