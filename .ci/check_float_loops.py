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
