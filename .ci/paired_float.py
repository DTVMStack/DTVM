import hashlib, json, random, statistics, subprocess, time
from pathlib import Path

bins = dict(base='base/build/dtvm', official='build/official',
            nozero='previous/build/dtvm', accumulate='build/dtvm')
for name in ['atax','bicg']:
    wasm = Path('benchmarks/paper/benchmarks/polybenchc') / (name + '.wasm')
    assert wasm.read_bytes()[:4] == b'\0asm'
    rows = []
    outputs = set()
    for i in range(81):
        order = list(bins)
        random.Random(774+(i+1)//2).shuffle(order)
        if i%2:
            order.reverse()
        row = {}
        for b in order:
            start = time.perf_counter_ns()
            out = subprocess.check_output([bins[b],str(wasm),'-m','singlepass'],stderr=subprocess.STDOUT)
            row[b] = time.perf_counter_ns()-start
            outputs.add(hashlib.sha256(out).hexdigest())
        print('RAW',name,i,json.dumps(row))
        if i:
            rows.append(row)
    assert len(outputs)==1
    print('SHA256',name,outputs)
    for x,y in [('base','official'),('base','nozero'),('nozero','official'),('base','accumulate'),('official','accumulate')]:
        changes=sorted((row[y]/row[x]-1)*100 for row in rows)
        print('DELTA',name,x,y,statistics.median([row[x] for row in rows])/1e6, statistics.median(changes), changes[30],changes[49])
