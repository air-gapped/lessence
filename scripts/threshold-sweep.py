#!/usr/bin/env python3
"""Over-folds and printed lines per similarity threshold, over examples/originals.

Run from the repo root after cargo build --release and scripts/fold-hunt.py
(its decider cache names the word sets that are different happenings):
    scripts/threshold-sweep.py [50,60,70,75,80,83,86,90,95,100]
An over-fold is a printed line whose <VARIES> slot holds two or more words of
one such set. The answer this sweep gives the plan: which threshold, if any,
still matters once slots are gated by how many different words they hold.
"""
import json, glob, subprocess, sys, os, concurrent.futures as cf
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import script_limits  # memory ceiling
cache = json.load(open('target/fold-hunt-cache.json'))
different = [frozenset(k.split('|', 1)[1].split('/')) for k, p in cache.items() if p >= 0.7]
def norm(w): return w.strip('"\'():,[]').lower()
logs = sorted(glob.glob('examples/originals/*.log'))
def run(args):
    path, t = args
    out = subprocess.run(['target/release/lessence', '--format', 'json', '--threshold', str(t), path], capture_output=True, text=True).stdout
    groups = over = 0
    for l in out.splitlines():
        if not l.startswith('{"type":"group"'): continue
        groups += 1
        v = json.loads(l).get('variation', {}).get('VARIES')
        if v and any(len(d & {norm(x) for x in s.get('samples', [])}) >= 2 for d in different for s in [v] + (v.get('slots') or [])):
            over += 1
    return t, groups, over
thresholds = [int(x) for x in (sys.argv[1] if len(sys.argv) > 1 else '50,60,70,75,80,83,86,90,95,100').split(',')]
with cf.ThreadPoolExecutor(12) as ex: rows = list(ex.map(run, [(p, t) for t in thresholds for p in logs]))
print(f"{len(logs)} logs, {len(different)} word sets judged different happenings")
print("threshold  over-folds  lines printed")
for t in thresholds:
    print(f"{t:>9}  {sum(o for tt, g, o in rows if tt == t):>10}  {sum(g for tt, g, o in rows if tt == t):>13}")
