#!/usr/bin/env python3
"""Count every one-word slot in the original logs by how many different words it
holds, and have the decision model judge whether those words are different
events or names/values. The evidence behind the slot cutoff in
docs/decisions/lessence-c1p4.md.

  scripts/slot-census.py BIN OUT.json

BIN should fold every slot into <VARIES> (a build from before lessence-c1p4), so
that slots of every size are visible. A slot is judged by the median of its
pairs (its word in the first line against each other sample word): 0.7 or more
is events, 0.3 or less is values, between is unsure. All-number slots are
values without asking. Slots over 20 words are not asked.
"""
import sys, os, re, json, glob, statistics, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import hunt_lib  # memory ceiling via script_limits
hunt_lib.BIN = sys.argv[1]
from hunt_lib import groups, judge, key, norm

rows = []
for f in sorted(glob.glob('examples/originals/*.log')):
    for g in groups(f):
        v = (g.get('variation') or {}).get('VARIES')
        if not v or g['normalized'].count('<VARIES>') != 1: continue
        rows.append(dict(log=os.path.basename(f), n=v['distinct_count'], count=g['count'], template=g['normalized'],
                         first=g['first']['line'], samples=v.get('samples', [])))
pairs = {}
for r in rows:
    ws = r['samples']; r['keys'] = []
    r['numeric'] = bool(ws) and all(re.fullmatch(r'[\d.:]+[a-zA-Z/%]*', norm(w) or 'x') for w in ws)
    base = next((w for w in ws if w and '<' not in w and w in r['first']), None)
    if r['numeric'] or not base or r['n'] > 20: continue
    for w in ws:
        if w == base or '<' in w: continue
        k = key([norm(base), norm(w)]); r['keys'].append(k)
        pairs.setdefault(k, (r['first'], r['first'].replace(base, w, 1)))
cache, calls = judge(pairs)
for r in rows:
    ps = [p for p in (cache.get(k) for k in r['keys']) if p is not None]
    if r['n'] > 20: r['v'] = 'over 20'
    elif r['numeric']: r['v'] = 'values'
    elif not ps: r['v'] = 'not judged'
    else:
        m = statistics.median(ps); r['median'] = m
        r['v'] = 'events' if m >= 0.7 else 'values' if m <= 0.3 else 'unsure'
json.dump(rows, open(sys.argv[2], 'w'))
t = collections.defaultdict(collections.Counter)
for r in rows: t[min(r['n'], 21)][r['v']] += 1
print(f'{len(rows)} slots, {calls} new model calls')
print('words  slots  events  values  unsure  not-judged')
for n in sorted(t):
    c = t[n]; print(f"{'21+' if n == 21 else n:>5} {sum(c.values()):>6} {c['events']:>7} {c['values']:>7} {c['unsure']:>7} {c['not judged'] + c['over 20']:>11}")
for cut in (4, 6, 10):
    ev = sum(1 for r in rows if r['v'] == 'events' and r['n'] > cut)
    va = [r for r in rows if r['v'] == 'values' and r['n'] <= cut]
    print(f'cutoff {cut}: {ev} event slots fold, {len(va)} value slots split, {sum(r["n"] - 1 for r in va)} extra lines')
