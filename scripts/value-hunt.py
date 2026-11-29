#!/usr/bin/env python3
"""Hunt values lessence does not recognise, in examples/originals.

Position statistics on top of lessence's own replacements: each log is read
through lessence --threshold 100 (replacements only, identical lines grouped),
and lines that differ at exactly one word position are compared. A value
lessence does not recognise shows up as such a position holding
  many     more than 6 different words,
  digits   words that differ only in their digits, or
  partial  a placeholder for some lines and the bare word for others
           (a recogniser that misses some values of its own shape),
while lessence's output on the whole log prints those words on separate lines
and --explain does not name an anchor (an identity lessence splits on purpose).
The decision model then confirms the words are values, not different
happenings. Each confirmed position can be written as a failing ##TODO block
of real lines with every value invented by code (--cases FILE).

Run from the repo root after cargo build --release:  scripts/value-hunt.py [N] [--cases FILE] [--json FILE]
Settings as for scripts/fold-hunt.py (~/.config/lessence/fold-hunt.env).
"""
import sys, os, re, json, time, glob, hashlib, collections, concurrent.futures as cf
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hunt_lib import ROOT, MODEL, DECIDER, SEED, groups as lessence_groups, groups_of_lines, invent, judge, key
T0 = time.perf_counter()
BEAD = 'lessence-99ra'
PH = re.compile(r'<[A-Z0-9_]+>')
def shape(w): return re.sub(r'\d+', '0', w)
def plain(w): return not PH.search(w)

def positions(path):
    """One-position sets of a log after lessence's replacements, with lessence's verdict on the whole log."""
    log = os.path.basename(path)
    reps = lessence_groups(path, '--threshold', '100')
    by = collections.defaultdict(list)
    for g in reps:
        w = g['normalized'].split()
        for i in range(len(w)):
            by[(len(w), i, tuple(w[:i]), tuple(w[i + 1:]))].append((w[i], g['count'], g['first']['line']))
    # --explain says, per printed line, whether an anchor (an event identity lessence matches on purpose:
    # a systemd unit, a call site, a PCI address, ...) kept it apart from its nearest neighbour
    printed = [(g['normalized'].split(), (g.get('nearest') or {}).get('anchor_mismatch', False)) for g in lessence_groups(path, '--explain')]
    out = []
    for (n, i, pre, post), v in by.items():
        words = {x[0] for x in v}
        bare = {x for x in words if plain(x)}
        if any(not re.search(r'[A-Za-z0-9]', x) or re.search(r'=$|=""|=\[\]|:;$|""', x) for x in bare): continue   # an empty value may mean "none": not judged here
        if len(words) < 2 or not bare: continue
        if len(bare) < len(words):
            # a recognised shape that some lines show as a placeholder: each bare word reads as that shape's
            # word with the value in place (the text around the placeholder is there, in order)
            shaped = [x for x in words - bare if set(PH.findall(x)) - {'<VARIES>', '<QUOTED_STRING>'}]
            def fits(b, x):
                at = 0
                for piece in PH.split(x):
                    k = b.find(piece, at)
                    if k < 0: return False
                    at = k + len(piece)
                return True
            if not shaped or not all(any(fits(b, x) for x in shaped) for b in bare): continue
            kind = 'partial'
        elif len({shape(x) for x in bare}) == 1 and any(c.isdigit() for x in bare for c in x): kind = 'digits'
        elif len(bare) > 6: kind = 'many'
        else: continue                      # 2 to 6 words: scripts/fold-hunt.py's work
        # lessence's output on the whole log: which of the words stand on a printed line of their own?
        alone, anchored = set(), False
        for t, anchor in printed:
            if len(t) == n and t[i] in words and all(a == b or b == '<VARIES>' for k, (a, b) in enumerate(zip(pre + ('',) + post, t)) if k != i):
                alone.add(t[i]); anchored |= anchor
        if len(alone) < 2 or anchored: continue   # folded, not found as printed, or split on purpose by an anchor
        ex = {}
        for w, c, line in v:
            if w in alone: ex.setdefault(w, line)
        tmpl = ' '.join(pre + ('[*]',) + post)
        out.append(dict(log=log, kind=kind, n=n, pos=i, words=sorted(alone), lines=sum(x[1] for x in v if x[0] in alone),
                        examples=ex, tmpl=tmpl, id=hashlib.sha1(f'{log}|{tmpl}'.encode()).hexdigest()[:10]))
    return len(reps), out

fixture = open(os.path.join(ROOT, 'tests/fixtures/fold_regressions.log'), encoding='utf-8').read()
known = set(re.findall(r'^##FROM .*\bvalue-hunt ([0-9a-f]{10})\b', fixture, re.M))
logs = sorted(glob.glob(os.path.join(ROOT, 'examples/originals/*.log')))
with cf.ThreadPoolExecutor(8) as ex: R = list(ex.map(positions, logs))
found = [p for _, ps in R for p in ps]
fresh, seen, in_tests = [], set(), 0
for p in found:   # the same words in two templates of one log are one finding
    if (p['log'], tuple(p['words'])) in seen: continue
    seen.add((p['log'], tuple(p['words'])))
    if p['id'] in known and '--all' not in sys.argv: in_tests += 1; continue
    fresh.append(p)
T1 = time.perf_counter()

def pair(p):
    ws = sorted(p['examples'], key=lambda w: (not plain(w), w))
    return p['examples'][ws[0]], p['examples'][ws[-1]]
cache, calls = judge({key(p['words'][:12]): pair(p) for p in fresh})
T2 = time.perf_counter()
values, events, unsure = [], [], []
for p in fresh:
    s = cache.get(key(p['words'][:12])) if DECIDER else 0.0
    p['p'] = s
    (values if s is not None and s < 0.3 else events if s is not None and s >= 0.7 else unsure).append(p)
kinds = collections.Counter(p['kind'] for p in values)
print(f"decider: {MODEL if DECIDER else 'none (all counted as values)'}")
print(f"{len(logs)} logs, {sum(n for n, _ in R)} lines after replacements, {len(seen)} positions printed as separate lines, {in_tests} already in tests")
print(f"judged: {len(values)} values (unrecognised: {dict(kinds)}), {len(events)} different happenings, {len(unsure)} unsure; {calls} decider calls")
print(f"time: lessence + statistics {T1-T0:.1f}s, decider {T2-T1:.1f}s, total {T2-T0:.1f}s")

def case(p):
    """A ##TODO block of the real lines, values invented by code, that fails on today's build; or None."""
    per = 8 if p['kind'] == 'many' else 4
    ws = sorted(p['examples'], key=lambda w: (not plain(w), w))[:per]
    lines = [p['examples'][w] for w in ws]
    # invent the parts that differ between the words; keep the parts they share (".service", "controller.go")
    seg = lambda w: set(re.findall(r'[A-Za-z][A-Za-z0-9]{2,}', w))
    segs = collections.Counter(s for w in ws for s in seg(w))
    kept = {s for w in ws if not plain(w) for s in seg(w)}     # text around a placeholder is the shape's own
    extra = [s for s, c in segs.items() if c <= len(ws) // 2 and s not in kept] if p['kind'] != 'digits' else []
    inv = invent(lines, extra)
    if not inv or len(inv) != len(lines) or any(l.startswith('#') for l in inv): return None   # a line starting with # reads as a block header
    if len(groups_of_lines(inv)) < 2: return None        # folds already when the lines stand alone: no failing test
    fam = p['log'].removesuffix('.log')
    return (f"##TODO {BEAD} groups=1\n##WHY {p['kind']}: {len(ws)} values of one slot printed as {len(ws)} lines; they are one event\n"
            f"##FROM {fam} shape, value-hunt {p['id']}, real lines, values invented by lessence --anonymize --seed {SEED}\n" + '\n'.join(inv))
if '--cases' in sys.argv:
    blocks = [b for b in (case(p) for p in sorted(values, key=lambda p: (p['log'], p['tmpl']))) if b]
    open(sys.argv[sys.argv.index('--cases') + 1], 'w').write('\n\n'.join(blocks) + '\n')
    print(f"cases written: {len(blocks)}, not failing once invented: {len(values) - len(blocks)}")
if '--json' in sys.argv:
    json.dump(fresh, open(sys.argv[sys.argv.index('--json') + 1], 'w'), indent=1)
top = int(sys.argv[1]) if len(sys.argv) > 1 and sys.argv[1].isdigit() else 15
for p in sorted(values, key=lambda p: -p['lines'])[:top]:
    print(f"  {p['kind']:<8}{p['lines']:>7} lines  {p['log']:<28} {' / '.join(p['words'][:4])[:70]}")
