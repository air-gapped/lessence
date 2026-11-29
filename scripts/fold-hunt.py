#!/usr/bin/env python3
"""Hunt over-folds in examples/originals: a word position that holds 2 to 6
different words across a log, where lessence prints the lines as one.

Run from the repo root after cargo build --release:  scripts/fold-hunt.py [N]
- Shapes a block in tests/fixtures/fold_regressions.log already covers are
  skipped, so the test file is the record of what is known.
- Each log is run through target/release/lessence once; a candidate counts
  only when one printed line's slot holds two or more of its words.
- A decision model judges whether the differing words name different
  happenings. Its answers are cached in target/fold-hunt-cache.json.
  Settings live outside the repo in ~/.config/lessence/fold-hunt.env:
    OPENROUTER_API_KEY=...   Jev on OpenRouter; lines are scrubbed first
    FOLD_HUNT_DECIDER=url    a System One endpoint that needs no key
  With neither, candidates are listed unjudged.
"""
import multiprocessing, sys, re, json, time, collections, os, glob, concurrent.futures as cf
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hunt_lib import ROOT, MODEL, DECIDER, SEED, scrub, norm, groups as lessence_groups, groups_of_lines, slot_samples, invent, judge, key
T0 = time.perf_counter()
TS = re.compile(r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}([.,]\d+)?(Z|[+-]\d{2}:?\d{2})?|\b[A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}:\d{2}(\.\d+)?|\[[A-Z][a-z]{2} [A-Z][a-z]{2} \d{2} \d{2}:\d{2}:\d{2} \d{4}\]|\b\d{1,2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2}(\.\d+)?|\b[IWEF]\d{4} \d{2}:\d{2}:\d{2}\.\d+')
HEX = re.compile(r'^(0x)?[0-9a-fA-F]*\d[0-9a-fA-F]*$')
WORDS = re.compile(r"[A-Za-z_'\"()\[\]:.,/-]+")
def is_value(vals):
    if any(re.search(r'\d', v) for v in vals) and len({re.sub(r'\d+', '0', v) for v in vals}) == 1: return True
    return all(v.isdigit() or HEX.match(v) for v in vals)

def splits(lines):
    cnt = collections.Counter(TS.sub('<TIMESTAMP>', l.rstrip('\r\n')) for l in lines)
    by_len = collections.defaultdict(list)
    for l, c in cnt.items(): by_len[len(l.split())].append((l.split(), c))
    out = []
    def walk(members):
        n = len(members[0][0])
        card = [collections.Counter() for _ in range(n)]
        for w, c in members:
            for i, x in enumerate(w): card[i][x] += c
        few = [i for i in range(n) if 1 < len(card[i]) <= 6 and not is_value(card[i])]
        if not few: return
        i = min(few, key=lambda i: len(card[i]))
        parts = collections.defaultdict(list)
        for w, c in members: parts[w[i]].append((w, c))
        if all(WORDS.fullmatch(v) for v in card[i]):
            out.append((frozenset(norm(v) for v in card[i]), [' '.join(p[0][0]) for p in parts.values()]))
        for p in parts.values(): walk(p)
    for members in by_len.values(): walk(members)
    return out

fixture = open(os.path.join(ROOT, 'tests/fixtures/fold_regressions.log'), encoding='utf-8').read()
known = set()
for block in re.split(r'\n(?=##(?:CASE|TODO) )', fixture):
    body = [l for l in block.splitlines() if l and not l.startswith('##')]
    if len(body) >= 2:
        for words, _ in splits(body): known.add(words)

logs = sorted(glob.glob(os.path.join(ROOT, 'examples/originals/*.log')))
def scan(path):
    with open(path, encoding='utf-8', errors='replace') as f: return [(os.path.basename(path), w, ex) for w, ex in splits(f.readlines())]
with cf.ProcessPoolExecutor(8, mp_context=multiprocessing.get_context('fork')) as ex: cands = [c for r in ex.map(scan, logs) for c in r]
T1 = time.perf_counter()

# What lessence really prints for the whole original log: a group whose slot
# samples hold two or more of the words shows those happenings as one line.
# (A synthetic probe of the lines alone is not enough: whether lines fold
# depends on the rest of the log.)
def slot_words(path):
    return os.path.basename(path), [w for g in lessence_groups(path) for w in slot_samples(g)]
with cf.ThreadPoolExecutor(8) as ex: folded_sets = dict(ex.map(slot_words, logs))
def folded(c): return any(len(c[1] & s) >= 2 for s in folded_sets[c[0]])
if '--audit' in sys.argv:
    # every ##TODO shape: does lessence still fold those words in a real log?
    for block in re.split(r'\n(?=##TODO )', fixture)[1:]:
        head = block.splitlines()[0]; why = next((l[6:] for l in block.splitlines() if l.startswith('##WHY')), '')
        body = [l for l in block.splitlines() if l and not l.startswith('##')]
        shapes = [w for w, _ in splits(body)] if len(body) >= 2 else []
        real = any(len(w & s) >= 2 for w in shapes for sets in folded_sets.values() for s in sets)
        print(('REAL  ' if real else 'NONE  ') + why[:90])
    sys.exit()
skip = set() if '--all' in sys.argv else known
fresh = [c for c in cands if c[1] not in skip]
still = [c for c in fresh if folded(c)]
T2 = time.perf_counter()

if '--dry' in sys.argv:
    for c in still[:10]: print('SENT:', scrub(c[2][0])[:170])
    sys.exit()
cache, calls = judge({key(c[1]): (c[2][0], c[2][1]) for c in still})
T3 = time.perf_counter()

new = {}
for c in still:
    p = cache.get(key(c[1])) if DECIDER else 1.0
    if p is not None and p >= 0.7: new.setdefault(key(c[1]), (p, c))
print(f"decider: {MODEL if DECIDER else 'none (candidates unjudged)'}")
print(f"{len(logs)} logs, {len(cands)} positions, {len(known)} shapes already in tests, {len(still)} still folded, {calls} decider calls, {len(new)} NEW over-folds")
print(f"time: scan {T1-T0:.1f}s, lessence {T2-T1:.1f}s, decider {T3-T2:.1f}s, total {T3-T0:.1f}s")
def member_lines(c, per_word=2):
    """Real lines of the printed group that holds the words, a few per word, in log order."""
    template = next((g['normalized'] for g in lessence_groups(os.path.join(ROOT, 'examples/originals', c[0]))
                     if any(len(c[1] & s) >= 2 for s in slot_samples(g))), None)
    pieces = [p.strip() for p in re.split(r'<[A-Z0-9_]+>', template) if len(p.strip()) >= 3] if template else []
    got = collections.defaultdict(list); picked = []
    with open(os.path.join(ROOT, 'examples/originals', c[0]), encoding='utf-8', errors='replace') as f:
        for line in f:
            line = line.rstrip('\r\n')
            toks = {norm(t) for t in line.split()}
            hit = [w for w in c[1] if w in toks]
            if not hit or len(got[hit[0]]) >= per_word: continue
            pos = 0; ok = True
            for p in pieces:
                k = line.find(p, pos)
                if k < 0: ok = False; break
                pos = k + len(p)
            if ok: got[hit[0]].append(line); picked.append(line)
    if len(got) < 2:   # folds only when the lines stand alone: use the hunt's own real lines
        picked = [e.replace('<TIMESTAMP>', '2026-01-02T03:04:05Z') for e in c[2] for _ in range(2)]
    return picked, template is not None and len(got) >= 2
def folded_groups(lines, words):
    """(groups lessence prints, most of the words one printed line holds)."""
    gs = groups_of_lines(lines)
    return len(gs), max([0] + [len(words & s) for g in gs for s in slot_samples(g)])
if '--cases' in sys.argv:
    blocks, dropped = [], []
    for p, c in sorted(new.values(), key=lambda pc: (pc[1][0], sorted(pc[1][1]))):
        lines, in_log = member_lines(c)
        inv = invent(lines)
        groups, most = folded_groups(inv, c[1]) if inv else (0, 0)
        if most < 2: dropped.append(f"{c[0]}: {' / '.join(sorted(c[1]))}"); continue
        # the right count: what lessence prints today, with the folded words each on a line of their own
        expected = groups + most - 1
        fam = c[0].removesuffix('.log')
        blocks.append(f"##TODO lessence-c1p4 groups={expected}\n##WHY {' / '.join(sorted(c[1]))}: {len(c[1])} different happenings printed as one line\n"
                      f"##FROM {fam} shape, {'the real lines of the folded group' if in_log else 'real lines that fold when they stand alone'}, values invented by lessence --anonymize --seed {SEED}\n" + '\n'.join(inv))
    open(sys.argv[sys.argv.index('--cases') + 1], 'w').write('\n\n'.join(blocks) + '\n')
    print(f"cases written: {len(blocks)}, not reproduced after invention: {len(dropped)}")
    for d in dropped: print('  dropped', d)
if '--json' in sys.argv:
    with open(sys.argv[sys.argv.index('--json') + 1], 'w') as f:
        json.dump([{'p': p, 'log': c[0], 'words': sorted(c[1]), 'lines': c[2]} for p, c in new.values()], f, indent=1)
for k, (p, c) in sorted(new.items(), key=lambda kv: -kv[1][0])[:int(sys.argv[1]) if len(sys.argv) > 1 else 15]:
    print(f"  {p:.2f}  {c[0]:<28} {' / '.join(sorted(c[1]))[:70]}")

