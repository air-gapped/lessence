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
import multiprocessing, sys, re, json, time, collections, subprocess, os, glob, tempfile, urllib.request, concurrent.futures as cf
T0 = time.perf_counter()
ROOT = os.getcwd()
BIN = os.path.join(ROOT, 'target/release/lessence')
CACHE = os.path.join(ROOT, 'target/fold-hunt-cache.json')
KEY_FILE = os.path.expanduser('~/.config/lessence/fold-hunt.env')
def setting(name):
    try:
        for l in open(KEY_FILE):
            if l.startswith(name + '='): return l.split('=', 1)[1].strip().strip('"\'')
    except FileNotFoundError: pass
    return os.environ.get(name, '')
APIKEY = setting('OPENROUTER_API_KEY')
DECIDER, MODEL = (('https://openrouter.ai/api/v1/systemone', 'typesafe/jev-1.14') if APIKEY
                  else (setting('FOLD_HUNT_DECIDER'), 'local'))
# Lines sent off this machine carry no addresses, hosts or private names: those
# become placeholders. The differing words are words, so they survive.
PRIVATE = []
for name in ('.blocklist', '.private-names'):
    try: PRIVATE += [l.strip() for l in open(os.path.join(ROOT, name)) if l.strip() and not l.startswith('#')]
    except FileNotFoundError: pass
SCRUB = [(re.compile(p), r) for p, r in [
    (r'[\w.+-]+@[\w-]+(\.[\w-]+)+', '<EMAIL>'),
    (r'\b([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b', '<MAC>'),
    (r'\b\d{1,3}(\.\d{1,3}){3}(:\d+)?\b', '<IP>'),
    (r'\b[0-9a-fA-F]{0,4}(:[0-9a-fA-F]{0,4}){3,7}\b', '<IP6>'),
    (r'\b[0-9a-fA-F]{8}-[0-9a-fA-F-]{27}\b', '<UUID>'),
    (r'\b[0-9a-fA-F]*\d[0-9a-fA-F]*[a-fA-F][0-9a-fA-F]{6,}\b|\b[0-9a-fA-F]{8,}\b', '<HEX>'),
    (r'\b(?:[A-Za-z0-9-]+\.)+(?:local|lan|internal|svc|cluster|com|net|org|nu|se|io|dev|cloud|home|arpa)\b', '<HOST>'),
]]
def scrub(s):
    for n in PRIVATE: s = re.sub(re.escape(n), '<NAME>', s, flags=re.I)
    for rx, r in SCRUB: s = rx.sub(r, s)
    return s
TS = re.compile(r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}([.,]\d+)?(Z|[+-]\d{2}:?\d{2})?|\b[A-Z][a-z]{2} +\d{1,2} \d{2}:\d{2}:\d{2}(\.\d+)?|\[[A-Z][a-z]{2} [A-Z][a-z]{2} \d{2} \d{2}:\d{2}:\d{2} \d{4}\]|\b\d{1,2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2}(\.\d+)?|\b[IWEF]\d{4} \d{2}:\d{2}:\d{2}\.\d+')
HEX = re.compile(r'^(0x)?[0-9a-fA-F]*\d[0-9a-fA-F]*$')
WORDS = re.compile(r"[A-Za-z_'\"()\[\]:.,/-]+")
def is_value(vals):
    if any(re.search(r'\d', v) for v in vals) and len({re.sub(r'\d+', '0', v) for v in vals}) == 1: return True
    return all(v.isdigit() or HEX.match(v) for v in vals)
def norm(w): return w.strip('"\'():,[]').lower()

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
    out = subprocess.run([BIN, '--format', 'json', path], capture_output=True, text=True).stdout
    sets = []
    for l in out.splitlines():
        if not l.startswith('{"type":"group"'): continue
        v = json.loads(l).get('variation', {}).get('VARIES')
        if not v: continue
        for s in [v] + (v.get('slots') or []):
            sets.append({norm(x) for x in s.get('samples', [])})
    return os.path.basename(path), sets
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
cache = json.load(open(CACHE)) if os.path.exists(CACHE) else {}
key = lambda words: MODEL + '|' + '/'.join(sorted(words))
def ask(c):
    a, b = (scrub(c[2][0]), scrub(c[2][1])) if APIKEY else (c[2][0], c[2][1])
    A, B = a.split(), b.split()
    if len(A) == len(B): d = [(x, y) for x, y in zip(A, B) if x != y]; x, y = ' '.join(p[0] for p in d), ' '.join(p[1] for p in d)
    else: x, y = ' '.join(w for w in A if w not in B), ' '.join(w for w in B if w not in A)
    body = json.dumps({**({'model': MODEL} if APIKEY else {}), 'state': {'line_a': a, 'line_b': b, 'words_only_in_a': x, 'words_only_in_b': y},
        'questions': {'d': {'type': 'noul', 'instructions': 'Do the words that differ name a different happening (a different action, outcome, state or kind of message), rather than different values such as names, numbers, ids, addresses or times?'}}}).encode()
    req = urllib.request.Request(DECIDER, body, {'Content-Type': 'application/json', **({'Authorization': 'Bearer ' + APIKEY} if APIKEY else {})})
    for _ in range(3):
        try: return json.load(urllib.request.urlopen(req, timeout=60))['answers']['d']['noul']
        except Exception: time.sleep(2)
    return None
todo = {key(c[1]): c for c in still if key(c[1]) not in cache} if DECIDER else {}
with cf.ThreadPoolExecutor(6) as ex:
    for k, p in zip(todo, ex.map(ask, todo.values())):
        if p is not None: cache[k] = p
os.makedirs(os.path.dirname(CACHE), exist_ok=True); json.dump(cache, open(CACHE, 'w'))
T3 = time.perf_counter()

new = {}
for c in still:
    p = cache.get(key(c[1])) if DECIDER else 1.0
    if p is not None and p >= 0.7: new.setdefault(key(c[1]), (p, c))
print(f"decider: {MODEL if DECIDER else 'none (candidates unjudged)'}")
print(f"{len(logs)} logs, {len(cands)} positions, {len(known)} shapes already in tests, {len(still)} still folded, {len(todo)} decider calls, {len(new)} NEW over-folds")
print(f"time: scan {T1-T0:.1f}s, lessence {T2-T1:.1f}s, decider {T3-T2:.1f}s, total {T3-T0:.1f}s")
SEED = 20261129
def member_lines(c, per_word=2):
    """Real lines of the printed group that holds the words, a few per word, in log order."""
    out = subprocess.run([BIN, '--format', 'json', os.path.join(ROOT, 'examples/originals', c[0])], capture_output=True, text=True).stdout
    template = None
    for l in out.splitlines():
        if not l.startswith('{"type":"group"'): continue
        g = json.loads(l); v = g.get('variation', {}).get('VARIES')
        if v and any(len(c[1] & {norm(x) for x in s.get('samples', [])}) >= 2 for s in [v] + (v.get('slots') or [])):
            template = g['normalized']; break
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
def invent(lines):
    words = [l.strip() for name in ('.blocklist', '.private-names') if os.path.exists(os.path.join(ROOT, name))
             for l in open(os.path.join(ROOT, name)) if l.strip() and not l.startswith('#')]
    # domain names inside paths and URLs are not always learned as hosts: name their labels as words
    for l in lines:
        for m in re.finditer(r'\b((?:[A-Za-z0-9-]+\.)+(?:com|net|org|io|se|nu|dev|cloud|info|me|co|uk|de))\b', l):
            words += [lab for lab in m.group(1).split('.')[:-1] if len(lab) >= 3 and lab.lower() not in ('www', 'api')]
    with tempfile.NamedTemporaryFile('w', suffix='.log', delete=False) as f: f.write('\n'.join(lines) + '\n')
    with tempfile.NamedTemporaryFile('w', suffix='.txt', delete=False) as v: v.write('\n'.join(words) + '\n')
    r = subprocess.run([BIN, '--anonymize', '--anonymize-words', v.name, '--seed', str(SEED), f.name], capture_output=True, text=True)
    os.unlink(f.name); os.unlink(v.name)
    return r.stdout.splitlines() if r.returncode == 0 else None
def folded_groups(lines, words):
    """(groups lessence prints, most of the words one printed line holds)."""
    with tempfile.NamedTemporaryFile('w', suffix='.log', delete=False) as f: f.write('\n'.join(lines) + '\n')
    out = subprocess.run([BIN, '--format', 'json', f.name], capture_output=True, text=True).stdout; os.unlink(f.name)
    groups, most = 0, 0
    for l in out.splitlines():
        if not l.startswith('{"type":"group"'): continue
        groups += 1
        v = json.loads(l).get('variation', {}).get('VARIES')
        if v: most = max([most] + [len(words & {norm(x) for x in s.get('samples', [])}) for s in [v] + (v.get('slots') or [])])
    return groups, most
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

