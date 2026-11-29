#!/usr/bin/env python3
"""Hunt over-folds in examples/originals: a word position that holds 2 to 6
different words across a log, where lessence prints the lines as one.

Run from the repo root after cargo build --release:  scripts/fold-hunt.py [N]
- Shapes a block in tests/fixtures/fold_regressions.log already covers are
  skipped, so the test file is the record of what is known.
- Each candidate is run through target/release/lessence; one it splits is done.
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

def folded(c):
    lines = [e.replace('<TIMESTAMP>', '2026-01-02T03:04:05Z') for e in c[2]]
    with tempfile.NamedTemporaryFile('w', suffix='.log', delete=False) as f:
        f.write('\n'.join(l for l in lines for _ in range(3)) + '\n')
    out = subprocess.run([BIN, '--explain', f.name], capture_output=True, text=True).stdout
    os.unlink(f.name)
    return sum(1 for l in out.splitlines() if l.startswith('{"type":"group"')) < len(lines)
fresh = [c for c in cands if c[1] not in known]
with cf.ThreadPoolExecutor(16) as ex: still = [c for c, f in zip(fresh, ex.map(folded, fresh)) if f]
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
if '--json' in sys.argv:
    with open(sys.argv[sys.argv.index('--json') + 1], 'w') as f:
        json.dump([{'p': p, 'log': c[0], 'words': sorted(c[1]), 'lines': c[2]} for p, c in new.values()], f, indent=1)
for k, (p, c) in sorted(new.items(), key=lambda kv: -kv[1][0])[:int(sys.argv[1]) if len(sys.argv) > 1 else 15]:
    print(f"  {p:.2f}  {c[0]:<28} {' / '.join(sorted(c[1]))[:70]}")

