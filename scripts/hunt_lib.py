"""Shared by scripts/fold-hunt.py and scripts/value-hunt.py: the decision model,
scrubbing before a line leaves the machine, lessence runs and code-made test values."""
import os, re, json, time, tempfile, subprocess, urllib.request, concurrent.futures as cf
import script_limits  # memory ceiling for every script that imports hunt_lib
ROOT = os.getcwd()
BIN = os.environ.get('LESSENCE_BIN') or os.path.join(ROOT, 'target/release/lessence')   # LESSENCE_BIN: a copied build that cannot change under a run
CACHE = os.path.join(ROOT, 'target/fold-hunt-cache.json')
KEY_FILE = os.path.expanduser('~/.config/lessence/fold-hunt.env')
SEED = 20261129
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
def norm(w): return w.strip('"\'():,[]').lower()

def groups(path, *flags):
    """lessence's JSON group records for a file."""
    out = subprocess.run([BIN, '--format', 'json', '--no-report', *flags, path], capture_output=True, text=True).stdout
    return [json.loads(l) for l in out.splitlines() if l.startswith('{"type":"group"')]
def groups_of_lines(lines, *flags):
    with tempfile.NamedTemporaryFile('w', suffix='.log', delete=False) as f: f.write('\n'.join(lines) + '\n')
    try: return groups(f.name, *flags)
    finally: os.unlink(f.name)
def slot_samples(g):
    """The sample word sets of a group's <VARIES> slots."""
    v = g.get('variation', {}).get('VARIES')
    return [{norm(x) for x in s.get('samples', [])} for s in ([v] + (v.get('slots') or []))] if v else []

def invent(lines, extra=()):
    """The lines with every recognised value, private name, domain label and word in extra invented, by code."""
    words = list(PRIVATE) + list(extra)
    # domain names inside paths and URLs are not always learned as hosts: name their labels as words
    for l in lines:
        for m in re.finditer(r'\b((?:[A-Za-z0-9-]+\.)+(?:com|net|org|io|se|nu|dev|cloud|info|me|co|uk|de))\b', l):
            words += [lab for lab in m.group(1).split('.')[:-1] if len(lab) >= 3 and lab.lower() not in ('www', 'api')]
    with tempfile.NamedTemporaryFile('w', suffix='.log', delete=False) as f: f.write('\n'.join(lines) + '\n')
    with tempfile.NamedTemporaryFile('w', suffix='.txt', delete=False) as v: v.write('\n'.join(words) + '\n')
    try: r = subprocess.run([BIN, '--anonymize', '--anonymize-words', v.name, '--seed', str(SEED), f.name], capture_output=True, text=True)
    finally: os.unlink(f.name); os.unlink(v.name)
    return r.stdout.splitlines() if r.returncode == 0 else None

QUESTION = ('Do the words that differ name a different happening (a different action, outcome, state or kind of message), '
            'rather than different values such as names, numbers, ids, addresses or times?')
def key(words): return MODEL + '|' + '/'.join(sorted(words))
def _ask(a, b):
    if APIKEY: a, b = scrub(a), scrub(b)
    A, B = a.split(), b.split()
    if len(A) == len(B): d = [(x, y) for x, y in zip(A, B) if x != y]; x, y = ' '.join(p[0] for p in d), ' '.join(p[1] for p in d)
    else: x, y = ' '.join(w for w in A if w not in B), ' '.join(w for w in B if w not in A)
    body = json.dumps({**({'model': MODEL} if APIKEY else {}), 'state': {'line_a': a, 'line_b': b, 'words_only_in_a': x, 'words_only_in_b': y},
        'questions': {'d': {'type': 'noul', 'instructions': QUESTION}}}).encode()
    req = urllib.request.Request(DECIDER, body, {'Content-Type': 'application/json', **({'Authorization': 'Bearer ' + APIKEY} if APIKEY else {})})
    for _ in range(3):
        try: return json.load(urllib.request.urlopen(req, timeout=60))['answers']['d']['noul']
        except Exception: time.sleep(2)
    return None
def judge(pairs):
    """{key: (line_a, line_b)} -> the cache, holding for each key the chance the words name different happenings."""
    cache = json.load(open(CACHE)) if os.path.exists(CACHE) else {}
    todo = {k: ab for k, ab in pairs.items() if k not in cache} if DECIDER else {}
    with cf.ThreadPoolExecutor(6) as ex:
        for k, p in zip(todo, ex.map(lambda ab: _ask(*ab), todo.values())):
            if p is not None: cache[k] = p
    os.makedirs(os.path.dirname(CACHE), exist_ok=True); json.dump(cache, open(CACHE, 'w'))
    return cache, len(todo)
