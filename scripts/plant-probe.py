#!/usr/bin/env python3
"""Plant known events into real logs and check that lessence shows them.

For every distinct pattern of a log (lessence --threshold 100: lines equal once
values are replaced), one copy of its first line is changed and inserted right
after it. The right answer is known because the change is made by code:

  word   a letter run that is literal in the pattern (it never varies there) is
         replaced by an invented word that occurs nowhere in the log.
         It must print on a line of its own: a word that never varies,
         changed once, is a new event.
  value  every digit inside the recognised values (placeholders) is changed to
         another digit. The line is the same event with other values, so it
         must NOT print on a line of its own.

Plants of one run sit in different printed lines of the plain run, so they do
not disturb each other: two plants in lines that fold together would each add a
word to the same slot. Per printed line, up to 3 of its patterns (first, middle,
last) get up to K word plants each; run r takes plant r of every printed line.

  scripts/plant-probe.py [LOG ...] [--words K] [--jobs N] [--json FILE] [--show N]

LOG defaults to every examples/originals/*.log. --words 3 tests 3 word
positions per pattern (first, middle, last); --show lists N hidden examples
per cause. Run from the repo root after cargo build --release.
"""
import sys, os, re, json, glob, hashlib, tempfile, subprocess, collections, concurrent.futures as cf
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hunt_lib import ROOT, BIN, SEED

def opt(name, default):
    return type(default)(sys.argv[sys.argv.index(name) + 1]) if name in sys.argv else default
K, JOBS, SHOW, OUT = opt('--words', 3), opt('--jobs', 4), opt('--show', 3), opt('--json', '')
flag_values = {sys.argv[i + 1] for i, a in enumerate(sys.argv[:-1]) if a in ('--words', '--jobs', '--json', '--show')}
LOGS = [a for a in sys.argv[1:] if not a.startswith('--') and a not in flag_values] or sorted(glob.glob(os.path.join(ROOT, 'examples/originals/*.log')))
PH = re.compile(r'<[A-Z0-9_]+>')
LETTERS = re.compile(r'[A-Za-z]{3,}')
GLUE = re.compile(r'[A-Za-z0-9._@/\\-]')
CONS, VOW = 'bkmnprstvz', 'aiou'          # never a run of hex letters only

def run(path, *flags):
    out = subprocess.run([BIN, '--format', 'json', '--no-report', *flags, path], capture_output=True, text=True).stdout
    return [json.loads(l) for l in out.splitlines() if l.startswith('{"type":"group"')]

def literal_spans(raw, template):
    """Where the template's literal text sits in the raw line, or None when it does not read in order."""
    spans, pos = [], 0
    parts = PH.split(template)
    for i, part in enumerate(parts):
        if not part: continue
        at = raw.find(part, pos) if i else (0 if raw.startswith(part) else -1)
        if at < 0: return None
        spans.append((at, at + len(part))); pos = at + len(part)
    return spans

def invented(word, salt, vocab):
    """A pronounceable word of the same length and case (at least 5 letters), found nowhere in the log
    and used by no other plant: it joins vocab once chosen."""
    for n in range(1000):
        h = hashlib.sha1(f'{SEED}|{salt}|{n}'.encode()).digest()
        w = ''.join((CONS if i % 2 == 0 else VOW)[h[i % 20] % (10 if i % 2 == 0 else 4)] for i in range(max(len(word), 5)))
        w = w.upper() if word.isupper() else w.capitalize() if word[0].isupper() else w
        if w.lower() not in vocab: vocab.add(w.lower()); return w
    return None

def kind_of(raw):
    if raw.lstrip().startswith('{') or '{"' in raw: return 'json'
    if len(re.findall(r'\b[A-Za-z_][\w.-]*=\S', raw)) >= 3: return 'key=value'
    return 'plain'

def role(raw, s, e):
    after = raw[e:e + 2]
    return 'key' if after.startswith('":') or after.startswith('=') else 'word'

def plants_for(g, vocab, logwords):
    raw, tmpl = g['first']['line'], g['normalized']
    spans = literal_spans(raw, tmpl)
    if spans is None: return None, None
    # a whole word only: not a piece of a name such as unit.service, user@host or a-b_c/d, whose shape a change would alter
    words = [(m.start() + s, m.end() + s) for s, e in spans for m in LETTERS.finditer(raw[s:e])
             if m.group().lower() in logwords and raw.count(m.group()) == 1
             and not GLUE.match(raw[m.start() + s - 1:m.start() + s] or ' ') and not GLUE.match(raw[m.end() + s:m.end() + s + 1] or ' ')]
    picks = sorted({0, len(words) // 2, len(words) - 1} if K == 3 else set(range(0, len(words), max(1, len(words) // K))))[:K] if words else []
    out = []
    for p in picks:
        s, e = words[p]
        w = invented(raw[s:e], f"{g['first']['line_no']}|{s}", vocab)
        if w: out.append(dict(kind='word', role=role(raw, s, e), was=raw[s:e], now=w, line=raw[:s] + w + raw[e:]))
    # value plant: digits outside the literal text, 0 kept and each other d -> max(1, d // 2), so an
    # address keeps its 0x, a day or hour stays in range and an IP octet stays under 256
    lit = [False] * len(raw)
    for s, e in spans:
        for i in range(s, e): lit[i] = True
    v = ''.join((c if c == '0' else str(max(1, int(c) // 2))) if c.isdigit() and not lit[i] else c for i, c in enumerate(raw))
    value = dict(kind='value', role='value', was='', now='', line=v) if v != raw else None
    return out, value

def printed_line_of(raw, printed):
    """The printed line of the plain run a raw line reads as: the most literal template whose literal
    text the line holds in order (a plain search, so no regex can backtrack on a long line)."""
    for longest, g in printed:
        if longest in raw and literal_spans(raw, g['normalized']) is not None: return g
    return None

def word_index(groups):
    """Every letter word of each group's line and variation, to the group and where it sits."""
    idx = {}
    for g in groups:
        for w in LETTERS.findall(g['normalized']): idx.setdefault(w, (g, None))
        for typ, v in g.get('variation', {}).items():
            for w in LETTERS.findall(json.dumps(v)): idx.setdefault(w, (g, typ))
    return idx

def where_hidden(idx, plant):
    """The group that took a hidden word plant, and how it shows it."""
    hit = idx.get(plant['now'])
    if hit:
        g, typ = hit
        if typ is None: return g, 'kept in a group with other lines'
        v = g['variation'][typ]
        if True:
            if True:
                if typ == 'VARIES':
                    n = v.get('distinct_count', 0)
                    return g, f"listed in a slot of {'7 or more' if n > 7 else '2-7'} words"
                return g, f'taken as <{typ}>'
    return None, 'not listed anywhere'

def same_template(plants):
    """The value plants that still read as their own pattern. Changed digits can change a value's
    kind (HTTP 200 -> 100 is another status class, a date can stop reading as one); such a plant
    tests the detector, not the fold, so it is left out. Each plant follows its original line, so
    it starts a group of its own exactly when its template changed."""
    with tempfile.NamedTemporaryFile('w', suffix='.log', delete=False, dir=os.environ.get('TMPDIR')) as f:
        for g, p in plants: f.write(g['first']['line'] + '\n' + p['line'] + '\n')
    try: firsts = {g['first']['line'] for g in run(f.name, '--threshold', '100')}
    finally: os.unlink(f.name)
    return [(g, p) for g, p in plants if p['line'] not in firsts]

def probe(path):
    name = os.path.basename(path)
    base = run(path, '--threshold', '100')
    plain = run(path)
    printed = sorted(((max(PH.split(g['normalized']), key=len), g) for g in plain), key=lambda t: -len(PH.sub('', t[1]['normalized'])))
    with open(path, encoding='utf-8', errors='replace') as f: text = f.read()
    logwords = {w.lower() for w in LETTERS.findall(text)}
    vocab = set(logwords)
    lines = text.splitlines()
    members = collections.defaultdict(list)
    for g in base:
        d = printed_line_of(g['first']['line'], printed)
        members[d['id'] if d else ('alone', g['id'])].append(g)
    per_line, values, unreadable = {}, {}, 0
    for d, gs in members.items():
        chosen = [gs[i] for i in sorted({0, len(gs) // 2, len(gs) - 1})]
        plants = []
        for g in chosen:
            words, value = plants_for(g, vocab, logwords)
            if words is None: unreadable += 1; continue
            plants += [(g, p) for p in words]
            if value and d not in values: values[d] = (g, value)
        per_line[d] = plants
    rounds = [[ps[r] for ps in per_line.values() if r < len(ps)] for r in range(max(map(len, per_line.values()), default=0))]
    rounds.append(same_template(list(values.values())))
    results = []
    for plants in rounds:
        if not plants: continue
        after = collections.defaultdict(list)
        for g, p in plants: after[g['first']['line_no']].append(p['line'])
        with tempfile.NamedTemporaryFile('w', suffix='.log', delete=False, dir=os.environ.get('TMPDIR')) as f:
            for i, l in enumerate(lines, 1):
                f.write(l + '\n')
                for extra in after.get(i, ()): f.write(extra + '\n')
        try: groups = run(f.name)
        finally: os.unlink(f.name)
        alone = {g['first']['line'] for g in groups if g['count'] == 1}
        idx = word_index(groups)
        for g, p in plants:
            own = p['line'] in alone
            ok = own if p['kind'] == 'word' else not own
            cause = '' if ok else ('printed apart from its own event' if p['kind'] == 'value' else where_hidden(idx, p)[1])
            results.append(dict(log=name, kind=p['kind'], role=p['role'], line_kind=kind_of(p['line']), was=p['was'], now=p['now'],
                                pattern=g['normalized'], count=g['count'], ok=ok, cause=cause, planted=p['line']))
    print(f'done {name}: {len(results)} plants', file=sys.stderr, flush=True)
    return name, results, unreadable, len(base)

with cf.ThreadPoolExecutor(JOBS) as ex: done = list(ex.map(probe, LOGS))
allr = [r for _, rs, _, _ in done for r in rs]
print(f"{'log':<44}{'patterns':>9}{'word plants':>12}{'hidden':>8}{'value plants':>13}{'split':>7}")
for name, rs, unread, n in done:
    w = [r for r in rs if r['kind'] == 'word']; v = [r for r in rs if r['kind'] == 'value']
    print(f"{name[:43]:<44}{n:>9}{len(w):>12}{sum(not r['ok'] for r in w):>8}{len(v):>13}{sum(not r['ok'] for r in v):>7}")
W = [r for r in allr if r['kind'] == 'word']; V = [r for r in allr if r['kind'] == 'value']
hw, hv = sum(not r['ok'] for r in W), sum(not r['ok'] for r in V)
print(f"\nword plants {len(W)}, hidden {hw} ({100 * hw / max(1, len(W)):.1f}%)   value plants {len(V)}, printed apart {hv} ({100 * hv / max(1, len(V)):.1f}%)")
print('\nCAUSES (failures by cause, then by line kind and role)')
by = collections.Counter((r['kind'], r['cause'], r['line_kind'], r['role']) for r in allr if not r['ok'])
for (k, c, lk, ro), n in by.most_common():
    logs = len({r['log'] for r in allr if not r['ok'] and (r['kind'], r['cause'], r['line_kind'], r['role']) == (k, c, lk, ro)})
    print(f"{n:>7}  in {logs:>2} logs  {k:<5} {c:<34} {lk:<10} {ro}")
if SHOW:
    for cause in dict.fromkeys(r['cause'] for r in allr if not r['ok']):
        print(f"\n-- {cause}")
        for r in [r for r in allr if not r['ok'] and r['cause'] == cause][:SHOW]:
            print(f"   {r['log'][:30]:<31}{r['was']!r} -> {r['now']!r}  in  {r['pattern'][:110]}")
if OUT:
    with open(OUT, 'w') as f: json.dump(allr, f)
