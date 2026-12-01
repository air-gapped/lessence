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

  scripts/plant-probe.py [LOG ...] [--words K] [--jobs N] [--json FILE] [--show N] [--judge] [--from FILE]

LOG defaults to every examples/originals/*.log. --words 3 tests 3 word
positions per pattern (first, middle, last); --show lists N hidden examples
per cause. --judge asks the decision model (scripts/hunt_lib.py) whether the real words of a
slot of more than 7 words that took a plant are values or different happenings.
--from FILE reads the plants of an earlier --json run instead of planting again.
Run from the repo root after cargo build --release.
"""
import sys, os, re, json, glob, hashlib, tempfile, subprocess, collections, concurrent.futures as cf
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import resource
# a hard ceiling on this script's own memory: past it the script fails with MemoryError instead of
# filling the machine (2026-11-29: an index that copied every JSON field took 22 GiB and the OOM
# killer took the terminal with it). lessence runs in child processes and is not counted here.
MEM_GIB = float(os.environ.get('PLANT_PROBE_MEM_GIB', '6'))
resource.setrlimit(resource.RLIMIT_AS, (int(MEM_GIB * 2**30), int(MEM_GIB * 2**30)))
from hunt_lib import ROOT, BIN, SEED

def opt(name, default):
    return type(default)(sys.argv[sys.argv.index(name) + 1]) if name in sys.argv else default
K, JOBS, SHOW, OUT = opt('--words', 3), opt('--jobs', max(2, (os.cpu_count() or 4) // 2)), opt('--show', 3), opt('--json', '')
flag_values = {sys.argv[i + 1] for i, a in enumerate(sys.argv[:-1]) if a in ('--words', '--jobs', '--json', '--show', '--from')}
LOGS = [a for a in sys.argv[1:] if not a.startswith('--') and a not in flag_values] or sorted(glob.glob(os.path.join(ROOT, 'examples/originals/*.log')))
PH = re.compile(r'<[A-Z0-9_]+>')
LETTERS = re.compile(r'[A-Za-z]{3,}')
GLUE = re.compile(r'[A-Za-z0-9._@/\\`*:~%-]')   # with the bytes lessence joins a word to a value by (src/folder/words.rs)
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

def family_of(raw, spans, s, e):
    """Lines whose plants fold together when planted in one round: the same literal text except the
    planted word, with values masked and a path's names left out (a path is one slot of many values).
    Started/Stopped/Starting/Stopping of one unit are one family, and so are GET lines of different
    projects: planting all of them at once adds four words to one slot and passes the cutoff of 6,
    which a single plant never does (lessence-2uqi)."""
    lit = [False] * len(raw)
    for a, b in spans:
        for i in range(a, b): lit[i] = True
    masked = ''.join('\0' if s <= i < e else c if lit[i] else '#' for i, c in enumerate(raw))
    masked = re.sub('#+', '#', re.sub('\0+', '\0', masked))
    return ' '.join(re.sub(r'[\w.-]+', 'a', t) if '/' in t and '\0' not in t else t for t in masked.split())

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
        if w: out.append(dict(kind='word', role=role(raw, s, e), was=raw[s:e], now=w, line=raw[:s] + w + raw[e:], family=family_of(raw, spans, s, e)))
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

def fields(template):
    """A template's words the way its line is built: JSON and key=value lines split at their separators
    as well as at spaces, so "msg":"Loading TLS" is the words msg, "Loading, TLS and not one fragment."""
    return [w for w in re.split(r'[\s,{}\[\]]+|(?<=")\s*:\s*(?=["<\w-])|=', template) if w]

LOG_TEXT, FIELD_VALUES = {}, {}   # a log's text and a field's values across it, read once
def field_values(r):
    """The other values the planted field holds anywhere in the log, or None when the field has no key."""
    raw = r['planted']; at = raw.find(r['now'])
    m = re.search(r'"?([\w.@/-]+)"?\s*[:=]\s*"?[^"=:,{}\s]*$', raw[:at])
    if not m: return None
    k = re.escape(m.group(1))
    if r['log'] not in LOG_TEXT:
        with open(os.path.join(ROOT, 'examples/originals', r['log']), encoding='utf-8', errors='replace') as f: LOG_TEXT[r['log']] = f.read()
    vals = set(re.findall(r'"?' + k + r'"?\s*[:=]\s*"?([^",}\s]+)', LOG_TEXT[r['log']]))
    return sorted(v for v in vals if r['was'] not in v)[:5]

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
                    # a line with several slots lists each one under slots, and all of them together at the top: take the one slot that holds the plant
                    slot = next((s for s in (v.get('slots') or []) + [v] if plant['now'] in s.get('samples', [])), v)
                    plant['slot'] = [w for w in slot.get('samples', []) if w != plant['now']]
                    n = slot.get('distinct_count', 0)
                    return g, f"listed in a slot of {'more than 7' if n > 7 else '2-7'} words"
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

def prepare(path):
    """The plants of one log, by round, and what the rounds need."""
    name = os.path.basename(path)
    base = run(path, '--threshold', '100')
    plain = run(path)
    printed = sorted(((max(PH.split(g['normalized']), key=len), g) for g in plain), key=lambda t: -len(PH.sub('', t[1]['normalized'])))
    with open(path, encoding='utf-8', errors='replace') as f: text = f.read()
    logwords = {w.lower() for w in LETTERS.findall(text)}
    vocab = set(logwords)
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
    # round r takes plant r of every printed line, but never two plants of one family (family_of): a later
    # sibling moves to the first round after that holds neither its printed line nor its family
    rounds, used = [], []
    for d, ps in per_line.items():
        at = 0
        for g, p in ps:
            while at < len(rounds) and p['family'] in used[at]: at += 1
            if at == len(rounds): rounds.append([]); used.append(set())
            rounds[at].append((g, p)); used[at].add(p['family']); at += 1
    rounds.append(same_template(list(values.values())))
    return dict(name=name, path=path, rounds=[r for r in rounds if r], unreadable=unreadable, patterns=len(base))

def one_round(path, name, plants, recheck=True):
    """Fold the log with one round of plants inserted after their originals, and judge each plant.
    A word plant hidden beside others of its round is planted again alone: plants of one round can
    share a slot that family_of does not foresee, and only a plant hidden alone too counts as hidden."""
    # lines end at \n only, as lessence reads them: a \r inside a progress-bar line stays in its line
    with open(path, encoding='utf-8', errors='replace', newline='') as f: lines = f.read().split('\n')
    if lines and lines[-1] == '': lines.pop()
    after = collections.defaultdict(list)
    for g, p in plants: after[g['first']['line_no']].append(p['line'])
    with tempfile.NamedTemporaryFile('w', suffix='.log', delete=False, dir=os.environ.get('TMPDIR')) as f:
        for i, l in enumerate(lines, 1):
            f.write(l + '\n')
            for extra in after.get(i, ()): f.write(extra + '\n')
    del lines
    try: groups = run(f.name)
    finally: os.unlink(f.name)
    alone = {g['first']['line'] for g in groups if g['count'] == 1}
    idx = word_index(groups)
    results = []
    for g, p in plants:
        own = p['line'] in alone
        ok = own if p['kind'] == 'word' else not own
        cause = '' if ok else ('printed apart from its own event' if p['kind'] == 'value' else where_hidden(idx, p)[1])
        only_beside_others = False
        if not ok and p['kind'] == 'word' and recheck and len(plants) > 1 and one_round(path, name, [(g, p)], recheck=False)[0]['ok']:
            ok, cause, only_beside_others = True, '', True
        results.append(dict(log=name, kind=p['kind'], role=p['role'], line_kind=kind_of(p['line']), was=p['was'], now=p['now'],
                            pattern=g['normalized'], count=g['count'], ok=ok, cause=cause, planted=p['line'], slot=p.get('slot', []),
                            only_beside_others=only_beside_others))
    return results

FROM = opt('--from', '')
if FROM:   # judge or report an earlier run's plants again without planting
    with open(FROM) as f: allr = json.load(f)
    done = [(n, [r for r in allr if r['log'] == n], 0, 0) for n in sorted({r['log'] for r in allr})]
else:
    # every (log, round) is one lessence run; JOBS of them run at once, the largest logs first
    with cf.ThreadPoolExecutor(JOBS) as ex: preps = list(ex.map(prepare, sorted(LOGS, key=os.path.getsize, reverse=True)))
    tasks = [(p['path'], p['name'], plants) for p in preps for plants in p['rounds']]
    with cf.ThreadPoolExecutor(JOBS) as ex: outs = list(ex.map(lambda t: one_round(*t), tasks))
    by_log = collections.defaultdict(list)
    for rs in outs:
        for r in rs: by_log[r['log']].append(r)
    done = [(p['name'], by_log[p['name']], p['unreadable'], p['patterns']) for p in sorted(preps, key=lambda p: p['name'])]
    for p in preps: print(f"done {p['name']}: {len(by_log[p['name']])} plants", file=sys.stderr, flush=True)
    allr = [r for _, rs, _, _ in done for r in rs]
print(f"plant-probe {hashlib.sha1(open(__file__, 'rb').read()).hexdigest()[:10]} on {BIN} ({hashlib.sha1(open(BIN, 'rb').read()).hexdigest()[:10]})")
print(f"{'log':<44}{'patterns':>9}{'word plants':>12}{'hidden':>8}{'value plants':>13}{'split':>7}")
for name, rs, unread, n in done:
    w = [r for r in rs if r['kind'] == 'word']; v = [r for r in rs if r['kind'] == 'value']
    print(f"{name[:43]:<44}{n:>9}{len(w):>12}{sum(not r['ok'] for r in w):>8}{len(v):>13}{sum(not r['ok'] for r in v):>7}")
W = [r for r in allr if r['kind'] == 'word']; V = [r for r in allr if r['kind'] == 'value']
hw, hv = sum(not r['ok'] for r in W), sum(not r['ok'] for r in V)
print(f"\nword plants {len(W)}, hidden {hw} ({100 * hw / max(1, len(W)):.1f}%)   value plants {len(V)}, printed apart {hv} ({100 * hv / max(1, len(V)):.1f}%)")
print(f"word plants hidden only beside other plants of their round, shown when planted alone (not counted hidden): {sum(r.get('only_beside_others', False) for r in W)}")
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
if '--judge' in sys.argv:
    # A word folded into a slot of many words may be a value (a host, a program name) rather than a hidden
    # event. The planted word is invented and means nothing, and the slot lessence lists it in need not be
    # its position, so the decision model judges the real words other patterns of the same log hold at
    # that position: patterns equal to the planted one except at that word.
    from hunt_lib import judge, key, norm, MODEL
    todo = [r for r in allr if not r['ok'] and r['cause'].startswith('listed in a slot of more')]
    # Only the positions a plant needs are indexed, and a pattern's words around a position are held
    # as a hash, not a copy: a JSON line of 500 fields copied at every position is 250,000 words.
    def around(t, j): return hash((tuple(t[:j]), tuple(t[j + 1:])))
    need = collections.defaultdict(set)
    for r in todo:
        t = fields(r['pattern'])
        js = [j for j, w in enumerate(t) if r['was'] in w and LETTERS.search(w)]
        if len(js) == 1: r['_at'] = (len(t), js[0]); need[r['log']].add(r['_at'])
    alts = {}
    for log, at in need.items():
        for g in run(os.path.join(ROOT, 'examples/originals', log), '--threshold', '100'):
            t = fields(g['normalized'])
            for n, j in at:
                if len(t) == n: alts.setdefault((log, n, j, around(t, j)), set()).add(t[j])
    asks = {}
    for r in todo:
        if '_at' not in r: continue
        t = fields(r['pattern']); j = r.pop('_at')[1]
        others = sorted(alts.get((r['log'], len(t), j, around(t, j)), set()) - {t[j]})
        if not others and r['line_kind'] != 'plain':
            # A JSON or key=value line rarely has a twin that differs in one field only, so its field's
            # other values are read from the whole log instead. One value across the log: the counting rule
            # (a slot of few words splits) decides without a model, whatever the field means - often a
            # node label such as a cluster name; more values go to the model.
            others = field_values(r)
            if others == []: r['judged'] = 'one value in the whole log: splits by the counting rule'; continue
            others = others or []
        r['alternatives'] = others[:5]
        if not others: continue
        a = r['pattern']; b = r['pattern'].replace(t[j], others[0], 1)
        r['judge_key'] = key([norm(t[j]), norm(others[0])])
        asks.setdefault(r['judge_key'], (a, b))
    cache, calls = judge(asks)
    verdicts = collections.Counter()
    for r in todo:
        if r.get('judged'): pass
        elif 'judge_key' not in r: r['judged'] = 'no real alternative at that position'
        else:
            p = cache.get(r['judge_key'])
            r['judged'] = None if p is None else 'values' if p < 0.3 else 'different happenings' if p >= 0.7 else 'unsure'
        verdicts[r['judged']] += 1
    print(f"\nJUDGED by {MODEL} ({calls} new calls, {len(asks)} word pairs), {len(todo)} plants in slots of more than 7 words: "
          + ', '.join(f'{k}: {n}' for k, n in verdicts.most_common()))
    for v in ('different happenings', 'unsure'):
        print(f'-- {v}')
        for r in [r for r in todo if r.get('judged') == v][:SHOW]:
            print(f"   {r['log'][:30]:<31}{r['was']!r} vs {r['alternatives'][:2]}  in  {r['pattern'][:100]}")
if OUT:
    with open(OUT, 'w') as f: json.dump(allr, f)
