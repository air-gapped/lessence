#!/usr/bin/env python3
"""Turn plant-probe failures into ##TODO blocks for tests/fixtures/fold_regressions.log.

A block holds up to 4 real lines of the planted pattern (the event as the log shows
it) and the planted copy, values invented by code (lessence --anonymize --seed,
scripts/hunt_lib.py). The right answer is known because the change was made by code:
the planted line is one more event, so the block must print as the real lines do,
plus one line. A block is kept only when today's build hides the plant in it.
The count of the real lines is today's build's, so when today's build also folds
two of the real lines that the rule splits, the expected count is too low: a fix
may raise it, and each raise must be checked against the rule, line by line.

  scripts/plant-cases.py RESULTS.json OUT.log [--per N] [--limit N] [--tries N]

RESULTS.json is plant-probe.py --json (with --judge for the large-slot verdicts).
--per N blocks per cause and line kind, from different logs (default 3); --limit N
stops after N candidates tried (try a few first); --tries N candidates per cause and line kind
(default 8). LESSENCE_BIN names the build to check against.
"""
import sys, os, re, json, hashlib, tempfile, subprocess, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hunt_lib import ROOT, BIN, SEED, invent, groups_of_lines

src, out = sys.argv[1], sys.argv[2]
PER = int(sys.argv[sys.argv.index('--per') + 1]) if '--per' in sys.argv else 3
LIMIT = int(sys.argv[sys.argv.index('--limit') + 1]) if '--limit' in sys.argv else 10**9
PH = re.compile(r'<[A-Z0-9_]+>')
BEAD = {'taken as <QUOTED_STRING>': 'lessence-h9fu', 'not listed anywhere': 'lessence-tt54'}

def wanted(r):
    if r['ok'] or r['kind'] != 'word': return False
    # a plant listed nowhere sits in a slot of many values, which folds by the counting rule; its
    # fault is that the JSON lists only some values of the slot, which a groups=N block cannot state
    if r['cause'] == 'not listed anywhere': return False
    if r['cause'].startswith('listed in a slot of more'):
        return r.get('judged') in ('different happenings', 'one value in the whole log: splits by the counting rule')
    return True

def reads_as(raw, template):
    pos = 0
    for i, part in enumerate(PH.split(template)):
        if not part: continue
        at = raw.find(part, pos) if i else (0 if raw.startswith(part) else -1)
        if at < 0: return False
        pos = at + len(part)
    return True

LINES = {}
def log_lines(log):
    if log not in LINES:
        with open(os.path.join(ROOT, 'examples/originals', log), encoding='utf-8', errors='replace') as f:
            LINES[log] = f.read().splitlines()
    return LINES[log]

def taker(r):
    """The template of the printed line that takes the plant in the whole log, or None."""
    lines = log_lines(r['log']); orig = first = r['planted'].replace(r['now'], r['was'], 1)
    with tempfile.NamedTemporaryFile('w', suffix='.log', delete=False, dir=os.environ.get('TMPDIR')) as f:
        done = False
        for l in lines:
            f.write(l + '\n')
            if not done and l == first: f.write(r['planted'] + '\n'); done = True
    try: out = subprocess.run([BIN, '--format', 'json', '--no-report', f.name], capture_output=True, text=True).stdout
    finally: os.unlink(f.name)
    w = re.compile(r'(?<![A-Za-z])' + re.escape(r['now']) + r'(?![A-Za-z])')
    groups = [json.loads(l) for l in out.splitlines() if l.startswith('{"type":"group"')]
    if any(g['count'] == 1 and g['first']['line'] == r['planted'] for g in groups): return None   # shown: nothing to test
    for g in groups:
        if w.search(g['normalized']) or w.search(json.dumps(g.get('variation', {}))): return g['normalized']
    # a plant listed nowhere: the printed line its original reads as, the most literal one
    fits = [g['normalized'] for g in groups if g['count'] > 1 and reads_as(orig, g['normalized'])]
    return max(fits, key=lambda t: len(PH.sub('', t))) if fits else None

def real_lines(r, template, n=6):
    """Up to n different lines of the log that read as the template, spread through the log,
    the planted line's original first."""
    orig = r['planted'].replace(r['now'], r['was'], 1)
    longest = max(PH.split(template), key=len)
    match = list(dict.fromkeys(l for l in log_lines(r['log']) if longest in l and reads_as(l, template) and l != orig))
    step = max(1, len(match) // (n - 1))
    return [orig] + match[::step][:n - 1]

with open(src) as f: R = json.load(f)
picked, used, tried, why = [], collections.defaultdict(set), 0, collections.Counter()
tries = collections.Counter()   # candidates tried per cause and line kind, so one cause cannot use up the run
TRIES = int(sys.argv[sys.argv.index('--tries') + 1]) if '--tries' in sys.argv else 8
for r in sorted(filter(wanted, R), key=lambda r: (r['cause'], r['line_kind'], r['log'], r['pattern'])):
    k = (r['cause'], r['line_kind'])
    if len(used[k]) >= PER or r['log'] in used[k] or tries[k] >= TRIES: continue
    if tried >= LIMIT: break
    tried += 1; tries[k] += 1
    template = taker(r)
    if not template: why['shown on this build, or no printed line takes it'] += 1; continue
    real = real_lines(r, template)
    inv = invent(real + [r['planted']], [])
    if not inv or len(inv) != len(real) + 1 or any(l.startswith('#') for l in inv): why['invention failed'] += 1; continue
    alone = len(groups_of_lines(inv[:-1]))
    shown = len(groups_of_lines(inv))
    if shown > alone: why['plant shown in the small block'] += 1; continue
    used[k].add(r['log'])
    key = hashlib.sha1((r['log'] + '|' + r['pattern'] + '|' + r['was']).encode()).hexdigest()[:10]
    picked.append(f"##TODO {BEAD.get(r['cause'], 'lessence-c1p4')} groups={alone + 1}\n"
                  f"##WHY plant-probe, {r['cause']} ({r['line_kind']} line): the last line changes '{r['was']}' to a word found nowhere else; it is another event and gets a line of its own\n"
                  f"##FROM {r['log'].removesuffix('.log')} shape, plant-probe {key}, real lines and one planted copy, values invented by lessence --anonymize --seed {SEED}\n"
                  + '\n'.join(inv))
with open(out, 'w') as f: f.write('\n\n'.join(picked) + '\n')
print(f"tried {tried}, blocks written {len(picked)}; left out: " + ', '.join(f'{k} {n}' for k, n in why.items()))
for k in sorted(tries): print(f"  {len(used[k])} of {tries[k]} tried  {k[0]} ({k[1]})")
