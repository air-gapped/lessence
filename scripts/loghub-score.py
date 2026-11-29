#!/usr/bin/env python3
"""Score lessence against Loghub's hand-labelled logs (github.com/logpai/loghub).

Each <System>/<System>_2k.log has 2,000 real lines; <System>_2k.log_structured.csv
names the event of every line. lessence folds each log, every line is placed on
the printed line whose template it matches, and the result is compared with the
labels:
  accuracy   Zhu et al., ICSE 2019: a line is right when its printed line holds
             exactly the lines of its labelled event
  over-fold  printed lines that hold more than one labelled event (an agent
             never learns the second one existed)
  under-fold labelled events spread over more than one printed line (costs tokens)
Placing lines by template is checked: a printed line whose placed lines do not
add up to its count is reported as unplaced, and its system's numbers are rough.

Run from the repo root after cargo build --release:
  scripts/loghub-score.py [LOGHUB_DIR] [--show SYSTEM]
LOGHUB_DIR defaults to ~/projects/github.com/logpai/loghub.
"""
import sys, os, re, csv, json, glob, collections, subprocess
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import script_limits  # memory ceiling
BIN = os.path.join(os.getcwd(), 'target/release/lessence')
args = [a for a in sys.argv[1:] if not a.startswith('--')]
show = sys.argv[sys.argv.index('--show') + 1] if '--show' in sys.argv else None
if show in args: args.remove(show)
root = os.path.expanduser(args[0] if args else '~/projects/github.com/logpai/loghub')
PH = re.compile(r'<[A-Z0-9_]+>')

def pattern(template):
    """A regex a raw line matches when it reads as the template; placeholders match any text."""
    parts = PH.split(template)
    return re.compile(r'\s*'.join([]) + '(?:.+?)'.join(re.escape(p).replace(r'\ ', r'\s+') for p in parts) + r'\s*$')

def score(system):
    log = os.path.join(root, system, f'{system}_2k.log')
    with open(log, encoding='utf-8', errors='replace') as f: raw = [l.rstrip('\r\n') for l in f]
    with open(log + '_structured.csv', encoding='utf-8', errors='replace') as f: truth = [r['EventId'] for r in csv.DictReader(f)]
    out = subprocess.run([BIN, '--format', 'json', '--no-report', log], capture_output=True, text=True).stdout
    groups = [json.loads(l) for l in out.splitlines() if l.startswith('{"type":"group"')]
    pats = [(pattern(g['normalized']), len(PH.sub('', g['normalized'])), g) for g in groups]
    pats.sort(key=lambda p: -p[1])                 # the most literal template that fits wins
    placed = []
    for i, line in enumerate(raw):
        g = next((g for rx, _, g in pats if rx.match(line)), None)
        if g is None or not any(True for _ in [0]): pass
        placed.append(g['id'] if g else None)
    got = collections.Counter(placed)
    unplaced = sum(1 for p in placed if p is None) + sum(abs(got[g['id']] - g['count']) for g in groups)
    by_group, by_event = collections.defaultdict(set), collections.defaultdict(set)
    for p, e in zip(placed, truth):
        by_group[p].add(e); by_event[e].add(p)
    members_g = collections.defaultdict(set); members_e = collections.defaultdict(set)
    for i, (p, e) in enumerate(zip(placed, truth)): members_g[p].add(i); members_e[e].add(i)
    right = sum(1 for i, (p, e) in enumerate(zip(placed, truth)) if p is not None and members_g[p] == members_e[e])
    over = {p: es for p, es in by_group.items() if p is not None and len(es) > 1}
    under = {e: ps for e, ps in by_event.items() if len(ps) > 1}
    return dict(system=system, lines=len(raw), events=len(by_event), printed=len(groups), accuracy=right / len(raw),
                over=len(over), over_lines=sum(len(members_g[p]) for p in over), under=len(under), unplaced=unplaced,
                detail=(over, under, groups, members_g, raw, truth))

systems = sorted(os.path.basename(os.path.dirname(p)) for p in glob.glob(os.path.join(root, '*', '*_2k.log_structured.csv')))
rows = [score(s) for s in systems]
print(f"{'system':<12}{'events':>7}{'printed':>8}{'accuracy':>9}{'over-fold':>10}{'(lines)':>8}{'under-fold':>11}{'unplaced':>9}")
for r in rows:
    print(f"{r['system']:<12}{r['events']:>7}{r['printed']:>8}{r['accuracy']:>9.3f}{r['over']:>10}{r['over_lines']:>8}{r['under']:>11}{r['unplaced']:>9}")
print(f"{'average':<12}{'':>7}{'':>8}{sum(r['accuracy'] for r in rows) / len(rows):>9.3f}{sum(r['over'] for r in rows):>10}{sum(r['over_lines'] for r in rows):>8}{sum(r['under'] for r in rows):>11}{sum(r['unplaced'] for r in rows):>9}")
if show:
    r = next(r for r in rows if r['system'] == show)
    over, under, groups, members_g, raw, truth = r['detail']
    byid = {g['id']: g for g in groups}
    for p, es in list(over.items())[:12]:
        print(f"\nOVER  {byid[p]['normalized'][:140]}")
        for e in sorted(es):
            i = next(i for i in members_g[p] if truth[i] == e)
            print(f"   {e:<6} {raw[i][:140]}")
    for e, ps in sorted(under.items(), key=lambda kv: -len(kv[1]))[:6]:
        print(f"\nUNDER {e}: one labelled event on {len(ps)} printed lines")
        for p in list(ps)[:4]:
            print(f"   {(byid[p]['normalized'] if p is not None else '(unplaced)')[:150]}")
