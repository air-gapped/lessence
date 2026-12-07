#!/usr/bin/env python3
"""Eval material (bead lessence-w690), not product code: the JSON records of
a log as one line per kind (records with the same top-level keys), every key
of that kind merged into one JSON tree. Each value says how many different
values the key holds ("x27"); a key with one short value shows that value; a
level key shows its values with counts. Lines that are not JSON records go
through lessence, with every JSON line replaced by one marker line so line
numbers stay the raw log's."""
import collections, json, os, re, subprocess, sys, tempfile

real, path = sys.argv[1], sys.argv[2]
START = re.compile(r"^[^{]*(\{.*)$")
MARK = "(a JSON record)"
LEVEL = {"level", "lvl", "severity", "levelname", "severitytext"}
SHORT = 60

kinds, plain, n = collections.OrderedDict(), [], 0
def merge(tree, o, path, vals):
    for k, v in o.items():
        p = path + (k,)
        if isinstance(v, dict):
            if not isinstance(tree.get(k), dict): tree[k] = {}
            merge(tree[k], v, p, vals)
        else:
            if k not in tree: tree[k] = None
            vals[p][json.dumps(v, sort_keys=True, ensure_ascii=False)] += 1
with open(path, errors="replace") as fh:
    for line in fh:
        line = line.rstrip("\n"); m = START.match(line)
        try: o = json.loads(m.group(1)) if m else None
        except Exception: o = None
        if not isinstance(o, dict): plain.append(line); continue
        plain.append(MARK); n += 1
        k = kinds.setdefault(tuple(sorted(o)), [0, {}, collections.defaultdict(collections.Counter)])
        k[0] += 1; merge(k[1], o, (), k[2])
def leaf(p, c):
    if p[-1].lower() in LEVEL and len(c) <= 12:
        return "|".join(f"{json.loads(v)}×{x}" for v, x in c.most_common())
    if len(c) == 1:
        v = json.loads(next(iter(c)))
        if len(json.dumps(v, ensure_ascii=False)) <= SHORT: return v
    return f"x{len(c)}"
def render(tree, path, vals):
    return {k: render(v, path + (k,), vals) if isinstance(v, dict) else leaf(path + (k,), vals[path + (k,)])
            for k, v in tree.items()}
print(f"{n} of {len(plain)} lines are JSON records, of {len(kinds)} kinds:")
for _, (c, tree, vals) in sorted(kinds.items(), key=lambda kv: -kv[1][0]):
    print(f"[{c}x] " + json.dumps(render(tree, (), vals), ensure_ascii=False, separators=(",", ":")))
sys.stdout.flush()
if len(plain) > n:
    with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as t:
        t.write("\n".join(plain) + "\n")
    try:
        subprocess.run([real, t.name] + sys.argv[3:])
    finally:
        os.unlink(t.name)
