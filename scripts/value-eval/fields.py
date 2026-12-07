#!/usr/bin/env python3
"""Eval material (bead lessence-w690), not product code: a JSON log mapped by
its keys. Mode "keys": an event is a record's key layout plus its msg/message
text (numbers and hex ids masked). Mode "fields": also the values of every
field that holds 2..6 different values in the log, a 3-digit status field
read as its class (2xx, 5xx). Lines that are not JSON records go through
lessence unchanged, with every JSON line replaced by one marker line so the
line numbers stay the raw log's."""
import collections, json, os, re, subprocess, sys, tempfile

mode, real, path = sys.argv[1], sys.argv[2], sys.argv[3]
PREFIX = re.compile(r'^(\[[^\]]*\] )?(\{.*)$')
MARK = "(a JSON record: see the JSON map above)"
def is_map(k): return k == "node_labels" or k.endswith("labels") or k == "annotations"
def layout(o):
    if isinstance(o, dict):
        return "{" + ",".join(k + layout(v) for k, v in o.items() if not is_map(k)) + "}"
    if isinstance(o, list): return "[" + (layout(o[0]) if o else "") + "]"
    return ""
def flat(o, p, out):
    if isinstance(o, dict):
        for k, v in o.items():
            if not is_map(k): flat(v, p + ("." if p else "") + k, out)
    elif isinstance(o, list):
        for v in o: flat(v, p + "[]", out)
    else: out[p] = out.get(p, "") + (o if isinstance(o, str) else json.dumps(o))
def mask(m): return re.sub(r"\b[0-9a-f]{8,}\b|\b[0-9a-f-]{36}\b|\d+(\.\d+)*", "<N>", m)

recs, plain = [], []
with open(path, errors="replace") as fh:
    for i, line in enumerate(fh, 1):
        line = line.rstrip("\n"); m = PREFIX.match(line)
        try: o = json.loads(m.group(2)) if m else None
        except Exception: o = None
        if isinstance(o, dict):
            f = {}; flat(o, "", f)
            mk = next((k for k, v in o.items() if k.lower() in ("msg", "message") and isinstance(v, str)), None)
            recs.append((i, layout(o), f, mk, o.get(mk) if mk else None)); plain.append(MARK)
        else: plain.append(line)

low = set()
if mode == "fields":
    seen = collections.defaultdict(set)
    for _, _, f, _, _ in recs:
        for k, v in f.items():
            if len(seen[k]) < 2000: seen[k].add(v)
    status = {k for k, s in seen.items() if len(s) > 6 and all(re.fullmatch(r"0|[1-5]\d\d", v) for v in s)}
    for _, _, f, _, _ in recs:
        for k in status:
            if k in f and f[k] != "0": f[k] = f[k][0] + "xx"
    vals = collections.defaultdict(set)
    for _, _, f, _, _ in recs:
        for k, v in f.items():
            if len(vals[k]) <= 6: vals[k].add(v)
    low = {k for k, s in vals.items() if 2 <= len(s) <= 6}

events = collections.OrderedDict()
for i, lay, f, mk, mv in recs:
    kv = " ".join(f"{k}={json.dumps(f[k]) if (' ' in f[k] or f[k] == '') else f[k]}" for k in sorted(f) if k in low and k != mk)
    key = (lay, kv, mask(mv.replace("\n", " ")) if mv is not None else None)
    e = events.setdefault(key, [0, i, i]); e[0] += 1; e[2] = i
layouts = {}
for lay, _, _ in events: layouts.setdefault(lay, f"K{len(layouts) + 1}")
print(f"--- JSON map: {len(recs)} of {len(plain)} lines are JSON records, in {len(events)} events and {len(layouts)} key layouts")
print("Each event: count, first and last line, key layout, " + ("the fields with 6 or fewer values, " if mode == "fields" else "") + "and the msg text (numbers shown as <N>). Other values are not shown: read the raw lines.")
for lay, kid in layouts.items(): print(f"{kid} = {lay}")
for (lay, kv, mv), (c, a, b) in sorted(events.items(), key=lambda kv: kv[1][0]):
    print(f"[{c}x] L{a}..L{b} {layouts[lay]}" + (f" {kv}" if kv else "") + (f" msg={mv}" if mv is not None else ""))
print("--- the other lines, folded by lessence (JSON records appear as one marker line)")
sys.stdout.flush()
with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as t:
    t.write("\n".join(plain) + "\n")
try:
    subprocess.run([real, t.name] + sys.argv[4:])
finally:
    os.unlink(t.name)
