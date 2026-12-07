#!/usr/bin/env python3
"""Eval material (bead lessence-w690), not product code: each JSON record
shown as JSON with every value replaced by the placeholder lessence gives it
(<TEXT> where lessence finds no shape), its level kept and its message folded
by lessence. Records with the same result are one line, with count and first
and last line. Lines that are not JSON records go through lessence as they
are; JSON lines are replaced there by one marker line so line numbers stay
the raw log's."""
import collections, json, os, re, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

real, path = sys.argv[1], sys.argv[2]
BARE = len(sys.argv) > 3 and sys.argv[3] == "--bare"  # drop the text before the record (e.g. a kubectl pod prefix)
if BARE: del sys.argv[3]
START = re.compile(r"^([^{]*)(\{.*)$")
MARK = "(a JSON record: see the JSON map above)"
LEVEL = {"level", "lvl", "severity", "levelname", "severitytext"}
MSG = {"msg", "message"}
ONE = re.compile(r"<[A-Z0-9_]+>")

def normalized(value):
    out = subprocess.run([real, "--format", "json", "-q", "--no-report"], input=value + "\n",
                         capture_output=True, text=True).stdout
    for line in out.splitlines():
        rec = json.loads(line)
        if rec.get("type") == "group": return rec["normalized"]
    return value

recs, plain, values, msgs = [], [], set(), set()
with open(path, errors="replace") as fh:
    for i, line in enumerate(fh, 1):
        line = line.rstrip("\n"); m = START.match(line)
        try: o = json.loads(m.group(2)) if m else None
        except Exception: o = None
        if not isinstance(o, dict): plain.append(line); continue
        plain.append(MARK); recs.append((i, m.group(1).strip(), o))

def walk(o, key, visit):
    if isinstance(o, dict):
        for k, v in o.items(): walk(v, k, visit)
    elif isinstance(o, list):
        for v in o: walk(v, key, visit)
    else: visit(key, o)
def collect(k, v):
    if isinstance(v, str):
        (msgs if k.lower() in MSG else values).add(v) if k.lower() not in LEVEL else None
for _, prefix, o in recs:
    if prefix: values.add(prefix)
    walk(o, "", collect)
with ThreadPoolExecutor(16) as ex:
    norm = dict(zip(list(values), ex.map(normalized, list(values))))
    folded = dict(zip(list(msgs), ex.map(normalized, list(msgs))))
def place(v): n = norm.get(v, v); return n if ONE.fullmatch(n) else "<TEXT>"
def skel(o, key=""):
    if isinstance(o, dict):
        if key.endswith("labels") or key == "annotations": return "<MAP>"
        return {k: skel(v, k) for k, v in o.items()}
    if isinstance(o, list): return [skel(o[0], key)] if o else []
    if isinstance(o, bool): return "<BOOL>"
    if o is None: return None
    if isinstance(o, (int, float)): return "<NUMBER>"
    if key.lower() in LEVEL: return o
    if key.lower() in MSG: return folded.get(o, o)
    return place(o)
events = collections.OrderedDict()
for i, prefix, o in recs:
    s = (norm.get(prefix, prefix) + " " if prefix and not BARE else "") + json.dumps(skel(o), ensure_ascii=False, separators=(",", ":"))
    e = events.setdefault(s, [0, i, i]); e[0] += 1; e[2] = i
print(f"--- JSON map: {len(recs)} of {len(plain)} lines are JSON records, in {len(events)} distinct shapes")
print("Each line: count, first and last line, then the record as JSON with each value replaced by its kind (<TEXT> = any text); level and message are kept. Read the raw lines for values; they are JSON after the prefix.")
for s, (c, a, b) in sorted(events.items(), key=lambda kv: kv[1][0]):
    print(f"[{c}x] L{a}..L{b} {s}")
print("--- the other lines, folded by lessence (JSON records appear as one marker line)")
sys.stdout.flush()
with tempfile.NamedTemporaryFile("w", suffix=".log", delete=False) as t:
    t.write("\n".join(plain) + "\n")
try:
    subprocess.run([real, t.name] + sys.argv[3:])
finally:
    os.unlink(t.name)
