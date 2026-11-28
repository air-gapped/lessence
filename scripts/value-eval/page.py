#!/usr/bin/env python3
"""Eval material (bead lessence-w690), not product code.

A bounded-page prototype rendered from lessence --format json on stdin:
the groups sorted into rare, new, stopped and steady, each section capped,
and everything left out counted on the last line. Position in the log
(first and last line number against the total) stands in for time, so the
page needs no timestamp parsing.
"""
import json, sys

CAP = int(sys.argv[1]) if len(sys.argv) > 1 else 25   # lines per section
RARE_MAX = 3          # a group seen at most this often is rare
EDGE = 0.25           # "new" starts in the last quarter, "stopped" ends before it

groups, total = [], 0
for line in sys.stdin:
    try:
        rec = json.loads(line)
    except ValueError:
        continue
    if rec.get("type") == "group":
        groups.append(rec)
    elif rec.get("type") == "summary":
        total = rec.get("input_lines") or total
total = total or max((g.get("last", {}).get("line_no") or 0 for g in groups), default=1)


def lno(g, end):
    return (g.get(end) or {}).get("line_no") or 0


def section(g):
    first, last = lno(g, "first"), lno(g, "last")
    if g.get("count", 0) <= RARE_MAX:
        return "rare"
    if first > (1 - EDGE) * total:
        return "new"
    if last < (1 - EDGE) * total:
        return "stopped"
    return "steady"


def show(g):
    return (f"[{g.get('count', 0)}x] id={g.get('id')} L{lno(g, 'first')}-L{lno(g, 'last')}  "
            f"{g.get('normalized', '')}")


order = {"rare": [], "new": [], "stopped": [], "steady": []}
for g in groups:
    order[section(g)].append(g)
print(f"page: {total} lines, {len(groups)} events; sections capped at {CAP} lines; "
      f"rare = at most {RARE_MAX} lines, new = first seen in the last quarter of the log, "
      f"stopped = last seen before it, steady = the rest")
left_groups = left_lines = 0
for name in ["rare", "new", "stopped", "steady"]:
    gs = sorted(order[name], key=lambda g: (lno(g, "first") if name != "steady" else -g.get("count", 0)))
    print(f"\n## {name} ({len(gs)} events, {sum(g.get('count', 0) for g in gs)} lines)")
    for g in gs[:CAP]:
        print(show(g))
    left_groups += len(gs[CAP:])
    left_lines += sum(g.get("count", 0) for g in gs[CAP:])
print(f"\nnot shown: {left_groups} events, {left_lines} lines; lessence --format json lists them all")
