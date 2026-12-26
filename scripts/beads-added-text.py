#!/usr/bin/env python3
"""Print the text a change adds to the issue export, as "file<TAB>line" lines.

The export holds one bead per line, and br may rewrite every line on a flush
(a field dropped or reordered) without changing any bead. A line-based diff
then reads every bead as added, and old text that was published long ago is
judged again. This compares bead by bead: only the text of a field a change
gives a new value, minus text that field already held, counts as added.
Fields that are bookkeeping (source_repo_path, timestamps) are not text.

  beads-added-text.py OLD NEW   each a git object name, e.g. HEAD:.beads/issues.jsonl
                                or :.beads/issues.jsonl (the index); a missing
                                OLD counts as empty
"""
import json
import subprocess
import sys

import script_limits  # noqa: F401  memory ceiling for scripts that start commands

PATH = '.beads/issues.jsonl'
NOT_TEXT = {'source_repo_path', 'source_repo', 'created_at', 'updated_at', 'closed_at',
            'owner', 'created_by', 'assignee', 'author'}


def load(obj):
    r = subprocess.run(['git', 'cat-file', '-p', obj], capture_output=True, text=True)
    if r.returncode != 0:
        return {}
    beads = {}
    for line in r.stdout.splitlines():
        if line.strip():
            d = json.loads(line)
            beads[d.get('id')] = d
    return beads


def strings(v):
    if isinstance(v, str):
        yield from v.splitlines() or ['']
    elif isinstance(v, dict):
        for k, x in v.items():
            if k not in NOT_TEXT:
                yield from strings(x)
    elif isinstance(v, list):
        for x in v:
            yield from strings(x)
    elif v is not None:
        yield str(v)


def main():
    old, new = load(sys.argv[1]), load(sys.argv[2])
    for bid, bead in new.items():
        before = old.get(bid, {})
        for field, value in bead.items():
            if field in NOT_TEXT or before.get(field) == value:
                continue
            had = set(strings(before.get(field)))
            for s in strings(value):
                if s not in had:
                    print(f'{PATH}\t{s}')


if __name__ == '__main__':
    main()
