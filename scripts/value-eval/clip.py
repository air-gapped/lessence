#!/usr/bin/env python3
"""Eval material (bead lessence-w690), not product code: clip each line of
stdin in place at N characters, saying how much was cut."""
import sys

n = int(sys.argv[1]) if len(sys.argv) > 1 else 400
for line in sys.stdin:
    line = line.rstrip("\n")
    if len(line) > n:
        line = f"{line[:n]} …[clipped {len(line) - n} chars]"
    print(line)
