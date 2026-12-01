---
status: in force
owner_decided: Busy and Reject are two events (2026-11-28); a slot is judged by counting its distinct words across the log (2026-11-29); a quoted name is a slot like any other (2026-11-29); the cutoff stays at 6 (2026-11-30); same name, different number folds with each copy counted (2026-11-30); a number that names an action stays apart (2026-12-01)
open: none
evidence: scripts/fold-hunt.py scripts/plant-probe.py scripts/value-hunt.py scripts/slot-census.py
---

# A slot folds only when it holds many different words

For lessence-c1p4. What the owner decided, and what is still open, are kept apart below.

## The problem

Two lines that differ in one plain word are either two events or one event with a varying value:

```
systemd: Starting containerd     two events: split
systemd: Stopping containerd

Invalid user admin               one event, two users: fold
Invalid user oracle
```

The word's shape cannot tell these apart.

## Decided by the owner

1. "Server Busy" and "Server Reject" are two events (2026-11-28).
2. lessence tells the two cases apart by counting how many different words a slot holds across the whole log: a few words that recur are events and split into one line per word, each with its own count; many words are values and fold into one line with the values listed. This was chosen on 2026-11-29 from three options (one line per plain word; fold only after `key=` or `key:`; count), on the condition that established tools do the same. The ones that do: IPLoM, Brain and KELP judge a position by its number of distinct values, and PII tools weigh context over word shape. Drain, which folds any one-word difference, has an open report of "VM Started" and "VM Paused" folded into one line.
3. "failed to start \"cache\"" and "failed to start \"db\"" are two events (2026-11-29). A quoted value is a slot like any other: the count applies to it, and it does not fold on its quotes alone. Paths, namespaces and other recognised value shapes still fold.

When in doubt, split: an over-fold is the worst failure.

4. The cutoff is 6: a slot with 6 or fewer different words splits, one with more folds (2026-11-30, chosen from the census below).

5. Same name, different number: lines whose slot names copies of one program that differ only by their number (`osd.1` and `osd.4`, the Ceph daemons for disks 1 and 4; `worker-3` and `worker-7`) are the same message from different copies. The slot folds into one line, and the line below it lists each copy with its count (`osd.4×32|osd.1×6`), so no copy is hidden. When the name itself differs (`osd.1` and `mon.a`, two different programs), the rule does not apply and the count decides (2026-11-30). Established parsers label it the same way: the Loghub templates fold such names (`no longer served by node node-<*>`, `Starting executor ID <*> on host <*>`), and the variable categories Loghub-2.0 labels by (Li et al., ICSE 2023) count object IDs and names as variables.

6. A number that names an action stays apart: `syscall=59`, `syscall=54` and `syscall=42` in an audit log name different system calls, so each keeps its own line, like "Started" and "Stopped". A number that only counts copies of one program (`osd.1`, `osd.4`, decision 5) folds (2026-12-01).

## Evidence for the cutoff

`scripts/slot-census.py` counts every one-word slot in the 82 original logs on a build from before this fix (so slots of every size are visible, 1,849 in all), and the decision model judges whether each slot's words are different events or names and values:

| Different words | Slots | Judged events |
|---|---|---|
| 2 | 1,208 | 475 (48% of those judged) |
| 3 to 6 | 418 | 30 (about 8%) |
| 7 to 10 | 83 | 3 |
| 11 to 20 | 54 | 0 |

The 3 event slots above 6 are two DHCP lines (`DHCPOFFER(br0)`), which the fix splits at the parenthesis, and kernel key types, which are names. A cutoff of 10 would fold no further event and split about 450 more lines of names across the 82 logs; a cutoff of 4 would leave 9 event slots folded. About 1 slot in 5 could not be judged, its word already a placeholder.

The cost of 6 is the other side. By the count alone, 713 slots of names or values with 2 to 6 words would split, about 1,270 extra lines over the 82 logs. On the build with the fix most of them fold anyway, through the value recognisers: 245 still split, about 390 extra lines in 19,470 printed (2%). Most of those are component names with no shape a recogniser could know (`configmaps`, `node_authorizer`); small numbers add about 50 lines. An under-fold costs lines, not truth (lessence-ij4y).

Liveness and Readiness probes, and GET and POST requests, split under any cutoff of 2 or more. That follows from the count; the owner was not asked about them.

## Consequence for the existing tests

The two lessence-87ko cases in tests/fixtures/fold_regressions.log expect the service lines as one group. They change with the fix, with a Truth-Layer-Change line naming this decision.
