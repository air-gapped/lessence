---
status: in force
owner_decided: Busy and Reject are two events (2026-11-28); a slot is judged by counting its distinct words across the log (2026-11-29); a quoted name is a slot like any other (2026-11-29)
open: the cutoff where a few words end (6 is a proposal, not yet checked)
evidence: scripts/fold-hunt.py scripts/plant-probe.py scripts/value-hunt.py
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

## Not decided: where "a few" ends

The cutoff is open. The PM proposed 6: a slot with 6 or fewer different words splits, one with more folds. Brain uses a value between 2 and 6, tuned per log. No run has yet checked 6 against the original logs. Before the fix lands, the over-fold hunt (lessence-un52.3, which found state words folded in 36 of 82 logs) and the value hunt must show, for the chosen cutoff, that every state-word case splits and that user names, IPs and pod names still fold. The cutoff and that evidence then go here.

Liveness and Readiness probes, and GET and POST requests, split under any cutoff of 2 or more. That follows from the count; the owner was not asked about them.

## Consequence for the existing tests

The two lessence-87ko cases in tests/fixtures/fold_regressions.log expect the service lines as one group. They change with the fix, with a Truth-Layer-Change line naming this decision.
