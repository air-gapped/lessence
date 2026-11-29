# Roadmap

Each stage ends on what an agent can do, with the check that decides it.
The product-manager skill keeps this file true.

lessence filters a log down to its distinct messages, so an agent knows
what to search for. Every feature is judged by one test: does it help the
agent choose its next search? A line never hides a second kind of message,
and lessence never interprets.

## Stage 1 (current): the map tells the truth

Every line of the map is one event, every word of it holds for every
member, and its count is that event's count. A map that lies is worth less
than no map, so this comes before speed and before usefulness. Check: an
over-fold hunt on examples/originals, with ground truth by shell, finds no
line that holds two events; value-eval false counts that equal one group's
count are 0. (2026-11-28: one over-fold found by the eval and fixed in
b26ddbd, also present in v0.9.0. The hunt ran on 2026-11-29: 36 of 82 originals
hold two kinds of message in one line, mostly a state word in a slot; the fix is
docs/decisions/lessence-c1p4.md.)

State 2026-11-29 (last PM session): scripts/fold-hunt.py finds over-folds in
about 20 s and writes each as a failing ##TODO lessence-c1p4 block in
tests/fixtures/fold_regressions.log (45 so far, made by code from the real
lines). scripts/value-hunt.py reads each log through lessence's own
replacements and finds values lessence does not recognise yet, each printed on
a line of its own, leaving out splits lessence makes on purpose (anchors, which
--explain names); it wrote 26 failing ##TODO lessence-99ra blocks the same
way. Next: lessence-2fo1, then lessence-c1p4 from the parked stash, then
lessence-99ra; when each lands, rerun both hunts and scripts/threshold-sweep.py
and post them on lessence-un52.7. Landed and still to be judged by the PM:
lessence-xs1f (b34bed9), lessence-xnt5 (6d02a30).

## Stage 2: the map helps

An agent that runs lessence first and then searches the raw log answers
better than one that only searches, or as well at clearly lower cost.
Check: make value-eval on the ten-log bank, S beats R and C on score with no
more false claims (2026-11-28, 65e8664: a tie inside the noise, S 5.25 to
R 5.42 of 6, with about 40% fewer tool calls; R already scores full marks on
86% of the questions, so the bank needs harder questions).

## Stage 3: right by default

An agent that never reads --help gets the full map and the way back to the
raw lines. Check: value-eval with the Haiku pass shows the same S over R
gain as Sonnet.
