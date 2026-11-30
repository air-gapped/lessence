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

State 2026-12-01. Done so far: a word position with 6 or fewer different words splits into one line per word (lessence-c1p4), and a word glued to a value by + # & ? or inside quotes splits too (lessence-h9fu). Together slower by 17% since v0.9.0, accepted because each fixed a false line.

Where the check stands:

1. Planted test: a word changed in a real log should show in the output. 344 of 59,430 changes stay hidden; checked one at a time, 11 are real (a word glued to a value by ` / * : ~ % ") and about 281 are the test's own fault (it changes several lines of one family at once).
2. Agent test: agents answering questions with lessence gave 7 wrong counts. On the SSH log one event is split over several lines and the agent took the biggest line as the total.

Working on, in order:

1. lessence-2uqi: fix the planted test, so its number means what it says.
2. lessence-l5cb: fix the 11 real hidden events.
3. lessence-ij4y: one event split over several lines, which led to the wrong counts.

Stage 1 passes when the planted test finds no real hidden event and the agent test gives no wrong count of this kind.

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
