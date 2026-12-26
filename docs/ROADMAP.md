# Roadmap

Each stage ends on what an agent can do, with the check that decides it.
The product-manager skill keeps this file true.

lessence filters a log down to its distinct messages, so an agent knows
what to search for. Every feature is judged by one test: does it help the
agent choose its next search? A line never hides a second kind of message,
and lessence never interprets.

## Stage 1 (passed 2026-12-01): the map tells the truth

Every line of the map is one event, every word of it holds for every
member, and its count is that event's count. A map that lies is worth less
than no map, so this comes before speed and before usefulness. Check: an
over-fold hunt on examples/originals, with ground truth by shell, finds no
line that holds two events; value-eval false counts that equal one group's
count are 0. (2026-11-28: one over-fold found by the eval and fixed in
b26ddbd, also present in v0.9.0. The hunt ran on 2026-11-29: 36 of 82 originals
hold two kinds of message in one line, mostly a state word in a slot; the fix is
docs/decisions/lessence-c1p4.md.)

State 2026-12-26. Bug fixes only. Status classes stay apart: lines that differ only in 2xx, 3xx, 4xx or 5xx are one line per class with its own count, so failures no longer hide among successes in an access log (lessence-kuhg, decision lessence-c1p4). --distill --anonymize also replaces host names inside paths and URLs and names with underscores, and refuses the log when a replaced name still stands there with an escaped dot (lessence-khdc). A key=value slot no longer takes a closing quote or bracket that belongs to the text around it: msg="up port=80" shows port=<KEY_VALUE>" with its quote (lessence-y6lb). A host name in quotes or brackets with its port outside ('name.example.io':443) is a host and a port like name.example.io:443, so such lines fold into one event; quoted map keys with a number do not count (lessence-cbw7). A Windows path starts only where a word starts, so "trace:" before an escaped newline keeps its last letter (lessence-tt54). A clock with unpadded fields and a zone, "2026-7-9 21:9:53 UTC", is a time like any other (lessence-99ra, first of ten). A family of lines that differ in one word folds also when its first line is too unlike the others to host it: up to seven hosts are tried, the event keeps its earliest line, and --distill keeps the lines that supplied the first seven words, so that the copy folds too (lessence-s2fh). Earlier, 2026-12-24: a second performance series landed: timestamp formats are compiled only when a line can hold one, a line comparison stops at the first word that rules the join out and keeps its word boundaries for the next comparison, and the address, hash and duration searches are skipped on lines without the characters they need. At the cumulative gate distilled kubelet uses 21.6% fewer instructions than 4814a4a and 24.2% fewer than v0.9.0, with 0 of 82 goldens changed; default output is byte-identical on all 82 distilled and all 82 original logs. Three fixes landed with it: --max-lines on an open pipe stops as soon as one more byte arrives instead of waiting for a whole further line; a stamp with an hour-only offset (+02, -03) is compared on the UTC clock like +02:00, so it no longer counts as a stamp without a zone; and a JSON record's own level wins over a klog stamp quoted in its message. The speed floor now applies to the tagged v0.9.0 build as well as to its version bump. For seven or more values, the default VARIES list shows the status classes in the record and the three most frequent other values, then counts the rest. The record keeps every value for slots with up to 64 distinct values (lessence-08ij). Next: bug fixes only. Open: whether a JSON record that states no level of its own should take one from its message or a nested field, as it does today; and the open items of 2026-12-13 below.

Earlier, 2026-12-13. A performance series landed (ab87f5a): 17 commits from one review branch and six smaller branches cut repeated scans, temporary buffers and copies in normalizing, matching and report writing. At the cumulative gate distilled kubelet uses 20.2% fewer instructions than 93e9418 and is 4.4% faster than v0.9.0. On the large originals, single-threaded, instructions fell by 26% to 67% and wall time by 16% to 66% (GitLab 34.0 s to 11.4 s), with lower peak memory on every log; default and --no-report output stayed byte-identical on all 164 inputs for the performance part. Seven output bugs found during the series were fixed in the same landing: distinct JSON executables no longer share a group, mixed-case method and status keys and UTF-8 route text are kept, a burst's second is inside its shown window, 14-digit compact timestamps compare, a headline no longer denies a burst confined to errors and warnings, and framed coverage counts records consistently. 15 of 164 default outputs change, all from the time fixes. The owner retired the 25% allowance (cos-azqf): the gate now fails any change that leaves lessence slower than v0.9.0, on the distilled kubelet instructions it already measures (docs/decisions/lessence-perf-floor-v0.9.0.md; a clone without tags sets RELEASE_BASE=d29f354), and it reads perf's instructions:u spelling as well as instructions/u. The three fixes left on their branches then landed by owner decision, each through the gate at 4.43% to 4.45% faster than v0.9.0 with 0 of 82 goldens changed: anonymized ULIDs start with 0 to 7, so the next pass recognizes them; the short overview's header says it prints in group ID order with errors and warnings selected first and entries over several lines; and help, README and skill say that --no-report also waits for the end of input, recommending a finite snapshot instead of tail -f (the q9k0 decision gets a dated correction, not a rewrite). Next: bug fixes only. Open: the anonymizer still regenerates generic IDs (req=, id=, JSON "id") as hex or, at 26 characters, as ULIDs instead of keeping their own characters; a live mode; what the speed floor is after the next release; make release-check against v0.9.0 before any release. The README rewrite (docs/readme-maintenance, c0dbdf4) still waits as before.

Earlier, 2026-12-11. A log with thousands of distinct events no longer folds in quadratic time (8bba5bf): past 512 groups a line is compared only with the groups that share enough of its rarest tokens, so the 300,000-line Loghub BGL log folds in about 11 s instead of about ten minutes, with output unchanged on all 82 distilled corpora and slower by 0.45% at the gate. Next: bug fixes only, no new features. Two changes wait for the owner's review, unpushed: a README rewrite for first-time readers (local branch docs/readme-maintenance, c0dbdf4, which moves the eval numbers to docs/evals/agent-evals-2026-12.md), and CLAUDE.md's "~20 s warm" for make ci, which measured 57.4 s on 2026-12-01 and 124 to 198 s on a loaded machine on 2026-12-11. The serde_json advisory is closed: main has 1.0.157 and cargo deny reports advisories ok. A budgeted variant of the default output (branch plus/evidence-first) was tested and not adopted.

Earlier, 2026-12-08 (branch eval/2026-12-07-ranked-pub, not merged). The default output becomes a ranked complete map on stdout, no side file: a headline (dominant events, errors, busiest moments), then errors, warnings, changes over time (new, stopped, burst per source stream), rare, frequent and one-off runs, each line with a 12-cell timeline; the skill asks agents to check every number, time and absence with one batch of grep. In the preregistered December eval (docs/evals/2026-12-07-preregistration.md; 10 held-out logs, 4 arms × 5 runs, two blind scorers) it was as accurate as raw tools (+0.018 of 1, 95% interval −0.034 to +0.070) with 31% fewer tokens (ratio 0.69, upper bound 0.808 against a preregistered 0.80): no difference shown. Released 0.9.0 and a plain reading guide also matched raw tools. Slower by 0.88% at the gate. Waits for the owner: merge or not. Earlier, 2026-12-05: JSON record lines now get a key map (lessence-qyf5, 66c6149, c18abb1): one line per kind of record, each key with its values and counts when it holds 6 or fewer, else how many values it holds; Tetragon's map is 93 KB instead of 10.4 MB. The value eval now runs agents in auto mode, as they really run; there, on the full bank at 66c6149, lessence scored 5.53 of 6 against 5.78 for raw tools, with 10% fewer tokens. In the runs it lost, the key map hid rare values (fixed in c18abb1, rerun on the JSON logs next) or the map was too long for the agent's tool to show (Fedora journal, 566 KB, open). Earlier: a word position with 6 or fewer different words splits into one line per word (lessence-c1p4), also when the word is glued to a value by + # & ? : / * ~ % or a backtick (lessence-h9fu, lessence-l5cb), and a number after key= that names an action keeps its own line. Together slower by 19.4% since v0.9.0 (gate at 09d16d7), accepted because each fixed a false line; the owner raised the limit to 25% on 2026-12-03 (5.6% left), as room for fixes, not a goal.

Where the check stands:

1. Planted test (rerun at 2b22ab2): 66 of 58,060 planted words stay hidden, none of them a hidden event. Each sits in a slot that holds more than 6 different words, so the rule folds it: 61 are listed in the slot's words, and 5 sit in slots of more than 64 words (user names, Kubernetes kinds), past what the JSON lists. --format json now lists every word of a folded slot up to 64.
2. Agent test (rerun at cd745cc): no false number printed by lessence and no event split over lines behind any wrong count. The SSH log's wrong counts are gone (0 false claims). Six wrong counts on other logs came from agents reading only part of the map or taking one of several lines they should have added.

Since the agent test: a pod name or request route shown as a placeholder is listed in the variation (lessence-ysp9), and a value holding a protected request route prints the route instead of an internal marker that 21 corpora printed (lessence-s744). A probe timeout after a command flag now splits like key=N (lessence-19te).

Left as it is on purpose: a three-word user name on the SSH log prints on its own line (16 lines), because folding a run of words could hide an event written as words (lessence-l8rm).

Stage 1 passes when the planted test finds no real hidden event and the agent test gives no wrong count of this kind.

## Stage 2 (passed 2026-12-04): the map helps

An agent that runs lessence first and then searches the raw log answers
better than one that only searches, or as well at clearly lower cost.
Check: make value-eval on the ten-log bank, S beats R and C on score with no
more false claims (2026-11-28, 65e8664: a tie inside the noise, S 5.25 to
R 5.42 of 6, with about 40% fewer tool calls; R already scores full marks on
86% of the questions, so the bank needs harder questions). 2026-12-01 at cd745cc: S 5.22, R 5.28, C 5.33 of 6, inside the noise; S used about half the tool calls of R (15.5 to 29.0) and about a third fewer tokens. The leading cause of S's wrong counts is a map read only in part (saved-output previews, head).

2026-12-03: 19 of the 60 questions replaced by harder ones written by shell without lessence (an agent with shell alone had scored full marks on them), and the fixes the losses pointed to landed: the variation line counts the most frequent values (lessence-ae5e), a WARNING: line and a JSON record behind a pod prefix carry their level (lessence-dgbi, lessence-85zt), an exit status is not printed as an HTTP class (lessence-8w8f), and the skill says a saved preview is not the map. Two runs on the new bank, both passing the bar:

| Run | S | R | C | false claims S / R / C | tool calls S / R / C |
|---|---|---|---|---|---|
| 2a8285a | 5.30 | 5.18 | 5.18 | 1.17 / 1.70 / 1.27 | 21.3 / 40.7 / 37.8 |
| 09d16d7 | 5.43 | 5.35 | 5.28 | 1.07 / 1.97 / 1.60 | 21.9 / 37.3 / 38.3 |

The score lead is inside the run-to-run noise (per log S wins 4, ties 2, loses 4 against R in the second run), so the stage passes on its second clause: as good an answer with about 40% fewer tool calls, a fifth fewer tokens and the fewest false claims of the three. A multi-megabyte map (k8s_tetragon, 9.9 MB, lines of 25 KB) still cannot be opened by an agent's file reader; that is stage 3.

## Stage 3 (current): right by default

An agent that never reads --help gets the full map and the way back to the
raw lines. Check: value-eval with the Haiku pass shows the same S over R
gain as Sonnet.
