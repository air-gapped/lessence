# Preregistration: does lessence help an agent answer log questions? (2026-12-07)

Written and committed before the first scored run of this study. Nothing in sections 1–9 changes after
that commit. Two addenda are declared in advance and are the only later additions: **A** freezes the
held-out bank (file hashes) and the binary under test; **B** records the independent method review and
the fixes it led to. Both are committed before the held-out run.

## 1. Question

On logs too big to read whole, does an agent that has lessence answer questions about the log correctly
more often than an agent with raw text tools only — or equally often with clearly fewer tokens?

The previous test of this (2026-12-06, `scripts/value-eval.py`, four logs, 5 runs per arm) found
raw tools 3.15 and lessence 2.92 of 4. This study repeats that criterion on a held-out set, with blind
dual scoring and a pre-stated statistic.

## 2. Arms

All arms: the same solver model (Claude Sonnet 5.5, effort medium), the same prompt, the same timeout
(1,800 s), the same isolated Claude Code harness (`scripts/value-eval.py` `run_claude`: empty config,
no MCP, no hooks, auto permission mode), the same tools: Read, Grep, Glob and Bash restricted to
grep, awk, sort, uniq, wc, head, tail, sed, jq, cut, ls, echo, printf, tr.

| Arm | Adds | Binary |
|---|---|---|
| **R** | nothing (raw tools only) | — |
| **L** | `lessence` on PATH, allowed in Bash; the binary's own `lessence --skill` text as appended system prompt | branch `eval/2026-12-07-ranked` at the commit frozen in addendum A |
| **L0** | as L | lessence 0.9.0 build 4a18475 (sha256 7307ce89…9976), the binary of the 2026-12-06 test |

Primary comparison: **L vs R**. Secondary: L0 vs R, L vs L0 (did this branch's change help).

## 3. Logs

- **Dev set** (iteration allowed, results reported only as dev): the four logs of the 2026-12-06 test
  (epyc journal, rook-ceph, harbor, vllm; their 4-question banks) and three failed public CI jobs
  (rust-lang/rust, nodejs/node, pytorch/pytorch) with 8-question banks.
- **Held-out test set**: 10 logs (at least 8 must be usable), fetched by a separate agent: 3 failed GitHub
  Actions jobs from public projects not in the dev set, 3 Loghub-2.0 full logs (systems not used in
  lessence's earlier Loghub checks), 4 fresh logs from the owner's lab (3 Kubernetes pod logs of
  components not in lessence's corpus, 1 systemd journal). Every log has at least 3,000 lines.
- The builder (the session that changes lessence) never opens a test log, its questions, its key, or
  any test answer before the final run; it sees only names, kinds, line counts and hashes. No lessence
  rule is tuned on a test log. Private lab logs and their banks stay out of the repository; only their
  hashes are published.

## 4. Questions and keys

Written per log from the raw log only, by a separate agent that never runs lessence or sees its output
or the branch. Each log gets 8 questions, two of each type, in this order:

| # | Type | Form |
|---|---|---|
| 1–2 | root-cause | why something failed / what caused the most serious problem |
| 3–4 | change | what started, stopped, restarted or burst, and when |
| 5–6 | count | how many / which (counts of an event kind; which tests, pods, hosts) |
| 7–8 | rare | rare events that matter |

Odd-numbered questions are open (an operator's words, no keyword to search for); even-numbered ones are
specific to the log but contain no answer string. The key gives 1–5 checkable key items per question,
a 0 / 0.5 / 1 rule and the shell commands that prove each item. The exact brief the writer receives is
in appendix 1.

## 5. Scoring

- Each answer is passed through `redact()` in `scripts/eval-2026-12.py` (removes tool names,
  lessence's count and placeholder notation, timeline glyphs, and rewrites `L<n>` as "line n"), then
  shuffled with the answers of all arms for that log and graded in batches of at most 8 sets.
- **Two independent scorers** (Claude Opus 5.5, Read/Grep/Glob and the same text tools) grade every set,
  each with its own shuffle and batching, against the key, settling disagreements with the key by shell on
  the log. They see no arm label, no transcript and no tool-call summary.
- Per question: 0, 0.5 or 1. A run's question score is the mean of the two scorers. Scorer agreement
  (identical grade) is reported.
- False claims (facts the log contradicts) are counted per set, averaged over the scorers.

## 6. Runs and analysis unit

- **5 runs per arm per log** (test set: 10 logs × 3 arms × 5 = 150 solver runs).
- **Intention to treat:** an L run that never runs lessence still counts. A run with no answer after two
  retries of an infrastructure failure scores 0 on every question. No run, question or log is excluded
  after the fact; key errors the scorers report are listed with the results.
- Per question: the mean over its 5 runs per arm. The analysis unit is the question; questions are
  clustered by log.

## 7. Metrics and statistic

- **Primary: D = mean over test questions of (score L − score R)**, on a 0–1 scale per question.
  95% interval: cluster bootstrap over logs (10,000 resamples, percentile), as implemented in
  `compare()` / `boot_ci()` of `scripts/eval-2026-12.py`. Also reported: a two-sided sign-flip
  permutation p over per-log mean differences.
- **Tokens:** total tokens processed per run (input + output + cache write + cache read, from the
  solver's result event). Ratio L/R = geometric mean over logs of mean tokens L / mean tokens R, with the
  same cluster bootstrap interval. Also reported: cost-weighted tokens (input + 5×output + 1.25×cache
  write + 0.1×cache read).
- Per question type: D per type with its interval, reported for all four types (exploratory: a type is
  called different only if its interval excludes 0 after Holm correction over the four types).
- Secondary: false claims per run, seconds, tool calls, L vs L0, L0 vs R.

## 8. Decision rule (fixed now)

| Outcome | Condition |
|---|---|
| **Better** | lower bound of D's 95% interval > 0 |
| **Equal with clearly fewer tokens** | lower bound of D ≥ −0.05 **and** upper bound of the L/R token ratio ≤ 0.80 |
| **Worse** | upper bound of D < 0 |
| **No difference shown** | anything else — reported as "lessence is not shown to help" |

Only the first two count as a pass. The verdict is stated with D, its interval and the token ratio,
whatever they are.

## 9. Procedure and separation

1. Dev iteration: the builder changes lessence on the branch and runs `scripts/eval-2026-12.py` on
   the dev set (any arms, any number of runs). Dev numbers guide the work and are reported as dev only.
2. Freeze: the branch commit and binary sha256 for L, and the test bank's file hashes, go in addendum A.
3. Method review: a fresh agent with no stake reads this file, the harness and the briefs, and looks for
   bias or leakage. Findings and fixes go in addendum B, before the test run.
4. Test run, once: `scripts/eval-2026-12.py --bank <test bank> --arms R,L,L0 --runs 5`, then
   `--analyze`. The analysis output (`analysis.json`) is reported as is.

## Appendix 1: the question writer's brief (verbatim)

```text
## Question bank format (follow exactly)

For each log write two files next to it: questions.md and key.md.

questions.md: exactly 8 numbered questions, two of each type, in this order:
1-2 [root-cause]  why something failed or what caused the most serious problem, with its evidence
3-4 [change]      what changed over the time the log covers: when something started, stopped, restarted or burst, with times
5-6 [count]       how many / which: counts of a kind of event, which tests/pods/hosts/components were affected
7-8 [rare]        rare events (seen once or a few times) that matter for understanding the log
Question 1, 3, 5, 7 are open, in the words an operator who has NOT read the log would use
(e.g. "Why did this CI job fail?", "What are the distinct error and warning kinds and how often does each occur?",
"What changed over the time this log covers, and when?", "Which rare events matter for diagnosis?").
Questions 2, 4, 6, 8 are specific to this log: they may name a component, a time window or a kind of event that a
reader of the first screenful of the log would know about, but they never contain the answer string or a grep
needle that only someone who already found the answer would know.
Every question must have a definite answer in the log. Write the questions as plain text, with the type tag in brackets
at the start of each question line.

key.md: for each question: the answer; 1-5 KEY ITEMS (the facts an answer must contain, each checkable: a count with a
tolerance such as ±10%, a timestamp to the minute, a name, a line number range); a scoring rule (what earns 1, 0.5, 0);
and the shell commands (grep/awk/sort/uniq/wc/python) that prove each key item, with their output. Also list
"Decisive lines:" with the log line numbers that prove the answer. Verify every count by shell; never estimate.

Rules: work only with standard text tools and python on the raw log. Do NOT run or install `lessence` or any other log
summariser, clustering or "log essence" tool, even if one is on PATH, and do not read anything under ~/projects/lessence
except this brief. Never copy a key into questions.md. Do not mention any tool in the questions.
```

## Addendum A: freeze (to be filled before the test run)

## Addendum B: method review (to be filled before the test run)
