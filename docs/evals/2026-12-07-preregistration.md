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
  (7-day journal, rook-ceph, harbor, vllm; their 4-question banks) and three failed public CI jobs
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

## Addendum A: freeze (2026-12-07, before the test run)

| Item | Value |
|---|---|
| L binary | sha256 `75df12bbd0f84a313abbe7f8420dad744fd2aac0fbbbd694a88fe10f23edf61f`, reports `lessence 0.9.0 (709b3d7f8-dirty)` |
| L source | commit 709b3d7 plus the working-tree diff of `src/`, `tests/`, the skill and `docs/format-json-schema.md` (patch sha256 `8ad279c976fe0268c07f29eb952eada7af39a9744874aa6310617fbeccf03827`); no product file is newer than the binary. That diff is committed on this branch once `make gate` passes on it; the commit cannot precede the run because the pre-commit hook requires a gate pass |
| L0 binary | sha256 `7307ce8930552dee3d69f69ff4229f8bf3c5cfd6b380bdf1efb3e8b4de4d9976` (unchanged) |
| C guide | `scripts/value-eval/guide-c.md`, sha256 `41101abf78da49083c95403bfae4ca5b0051c34aaf71e6f3892e659449fa5dd4` |
| Harness | `scripts/eval-2026-12.py` as committed with this addendum; imports `scripts/value-eval.py` (sha256 `1b82a2a7…8e05`) |
| Claude Code | 2.1.337 |
| Test bank | 10 logs: ci_duckdb, ci_ruff, ci_scipy, loghub_mac, loghub_openstack, loghub_thunderbird, lab_journal, lab_wikijs, lab_fr24, lab_sglang. Hash list of every log, questions.md, key.md and verification.json (40 files): sha256 `76cc929444bdb6696b54af2cbbbac5af8251a84703116edb1a4f8bc28ec573dc`. Private; not published |
| Command | `scripts/eval-2026-12.py --bank <test bank> --out <dir> --arms R,L,L0,C --bin L=<L> --bin L0=<L0> --runs 5 --jobs 2`, one invocation for all arms, then `--analyze` |

The dev set's last round (dev5, R vs this L, 7 logs × 3 runs) read D = −0.006, t-interval [−0.052, +0.040], token ratio 0.61 [0.48, 0.76]: dev only, tuned on, not a result.

## Addendum B: method review and fixes (2026-12-07, before the test run)

An independent agent with no stake read this file, the harness, the briefs, the dev runs and the
test bank (reporting on the bank only in aggregate). It found 6 blockers and 10 smaller issues.
Each is listed with what was done. Where a fix changes sections 1–9, this addendum takes precedence.

| # | Finding | Severity | Fix |
|---|---|---|---|
| 1 | Solvers ran as the same user and could `find` the bank (key.md), other runs and transcripts; a dev run found an old copy of its log that way | blocker | Every solver and scorer now runs in a bubblewrap sandbox: home, /tmp, /var/tmp and /run/user are empty except the run's own environment, working directory, binary directory, system-prompt file and the Claude Code install. Smoke test: `find /` for key.md, questions.md and transcripts finds nothing |
| 2 | `redact()` left arm tells (`L1–L2` ranges, "504x", "map"); a 4-rule regex told R from L in 93% of dev answers | blocker | Line references and counts are put in one form (`line N`, `lines A–B`, `N times`); "map", "template", "section" and lessence's section names are neutralised. The same regex classifier now separates 1 of 63 dev answers. **Blinding is partial:** a blind LLM judge told summariser from plain in 19 of 30 redacted dev answers (63%), and the scorers' own `tool_guess` was right on 59.7% of 139 decided sets in dev4 and 67.1% of 70 in dev5 (p ≈ 0.02 against chance). The remaining tell is citation density, which cannot be removed without removing evidence some keys ask for. The test scorers' guess accuracy is reported with the results |
| 3 | Two test logs were from components already in lessence's corpus (rancher, postgres) | blocker | Replaced by two fresh lab pod logs of components not in the corpus (`lab_fr24`, `lab_sglang`), keyed by a new blind writer. The Loghub-2.0 systems (Mac, OpenStack, Thunderbird) had their 2k samples scored for fold accuracy in commit c336fa6; no rule of this branch was tuned on them. That is a declared deviation from section 3 |
| 4 | The decision rule's rows could overlap | blocker | Precedence: **Worse**, then **Better**, then **Equal with clearly fewer tokens**, else **No difference shown**. The token ratio that decides is the total-token ratio; cost-weighted is reported beside it |
| 5 | L adds the skill as a system prompt; R adds nothing, so the tool and the advice are confounded | blocker | The estimand is stated: lessence as shipped, binary plus its own skill text forced into the prompt. A fourth arm **C** (raw tools plus a 1 KB tool-free method guide as system prompt, `scripts/value-eval/guide-c.md`) is added as a secondary comparison (C vs R, L vs C) |
| 6 | The token ratio dropped failed runs (no result event, 0 tokens) | blocker | A run without a result event counts with input and cache usage summed over its assistant messages and output estimated from the text it wrote (stream events under-report output); such runs are flagged `usage_partial` and counted in the results; every run counts |
| 7 | Retries re-rolled timeouts and model errors | should-fix | Only an infrastructure failure (the model produced no message: transport, rate-limit or overload error, with or without an error result event) is retried, at most twice. A timeout or an error after the model started is final: its answer is scored as given (usually none, 0); a timeout counts 1,800 s |
| 8 | A percentile bootstrap over 10 clusters gives intervals that are too narrow | should-fix | **Primary interval: 95% t-interval over the per-log mean differences (df = logs − 1).** The cluster bootstrap and the sign-flip p are reported as secondary. The token ratio's interval is the t-interval on per-log log-ratios |
| 9 | Two scorers of the same model are not independent; raw agreement overstates reliability | should-fix | Scorer 2 is now a different model (Sonnet 5.5, effort high; scorer 1 Opus 5.5). Cohen's kappa is reported. Before the run, two agents that saw no answers re-proved every test key item by shell: 13 of 80 key items fixed, 0 questions dropped (`verification.json` per log). False-claim counts are reported as low-reliability |
| 10 | Batches did not balance arms; dev2 graded L alone | should-fix | Batches are stratified by arm (round-robin, then shuffled). Dev rounds that graded arms apart are not compared with each other |
| 11 | The open count and rare questions (Q5, Q7) resemble what lessence prints | should-fix | Declared. A sensitivity line without Q5 and Q7 is reported, and the verdict is read with the per-type results |
| 12 | The question writers might have used lessence (a global hook advertises it) | should-fix | Checked: the transcripts of the fetcher, the 12 bank writers and the 2 key verifiers contain 0 lessence invocations |
| 13 | The dev binary was built from a dirty tree | should-fix | The test-run L binary is built from a clean commit, named in addendum A with its sha256 |
| 14 | Scorer verdicts and R runs were not validated | should-fix | A verdict must hold exactly one grade in {0, 0.5, 1} per question for every set, or it is rejected and retried. An R or C run that called lessence is flagged `contaminated` and reported |
| 15 | "Usable log" was undefined | note | A question the blind verifier marks "drop" is excluded from every number for every arm; a log with fewer than 6 of 8 remaining questions is excluded. None was marked. Tested on a dev bank with an injected mark |
| 16 | Ceiling effects limit power | note | Declared: dev per-log SDs suggest an interval half-width of roughly 0.04–0.09 with 10 logs; a true difference below about 0.05 will likely read "no difference shown" |

Also recorded:

- **Leaks to the builder.** Two writer reports (lab journal, scipy) and one verifier report said a few
  words about what their keys contain. Writers and workers shared one scratch folder for a while, so
  test-related helper files sit there; the builder did not open them. No lessence change after this
  point targets those shapes.
- **Arms in the test run:** R, L, L0, C, 5 runs each (200 solver runs).

### Second review pass (same day, a fresh agent, before the test run)

| # | Finding | Fix |
|---|---|---|
| 1 | Stratified batches still let one arm fill a batch (round-robin then strided split) | Contiguous chunks of the round-robin order: over 2,000 seeds of 4 arms × 5 sets, no batch differs by more than 2 sets between arms |
| 2 | The fallback token count for runs without a result event under-counted output about 50× | Output estimated from the written text; `usage_partial` flag and count in the analysis |
| 3 | A rate-limit error with an error result event was not retried; `failed` could be unset for an error run | Retry whenever the model produced no message; `failed` derived from the returned text |
| 4 | Holm correction for the per-type results was promised but missing | Holm-adjusted sign-flip p per type (`per_type_p_holm`); per-type intervals are unadjusted and say so |
| 5 | Dropped questions were untested, left in arm means and kappa, and verification.json was not hashed | Fixed and tested (see row 15 above); verification.json is in the frozen hash list and in `meta.json` |
| 6 | "Same tools" is wider than section 2 says: auto mode let solvers in every arm run python3, node, cat, loops | Declared: every arm had a general shell inside the sandbox (the listed commands are pre-approved, others ran without a prompt). The arms remain identical in this |
| 7 | The blinding claim was overstated | Restated as partial, with the scorers' guess rates (row 2 above) |
| 8 | Sandbox: host /mnt and /media readable, host process list visible | `--tmpfs` over /mnt, /media, /run/media and `--unshare-pid`; smoke test: both empty, 9 processes visible |
| 9 | Kappa is unweighted | Quadratic-weighted kappa reported beside it |
| 10 | Resumed runs skip scoring of logs already scored | All arms run in one invocation (addendum A) |

Workstation load: a peer session asked at 21:40 to keep heavy jobs at 2; the test run uses `--jobs 2`.
