# Preregistration: is lessence more accurate under a token budget? (2026-12-08)

Written and committed before any log of this study's test set is fetched and before the first test
run. Sections 1–9 do not change after this commit. Later additions are only the addenda declared in
section 9, each committed and dated before the step it describes; any other change is a dated
amendment that says why.

## 1. Question and hypothesis

The December 2026 outcome eval (`docs/evals/2026-12-07-preregistration.md`, result in
`docs/evals/outcome-eval-2026-12.md`) found lessence's ranked output as accurate as raw tools with
about a third fewer tokens (196k against 305k per run), with every arm near the ceiling (0.90–0.93).

**Hypothesis:** with a hard budget of **120,000 tokens per run**, an agent with lessence answers log
questions more accurately than an agent with raw text tools (R), and more accurately than an agent
with raw tools plus a plain log-reading guide (C).

## 2. Arms

As in the December eval (`scripts/eval-2026-12.py`): solver Claude Sonnet 5.5 at effort medium, the
same prompt, the same 1,800 s timeout, the same bubblewrap sandbox and isolated Claude Code harness, the
same tools (Read, Grep, Glob, Bash with the listed text tools pre-approved; auto permission mode, so
every arm has a general shell).

| Arm | Adds |
|---|---|
| **R** | nothing |
| **L** | `lessence` on PATH and allowed in Bash; the binary's own `lessence --skill` text as appended system prompt |
| **C** | `scripts/value-eval/guide-c.md` (a log-reading guide without tools) as appended system prompt |

## 3. The budget and how it is enforced

- Every arm's prompt states the budget (`CAP_PROMPT` in the harness): 120,000 tokens for the whole
  task, counting input (including context re-read each turn), cache write, cache read and output, and
  that tool use stops when it runs out, followed by one turn without tools for the final answer.
- The harness (`--cap-tokens 120000`) sums, per API call, the four token counts each assistant message
  of the stream reports (each message id once, its largest report). At the first call that brings the
  sum to 120,000 or more, it stops the run (SIGTERM to the process group, SIGKILL after 10 s).
- The stopped run then gets one call without tools (`--tools ""`): the task, the run's own work so far
  as text (what it wrote, each tool call, each tool result, in order) and the request for its final
  answer. A run under the budget ends normally and gets no extra call.
- Reported tokens are the whole run's, the final call included. The cut comes after the call that
  crosses the budget, so a run can exceed 120,000 by that call and the final call; the tokens at the cut
  and in the final call are reported per arm.

## 4. Logs

- **10 new held-out logs**, fetched by a separate agent after this commit: 3 failed GitHub Actions jobs
  from public projects, 3 full Loghub-2.0 logs, 4 fresh logs from the maintainer's lab (Kubernetes pod
  logs or system journals).
- **Never used before:** no log may come from a project, system or component that is in lessence's corpus
  (`examples/originals`, `examples/distilled`), in the December eval (dev: rust-lang/rust, nodejs/node,
  pytorch/pytorch, epyc journal, rook-ceph, harbor, vllm; test: duckdb, ruff, scipy, Loghub Mac, OpenStack
  and Thunderbird, lab journal, wikijs, fr24, sglang) or in the value-eval bank. Loghub systems also used
  in the corpus (HDFS, Apache, OpenSSH, Linux) are excluded.
- **Checked by the fetcher:** each name against those lists; the log's sha256 against every file in
  those sets; 200 random lines per log searched as fixed strings in those sets (reported as hit counts,
  and a log with more than 5 hits is replaced).
- **Size:** at least 5,000 lines and 400 KB, so that no arm can read it whole within the budget.
- The builder (this session) never opens a test log, question, key or answer before the analysis. It
  sees only names, kinds, line counts, sizes and hashes. Private lab logs and their banks stay out of the
  repository; only their hashes are published.

## 5. Questions and keys

- 8 questions per log, 2 each of root-cause, change, count and rare, odd-numbered open and even-numbered
  specific, written from the raw log only, by agents separate from the builder and the fetcher, with the
  brief of the December preregistration's appendix 1, unchanged.
- Then a blind verifier, a different agent, re-proves every key item by shell on the raw log and writes
  `verification.json` (fixes and drops) per log, as in December. None of them runs lessence.
- Before the first test run, the sha256 of every log, `questions.md`, `key.md` and `verification.json`
  is committed (addendum A).

## 6. Runs and scoring

- 5 runs per arm per log: 10 × 3 × 5 = 150 solver runs, in one invocation (`--jobs 3`).
- Intention to treat: every run counts, a stopped run with its final-call answer; a run with no answer
  scores 0. Infrastructure failures (no model message) are retried at most twice, as in December.
- The same two blind scorers as the December eval (Claude Opus 5.5; Claude Sonnet 5.5 at effort high),
  the same `redact()`, stratified batches of at most 8 sets, 0 / 0.5 / 1 per question; a run's question
  score is the mean of the two. Agreement, Cohen's kappa and weighted kappa are reported, and the scorers'
  guess of the arm.

## 7. Analysis

- **D(L−R) and D(L−C):** the mean over logs of the per-log mean difference in question score, paired by
  question within a log; **95% t-interval over the 10 per-log means** (df = 9), as `compare()` computes
  it. Secondary: cluster bootstrap interval, sign-flip p, per-type differences (Holm), the sensitivity
  line without the open count and rare questions.
- Tokens per arm (mean total; at the cut; final call), runs stopped by the budget per arm, false claims,
  tool calls, seconds.

## 8. Decision rule (fixed now)

**Pass** only if the lower bound of the 95% t-interval of D(L−R) is above 0 **and** the lower bound
of the 95% t-interval of D(L−C) is above 0. Anything else is **fail: not shown that lessence makes an
agent more accurate under a 120k budget**. Both conditions must hold, so no multiplicity correction is
applied to them. The verdict is reported with both differences, their intervals and the tokens per arm,
whatever they are.

## 9. Procedure, freeze and looks

1. This file is committed with the harness (`--cap-tokens`, commit dca5899) before any test log exists.
2. **Frozen build under test:** product files equal to main at bfea686 (the ranked default output);
   binary built from dca5899, `lessence 0.9.0 (dca589907)`, sha256
   `b0e364f76bb48e4508f6fac95f250f785708b6af1d5ed1a1858b0e703f3768af`. Harness sha256
   `b3b84637…6b37`, `value-eval.py` `d5a8e174…8b4d`, `guide-c.md` `41101abf…5dd4`, Claude Code 2.1.339.
   No product change during the study; any change is a dated amendment.
3. Fetch, write keys, verify keys (separate agents). Addendum A: bank hashes and the overlap checks.
4. Method review by a fresh agent with no stake, before the test run. Addendum B: findings and fixes.
5. One test run, then `--analyze`. The analysis output is reported as is.
6. **Looks:** every access to the test set is recorded in the study's `looks.md` with time, who and
   what (fetch, key writing, verification, review, the run, each analysis), and the count is reported
   with the result. The builder's own looks are names, counts, sizes and hashes only.
7. No release, no tag, no version bump.

## Addendum A: bank and freeze (2026-12-08, before the method review and the test run)

| Log | Kind | Source | Lines | Bytes | sha256 | Overlap hits (of 200) | Verifier (q1–q8) |
|---|---|---|---|---|---|---|---|
| ci_pandas | ci | pandas-dev/pandas job 147412238486 | 6,237 | 984,228 | `630214b0…325f` | 0 | ....f... |
| ci_tensorflow | ci | tensorflow/tensorflow job 147440593605 | 11,851 | 1,825,336 | `f846784f…c72f` | 0 | ....f... |
| ci_llvm_project | ci | llvm/llvm-project job 147454505735 | 7,516 | 1,917,278 | `9ca259e9…9a4e` | 0 | ........ |
| loghub_hadoop | loghub | Loghub-2.0 Hadoop_full.log (zenodo 8275861) | 179,993 | 31,887,283 | `55b03959…68d5` | 0 | .......f |
| loghub_healthapp | loghub | Loghub-2.0 HealthApp_full.log | 212,394 | 20,483,511 | `2353081c…0cc0` | 0 | ........ |
| loghub_zookeeper | loghub | Loghub-2.0 Zookeeper_full.log | 74,273 | 10,330,307 | `ac7459a7…c213` | 0 | ........ |
| lab_rancher_turtles | lab | rancher-turtles controller, 7 days | 20,047 | 7,503,518 | `6f76dc16…dbf1` | 0 | ........ |
| lab_openshell_gateway | lab | openshell gateway, 7 days | 9,967 | 3,844,256 | `b22b30ff…2d45` | 0 | ........ |
| lab_fluent_bit | lab | fluent-bit (logging operator), 7 days | 9,094 | 1,641,595 | `7e15e0ae…e8ea` | 0 | ........ |
| lab_pushprox_proxy | lab | pushprox etcd proxy, 7 days | 52,234 | 7,257,024 | `f08417c9…fe59` | 0 | ........ |

- Verifier marks: `.` ok, `f` key fixed, `D` dropped. 80 key items re-proved by shell by two blind
  verifiers: 3 fixed, 0 dropped.
- Hash list of every log, `questions.md`, `key.md` and `verification.json` (40 files): sha256
  `b490ffdb1419abe6178eb8a08c86faad31b3a6f36367844e08beb10cd606f16b`. The bank is private; only hashes
  are published.
- Lessence use by the fetcher, the 5 writers and the 2 verifiers: 0 calls in their transcripts (the
  checker counts 1 in a known lessence run and 0 in a known raw run).
- Frozen build unchanged: binary sha256 `b0e364f76bb48e4508f6fac95f250f785708b6af1d5ed1a1858b0e703f3768af`.
- Declared: lab_rancher_turtles is the Rancher Turtles controller; the corpus holds the Rancher server's
  log (`rancher_production`), a different program. One writer put its scratch scripts in the builder's
  scratch folder and deleted them; the builder did not open them.
- Looks so far: 1 fetch (10 logs), 10 bank writings, 10 verifications, 1 builder check of tags,
  verifier marks, line counts and hashes (no content read).

## Addendum B: method review and fixes (2026-12-08, before the test run)

A fresh agent with no stake read this file, the December preregistration and its reviews, the harness
diff and a dev smoke test, and checked the bank in aggregate (all 40 hashes matched). It found 1 blocker
and 7 should-fix items. Where a fix changes sections 1–9, this addendum takes precedence.

| # | Finding | Severity | Fix |
|---|---|---|---|
| 1 | `--analyze` without `--arms` fell back to R, L, L0, dropping C, so the verdict could not be computed | blocker | `--analyze` now reads the run's own arms; the exact commands are below |
| 2 | The final call got the tool results that were only input to the call that crossed the budget, never reasoned over; larger for R (a big read) than L | should-fix | The crossing call and those results are left out; the final call sees them marked "not read: the budget was used up", the same in every arm |
| 3 | A stopped run's final call was not retried on an infrastructure failure | should-fix | Retried up to twice when it produces no model message |
| 4 | Final answers mentioned the budget, which hints at the arm (R is stopped more often) | should-fix | The final prompt asks not to mention the budget, tools or method; the scorers' arm guess is reported for stopped and unstopped runs apart |
| 5 | Two token counts: the cap counts stream-reported usage (output is under-reported there); totals come from the result event, about 3% higher | should-fix | Declared: **the cap is enforced on stream-reported usage**. Every run also reports `tokens_stream`, counted the way the cap counts; `usage_partial` runs are reported |
| 6 | Tokens at the cut and in the final call were promised but not reported | should-fix | Reported per arm, with the overshoot over the budget |
| 7 | A stopped run's seconds were only its final call's | should-fix | Wall time over both calls |
| 8 | The sandbox has network access (the API needs it); a solver could fetch public answers (e.g. Loghub templates) | should-fix | Every tool call is scanned for curl, wget, urllib, requests, fetch( and http(s)://; network runs are counted per arm and reported; they count (intention to treat) |
| 9 | A run cut in the call that would have written its answer loses that call's thinking | note | Declared |
| 10 | L's skill (5.1 KB) and C's guide (1.1 KB) are re-read on every call and charged to the budget | note | Declared, part of the estimand (lessence as shipped); it works against L |
| 11 | The rule (both lower bounds of two-sided 95% intervals above 0) is an intersection-union test; power is low (half-width about 0.04–0.09 with 10 logs) | note | Kept; the half-width is reported with the verdict |
| 12 | `analysis.json` still printed the December verdict | note | Removed for a capped study; only `cap_verdict` |
| 13 | 5 logs share 1–3 tokens between questions and keys | note | A blind agent checked every question: 2 reworded as needles (lab_fluent_bit q2, loghub_healthapp q4), recorded in their `verification.json` |
| 14 | The capped path had not run with C or at 120k | note | Dev smoke test (December dev log ci_pytorch, 1 run per arm at 120k): all three arms stopped at the budget (at the cut: R 121,132, L 137,939, C 121,873 tokens) and wrote final answers; `--analyze` reported all three arms |

- Harness after the fixes: commit 1e21a7b, `scripts/eval-2026-12.py` sha256 `f937b0e2…c699`. Frozen
  binary unchanged (`b0e364f7…68af`).
- Bank after the rewordings: hash list of the 40 files sha256
  `ebf287d7179dc2300b83e35de04e645a69ed20f62d2c49c8f00503c50689392e` (replaces addendum A's list).
- Exact commands, one test run:
  `python3 scripts/eval-2026-12.py --bank <bank> --out <out> --arms R,L,C --bin L=<frozen lessence-L> --runs 5 --jobs 3 --cap-tokens 120000 --seed 2026-12-08`, then `python3 scripts/eval-2026-12.py --analyze <out>`.
- Looks before the run: 1 fetch, 10 bank writings, 10 verifications, 10 leak checks, 1 method review
  (bank in aggregate), 2 builder checks of tags, marks, counts and hashes. The test run and its analysis
  will be the next looks.
