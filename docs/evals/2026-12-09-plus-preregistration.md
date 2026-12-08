# Preregistration: does an evidence-first map within one read make agents more accurate? (2026-12-08)

Written and committed before lessence+ is built, before any test log is fetched and before any run.
Approved by the owner on 2026-12-08 from the proposal [2026-12-08-next-proposal.md](2026-12-08-next-proposal.md)
(commit c0cf18b). Mechanics not restated here are those of the 2026-12-08 budget study
([2026-12-08-cap-preregistration.md](2026-12-08-cap-preregistration.md), sections 3, 5, 6 and 7 and
addendum B), which this plan inherits.

## 1. Hypothesis

Under a budget of 120,000 tokens per run, agents given **lessence+** answer questions about a large log
more accurately than agents with raw tools (R) and than agents with today's lessence (L).

If the test does not show it, lessence goes into maintenance: bug fixes and an honest README, no new
features.

## 2. Arms

| Arm | Tools | Build |
|---|---|---|
| R | Raw shell tools | none |
| L | Raw tools plus lessence and its skill, as on main | commit 3d20f2d, binary sha256 `7c84264e9c76743f1c1d024677668fa15bfa9a264b1e13a17a5885c74b7b5097` (lessence 0.9.0, 3d20f2dd3) |
| P (lessence+) | Raw tools plus lessence+ and its skill | built after this commit on a branch, never on main; its commit and binary sha256 go in a dated addendum before the first solver run |

The skill each lessence arm reads is the one its own binary prints (`--skill`).

## 3. lessence+, specified now

lessence+ is L with one change to the default output (no flags given). Nothing else changes: folding,
counts, `--format json` and every other flag stay as in L.

1. The default output on stdout is at most 30,000 characters (the cut of a common agent shell tool).
2. After the header, it shows first every event whose level is fatal, error or warning, then every
   rare event (as L's map marks them), in L's rank order. Each such event shows its folded line as in
   L, then the first raw line it stands for, verbatim with its line number, then up to 3 raw lines
   that follow that line in the log, verbatim with line numbers. A raw line longer than 300
   characters is cut at 300, with the cut marked.
3. Then the rest of L's ranked map, in L's order, until the budget is spent.
4. When anything is left out, the last line states how many events and how many log lines are not
   shown, and names the flag that prints the full map as L prints it.
5. When the events of step 2 alone overrun the budget, context lines are dropped first, from the
   lowest-ranked event upward, then events from the lowest-ranked upward; the last line counts them.
6. The skill is updated to say what the default now shows and how to get the full map.

The change is built by a worker under the gate on a branch. If it cannot be built to this
specification, the plan stops and the reason is reported; the specification is not changed after
this commit without a dated addendum written before any test log is fetched.

## 4. Logs

12 new held-out logs: 4 public CI job logs (GitHub Actions, from repositories not used in any earlier
eval), 4 public logs (Loghub-2.0 systems not used in any earlier eval and not in lessence's corpus),
4 lab logs (pods or journals of the lab not used before). Each has at least 5,000 lines and 400 KB.
The rules of the 2026-12-08 plan, section 4, apply: the exclusion lists, the sha256 and 200-line
overlap checks against every earlier eval and the corpus (more than 5 hits means replace), a fetcher
that does not run lessence.

**Strata (H2).** The fetcher fetches up to 6 candidates per kind. The builder runs L on each candidate
and records only the byte count of its output (a look, counted). The 12 logs are the first candidates
in fetch order, per kind, such that at least 5 logs have an L map over 30,000 characters ("large") and
at least 5 under ("small"). The strata are written to `strata.json` and hashed with the bank before
the first run.

## 5. Questions and keys

As the 2026-12-08 plan, section 5: 8 questions per log (2 each of root-cause, change, count, rare),
written by separate agents from the raw log without lessence; a blind verifier re-proves every key by
shell; a leak check confirms no question gives its answer away. The builder never opens a key. Hashes
of every log, question file, key and verification file are committed before the first run.

## 6. Runs and scoring

12 logs × 3 arms × 5 runs = 180 solver runs (Sonnet 5.5, medium effort, `--jobs 3`), each with the
120,000-token budget enforced as in the 2026-12-08 plan with its addendum B fixes. The same two blind
scorers as the December evals (Opus 5.5, Sonnet 5.5 high); agreement and kappa are reported. Intention
to treat: every run counts.

## 7. Analysis

- **Primary:** per-log mean accuracy per arm; paired per-log differences P − R and P − L; 95%
  t-interval, df = 11.
- **Secondary H2:** the same differences within the "large" and the "small" stratum (not part of the
  bar).
- Also reported: L − R; tokens per arm and their ratios; runs stopped at the budget, tokens at the cut
  and in the final call; per-log table; scorers' arm guess for stopped and unstopped runs; network scan;
  lessence use in R.

## 8. Decision rule (fixed now)

**Pass** only if the lower 95% bound of P − R **and** the lower bound of P − L are both above 0.
Otherwise: fail, no accuracy gain shown, and lessence goes into maintenance. A pass is not a release:
the owner decides what follows.

## 9. Procedure, freeze and looks

1. This commit (plan plus the harness's arm P, its verdict and the strata analysis).
2. Build lessence+ on a branch by a worker, under `make gate`; addendum A with its commit and binary
   sha256.
3. Fetch candidates, measure L's output size, select 12, write keys, verify, check for leaks;
   addendum B with the bank's hashes and the strata.
4. Method review by a fresh agent; fixes in addendum C.
5. One dev smoke run on December dev data, then one test run, then `--analyze`.
6. Every look at the test set is logged in `looks.md` in the private study folder; the count is
   reported. No release, no tag; lessence+ never lands on main through this study.

Harness: `scripts/eval-2026-12.py` as committed with this file; `scripts/value-eval.py` sha256
`d5a8e174…8b4d`; Claude Code 2.1.339.

## Addendum A: log selection and strata (2026-12-08, before any question or key is written)

The fetcher kept 15 candidates (6 CI, 5 Loghub-2.0, 4 lab: no other lab pod or unit reached 5,000 lines
in 7 days), each with 0 sha256 matches and 0 of 200 sampled lines found in earlier evals or the corpus.
L's output size on each candidate, in bytes (the builder's only look at them):

| Kind | Kept, in fetch order (L output bytes) | Not kept |
|---|---|---|
| CI | airflow (788,649), arrow (1,784,924), cpython (503,843), matplotlib (2,083,883) | numpy (210,305), vscode (7,559,886) |
| Loghub-2.0 | BGL (3,079,493; first 300,000 lines), HPC (84,178; first 300,000 lines), Linux (93,492), Proxifier (27,194) | Spark (6,920,651) |
| Lab | openwebui-db postgres (2,052), httpbin (1,472), ollama journal (38,325), telegraf journal (6,106) | none |

**Deviation from section 4:** only 4 of the 15 candidates have an L map under 30,000 characters, so the
quota of at least 5 "small" logs cannot be met. The 12 logs are the first 4 per kind in fetch order
(the rule without the quota), giving 8 "large" and 4 "small". This affects only the secondary analysis
H2, whose "small" stratum now has 4 logs (df = 3). The primary analysis and the bar are unchanged.

## Addendum B: lessence+ build and the bank (2026-12-08, before the method review and the test run)

| Item | Value |
|---|---|
| lessence+ (arm P) | commit 011541f on branch plus/evidence-first (from 3d20f2d); binary sha256 `4e31f3da8484887ae537a9f7036cb7e3a23da932b6d6f6c1668257fe023b69dc`, reports `lessence 0.9.0 (011541f9a)` |
| Full map flag | `--overview all` (existing; prints the full map as L does) |
| Gate on lessence+ | PASS against 3d20f2d: 0 goldens changed, perf slower by 0.36% on kubelet, RSS within limits; the output-size baseline re-blessed on the branch because each quoted event now carries its raw lines (by design, section 3) |
| make ci on lessence+ | green |
| L (arm L) | unchanged from section 2 |
| Bank | 12 logs, 8 questions each, all type tags as the brief requires; hash list of every log, `questions.md`, `key.md`, `verification.json` and `strata.json` (49 files): sha256 `b68180baf1fc12b7448ec94abf26b95df3309b53a3a95f25052e79cfcde741e2`. Private; only hashes are published |
| Writers | 6 agents, 2 logs each, from the raw log without lessence |
| Verifiers | 2 blind agents re-proved all 96 keys by shell: 90 ok, 6 fixed, 0 dropped |
| Leak check | 1 blind agent: 2 questions reworded (one needle, one that gave away another question's answer), recorded in `verification.json` |
| lessence use by fetcher, writers, verifiers, leak checker | 0 calls in their 10 transcripts |
| Looks so far | 1 fetch (15 candidates), 1 builder count of L's output bytes on 15 candidates, 12 bank writings, 12 verifications, 12 leak checks, 1 builder check of tags, marks, counts and hashes (no content read) |

Deviation: three agents ran at once for about two minutes (two writers and the worker cutting
lessence+'s CPU cost) against a pacing cap of two; no effect on the test.

## Addendum C: method review and fixes (2026-12-08, before the test run)

A fresh agent with no stake read this plan, the inherited budget plan and its results, the harness
diff, the lessence+ diff and both binaries (on December dev logs only), and checked the bank in
aggregate (all 49 hashes matched). It found 2 blockers and 3 should-fix items. Where a fix changes
sections 1–9, this addendum takes precedence.

| # | Finding | Severity | Fix |
|---|---|---|---|
| 1 | lessence+ counted its budget in characters, but the solver's shell tool (Claude Code 2.1.339) cuts output at about 30,000 bytes; multi-byte marks pushed a 29,919-character output to 30,102 bytes, and in the dev smoke run the solver got a 2 KB preview instead of the map | blocker | **Section 3.1 changes from 30,000 characters to 28,000 UTF-8 bytes** (a margin for a short command before it), counted in bytes at every step of the budget; the 300-character cut of a raw line stays in characters. This changes the unit of the budget to the one the specification's own reason names ("the cut of a common agent shell tool"); it is made after the logs were fetched but before any test run, and the builder has seen only byte counts of L's output on the test logs |
| 2 | lessence+'s skill claimed the output is read whole, which was false under #1 | blocker | The skill states the byte budget and tells the agent to run lessence in its own shell call. Dev smoke rerun (ci_pytorch and ci_rust, arms L and P, 1 run each): P's map arrived whole (27,757 and 27,796 bytes, no saved-output marker) |
| 3 | The harness resolved the user's auto-updating Claude Code on every call | should-fix | Pinned to 2.1.339 by path, checked at the start of a run, auto-update off in the sandbox |
| 4 | lessence+'s quote marks (`L123|`, `[… cut at N of M characters]`) passed `redact()` and could tell scorers the arm | should-fix | Both are put in neutral form; the scorers' arm guess is reported per arm |
| 5 | The strata analysis was skipped silently if `strata.json` was missing | should-fix | Reported as "missing"; `strata.json`'s sha256 goes into `meta.json` |
| 6 | Strata were measured in bytes, the plan says characters | note | The strata are defined in UTF-8 bytes of L's output against 28,000; no log changes stratum (smallest "large" 38,325, largest "small" 27,194) |
| 7 | The "small" stratum is 3 lab logs and Proxifier (df = 3) | note | Declared with the H2 result |
| 8 | lessence+'s skill is about 400 characters longer than L's, re-read on every call | note | Part of the estimand (the build as specified) |
| 9 | The first dev smoke run came before the review | note | Dev data only; rerun after the fixes as above |

| Frozen item | Value |
|---|---|
| lessence+ (arm P) | commit 57b5a4d on plus/evidence-first; binary sha256 `6a5d54abfa313a29e84f6081f783100ee4bd00768447c5918e537aaf031a6933`, reports `lessence 0.9.0 (57b5a4d4a)`; `make gate` PASS (0 goldens changed, perf −0.04%), `make ci` green. Replaces addendum B's 011541f |
| L (arm L) | unchanged: 3d20f2d, sha256 `7c84264e…5097` |
| Harness | `scripts/eval-2026-12.py` as committed with this addendum |
| Bank | unchanged: list sha256 `b68180ba…41e2` |

Exact commands, one test run: `python3 scripts/eval-2026-12.py --bank <bank> --out <out> --arms R,L,P
--bin L=<lessence-L> --bin P=<lessence-P> --runs 5 --jobs 3 --cap-tokens 120000 --seed 2026-12-09`, then
`python3 scripts/eval-2026-12.py --analyze <out>`.
