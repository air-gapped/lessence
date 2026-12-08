# Proposal: an evidence-first map within one read (preregistration draft, 2026-12-08)

Status: **proposal, not approved.** No run, no product change and no new logs until the owner approves.
If this test shows no accuracy gain, lessence moves to maintenance (bug fixes and an honest README).

## 1. Where the hypothesis comes from

**Interviews (ideas, not proof).** Five frontier models got the same blind prompt: three public logs
(two GitHub Actions CI jobs and one Loghub-2.0 log) with three questions each, and two tool views of
each log, labelled A and B, as a shell tool shows them (cut at 30,000 characters). lessence's own name
was removed from its header, and which label it had alternated between tasks. They were asked what was
missing and what they would do next, then asked to rank 12 candidate features.

| Model | Route | Cost (USD) |
|---|---|---|
| Gemini 4 Neon | OpenRouter | 1.20 (two attempts; the first hit the output limit) |
| MiniMax M4 | OpenRouter | 0.26 (two attempts) |
| GLM 5.4 | OpenRouter | 0.35 (two attempts) |
| Fable 5.2 | Claude Code | subscription |
| GPT 6 Astra | Codex CLI 0.174.0 | subscription |

All five said they would start with the folded view (lessence) on a new large log. Mean rank of the
candidates (1 = most useful):

| Feature | Mean rank |
|---|---|
| C. Raw context lines after each error or rare event, inline | 1.4 |
| A. A size limit: errors and rare events first, state what is left out and how to get it | 2.6 |
| D. Timeline of errors per time bucket | 4.8 |
| L. A compact default that fits one read; the full map on request | 5.4 |
| B. All line numbers per event | 5.6 |
| F. A search mode that folds matches | 5.6 |
| J. A CI header of failed steps and tests | 6.2 |
| H. Grouping by source | 6.6 |
| G, E, I, K (first failure, what changed, every slot value, JSON) | 8.6–11.2 |

Three of the five named, unprompted, the same biggest change: make the first 30,000 characters
self-sufficient, spending them on every error and warning kind, each with a verbatim line and the
lines that follow it. All five noticed that on the Loghub log the header said "0 error, 0 warning"
although the log holds WARNING, ERROR and CRITICAL lines; that is a bug (section 6), not a feature.
Two asked for tracebacks to be kept together with their error line.

**Behaviour (stronger evidence; local transcripts only).**

| Where | lessence calls | Then grepped the raw log | Grep word was in the output | Output cut (by the tool / by the agent) |
|---|---|---|---|---|
| Real use, outside this repo | 393 | 44% | 56 of 173 | 67% (6 / 253) |
| Evals of 2026-12-07 and 2026-12-08 (arm L) | 277 | 93% | 185 of 258 | 63% (117 / 57) |

In the evals, nearly every lessence run goes back to the raw log, mostly with a word it read on the map:
the map works as an index, and the answer's evidence is then read raw. In 117 of 277 eval calls the
map was cut by the agent's tool; in real use agents cut it themselves (piping it into head or grep). In
the 120k-budget test, a run that hit the budget scored lower in every arm (R 0.74, L 0.80, C 0.75 when
stopped; 0.93, 0.89, 0.92 when not).

## 2. Hypotheses

- **H1 (primary): an evidence-first map within one read.** The default output fits one tool read
  (30,000 characters). Inside that budget it shows every error and warning kind and every rare event
  first, each with one verbatim line and up to 3 lines that follow it, then the rest of the map by
  rank until the budget is spent, then one line saying how many events are left out and the flag that
  shows them. (Candidates A, C and L as one change: the context lines need the budget, the budget
  needs a choice of what to keep.)
- **H2 (secondary, not part of the bar):** whether the gain, if any, sits on logs whose current map is
  larger than one read.

## 3. Output size: the choice

The output size is **part of the product under test** (H1 caps it), not a reason to exclude logs and
not only a stratum. Excluding the largest logs would test lessence only where it already fits, which
is not where agents use it. Stratifying alone would describe the problem without testing a fix, and
with 12 logs a stratum of 4–6 logs has little power. Stratification is kept as the preregistered
secondary analysis H2: logs whose current map is over 30,000 characters versus the rest, at least 5
logs in each stratum by the selection rule below.

## 4. How the 120k result reads in this light

In the 120k-budget test (results file of 2026-12-08), lessence's map was larger than one read on 4 of
the 10 logs (pandas, tensorflow, hadoop, healthapp). The two largest did not drive the result: hadoop
gave −0.069 against raw tools and +0.056 against guidance, healthapp +0.044 and −0.106, and lessence's
largest gains were on two logs with oversized maps (tensorflow +0.425, pandas +0.112 against raw). Its
losses were on small lab logs whose maps were 3–16 KB, where no arm reached the budget. This rules out
"oversized maps made lessence lose": they did not, on average. It does not rule out that a map fitting
one read would gain more on those logs, since the agent there saw only the first 30,000 characters,
and it does not show why lessence gave nothing on small logs. Per-log differences rest on 5 runs per
arm and were not tested.

## 5. Test design (same gate as 2026-12-08)

- **Arms:** R (raw tools), L (lessence as on main today, frozen by sha), L+ (L with H1, frozen by
  sha). The C arm is dropped: in both December tests it was within 0.02 of R.
- **Budget:** 120,000 tokens per run, enforced as in the 2026-12-08 plan (addendum B applies).
- **Logs:** 12 new held-out logs: 4 public CI, 4 Loghub-2.0 or other public, 4 lab; never used, not
  in the corpus, checked by sha256 and 200 sampled lines. At least 5 whose current map is over 30,000
  characters and at least 5 under. Fetched before any feature work is shown to the fetcher.
- **Keys:** 8 questions per log by separate writers from the raw log, without lessence; a blind
  verifier re-proves every key; keys hashed and committed before the first run.
- **Runs:** 5 per arm per log (180 runs), the same two blind scorers, agreement reported.
- **Analysis:** paired per-log means, t-interval with df = 11.
- **Bar:** the lower 95% bound of L+ − R **and** of L+ − L both above 0. Either at or below 0: no
  accuracy gain, and lessence goes to maintenance.
- **Looks** counted as before. No release, no tag.

## 6. Before the test

- The H1 change is built by a worker under the gate, and lands on a branch, not main, until the bar is
  met.
- The level-detection miss on file-prefixed lines ("0 error, 0 warning" over a log with CRITICAL lines)
  is a bug fix, allowed in maintenance too. Fixing it first puts it in both L and L+, so it does not
  confound the comparison.
- Cost: about 180 solver runs and about 30 scorer calls, the same order as the 2026-12-08 test.
