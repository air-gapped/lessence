# The lessence+ eval: results (2026-12-09)

Plan: [2026-12-09-plus-preregistration.md](2026-12-09-plus-preregistration.md) (commit 0abbabf, addenda A
4691464, B 00b63ac and C da4c411, all before the first solver run). One test run, 180 solver runs (12 new
held-out logs × arms R, L, P × 5), budget 120,000 tokens per run, the same two blind scorers as the
earlier December evals. lessence+ (arm P) is branch `plus/evidence-first` at 57b5a4d; L is main at 3d20f2d.

## Verdict

**Fail: not shown that lessence+ is more accurate than both R and L.** The bar was both lower 95% bounds
above 0; neither is, and both point estimates are below 0.

| Comparison | Accuracy difference | 95% CI (t, 12 logs) | Tokens, ratio | 95% CI |
|---|---|---|---|---|
| P − R | −0.028 | −0.124 to +0.068 | 1.12 | 1.03 to 1.22 |
| P − L | −0.007 | −0.047 to +0.034 | 1.11 | 1.01 to 1.22 |
| L − R | −0.021 | −0.123 to +0.082 | 1.02 | 0.94 to 1.09 |

| Arm | Mean accuracy | Mean tokens | Runs stopped at the budget | Tokens at the cut (stopped runs) | Final call |
|---|---|---|---|---|---|
| R (raw tools) | 0.789 | 125,252 | 34 of 60 | 136,185 | 30,404 |
| L (lessence) | 0.768 | 124,796 | 36 of 60 | 136,499 | 28,170 |
| P (lessence+) | 0.761 | 138,874 | 43 of 60 | 138,700 | 33,762 |

lessence+ used more tokens than both other arms (ratio above 1 with the whole interval above 1) and was
stopped at the budget most often. On this bank, L did not beat R either.

## Per log

| Log | Lines | L output (bytes) | P output (bytes) | P − R | P − L | L − R | Stopped R / L / P (of 5) |
|---|---|---|---|---|---|---|---|
| **loghub_bgl** | 300,000 | 3,079,493 | 27,953 | −0.319 | −0.063 | −0.256 | 4 / 5 / 5 |
| **lab_ollama** | 190,949 | 38,325 | 27,940 | +0.025 | +0.025 | 0.000 | 5 / 5 / 5 |
| loghub_hpc | 300,000 | 84,178 | 27,489 | −0.106 | +0.144 | −0.250 | 5 / 5 / 5 |
| lab_httpbin | 23,953 | 1,472 | 2,417 | −0.044 | +0.025 | −0.069 | 0 / 0 / 0 |
| lab_openwebui_db | 49,801 | 2,052 | 2,753 | +0.006 | +0.019 | −0.013 | 0 / 0 / 0 |
| ci_matplotlib | 12,554 | 2,083,883 | 27,947 | −0.025 | −0.100 | +0.075 | 5 / 3 / 5 |
| ci_arrow | 18,198 | 1,784,924 | 27,878 | −0.169 | −0.056 | −0.112 | 4 / 5 / 5 |
| loghub_proxifier | 21,320 | 27,194 | 27,978 | −0.069 | −0.050 | −0.019 | 0 / 1 / 5 |
| ci_airflow | 18,204 | 788,649 | 27,841 | +0.156 | +0.019 | +0.138 | 5 / 5 / 5 |
| loghub_linux | 23,921 | 93,492 | 27,512 | −0.062 | +0.019 | −0.081 | 1 / 2 / 3 |
| ci_cpython | 12,764 | 503,843 | 27,966 | +0.287 | −0.050 | +0.338 | 5 / 5 / 5 |
| lab_telegraf | 6,074 | 6,106 | 8,388 | −0.013 | −0.013 | 0.000 | 0 / 0 / 0 |

The two largest logs (bold) by size are loghub_bgl (40 MB) and lab_ollama (22 MB). On loghub_bgl P loses
to both arms (P − R −0.319); on lab_ollama the differences are small. Neither
carries the verdict on its own. As a check, and not part of the verdict, dropping either log still leaves both
P intervals with a lower bound below 0 (P − R and P − L without loghub_bgl: −0.086 to +0.083 and −0.045 to +0.042;
without lab_ollama: −0.138 to +0.073 and −0.054 to +0.035).

## Strata (secondary, H2)

| Stratum | Logs | P − R | P − L | L − R |
|---|---|---|---|---|
| large (L output over the tool cut) | 8 | −0.027 (−0.184 to +0.131) | −0.008 (−0.072 to +0.056) | −0.019 (−0.187 to +0.149) |
| small (L output fits) | 4 | −0.030 (−0.083 to +0.023) | −0.005 (−0.059 to +0.050) | −0.025 (−0.073 to +0.023) |

The budgeted output did not help where it was meant to: on the large stratum, where L's map is cut by the
tool and P's fits, P − L is −0.008. The small stratum has 4 logs (3 df), as addendum A
foresaw.

## Checks

- Scorers: agreement 0.897, kappa 0.798 (weighted 0.881).
- Arm guess by the scorers: 64% correct of 296 decided guesses
  (67% for stopped runs, 57% for unstopped); three arms, so chance is 33%.
- No failed or timed-out run; no lessence call in R; every L and P run called lessence.
- Network scan: 0 runs with a network call.
- No question dropped, no log excluded.
- Looks at the test set: counted in the private study folder's `looks.md`, 58 entries at the time of
  writing, the last being the output-size measurement for the per-log table above.

## Found on the way

lessence took about ten minutes per call on loghub_bgl (300,000 lines, 40 MB) in both L and P: the
L and P solver runs on that log averaged about 620 and 640 seconds, against under 50 on every other log
(R on loghub_bgl: 77 seconds). That is a speed
defect in lessence itself, independent of this verdict.

## What follows

The plan's stop rule applies: lessence+ stays on its branch, and lessence goes into maintenance mode
(bug fixes and an accurate README, no new features).
