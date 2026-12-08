# The 120k-token-budget eval: results (2026-12-08)

Plan: [2026-12-08-cap-preregistration.md](2026-12-08-cap-preregistration.md) (commit 1bf4dd8, addenda A
fc31a48 and B c46d9ef, all before the first solver run). One test run, 150 solver runs (10 held-out logs ×
arms R, L, C × 5), budget 120,000 tokens per run, same two blind scorers as the December eval.

## Verdict

**Fail: not shown that L is more accurate than both R and C** at a 120k budget. The bar was both lower
95% bounds above 0; neither is.

| Comparison | Accuracy difference | 95% CI (t, 10 logs) | Tokens, ratio | 95% CI |
|---|---|---|---|---|
| L − R | +0.060 | −0.051 to +0.171 | 0.78 | 0.64 to 0.96 |
| L − C | +0.043 | −0.026 to +0.112 | 0.73 | 0.60 to 0.89 |
| C − R | +0.017 | −0.057 to +0.091 | 1.06 | 0.93 to 1.21 |

| Arm | Mean accuracy | Mean tokens | Runs stopped at the budget | Tokens at the cut (stopped runs) | Final call |
|---|---|---|---|---|---|
| R (raw tools) | 0.808 | 134,688 | 32 of 50 | 137,491 | 30,255 |
| L (lessence) | 0.868 | 105,852 | 13 of 50 | 137,432 | 30,450 |
| C (guidance) | 0.824 | 138,151 | 29 of 50 | 139,309 | 33,565 |

## Per log

| Log | Lines | lessence output (lines / bytes) | L − R | L − C | Stopped R / L / C (of 5) |
|---|---|---|---|---|---|
| ci_llvm_project | 7,516 | 643 / 135,549 | +0.075 | +0.100 | 3 / 0 / 2 |
| ci_pandas | 6,237 | 1,704 / 481,381 | +0.112 | +0.081 | 5 / 0 / 3 |
| ci_tensorflow | 11,851 | 2,295 / 410,375 | +0.425 | +0.200 | 5 / 1 / 5 |
| lab_fluent_bit | 9,094 | 68 / 8,359 | +0.044 | +0.094 | 5 / 2 / 5 |
| lab_openshell_gateway | 9,967 | 25 / 5,847 | −0.050 | −0.044 | 1 / 0 / 2 |
| lab_pushprox_proxy | 52,234 | 23 / 3,164 | −0.062 | −0.044 | 0 / 0 / 0 |
| lab_rancher_turtles | 20,047 | 64 / 15,604 | −0.094 | −0.038 | 0 / 0 / 0 |
| **loghub_hadoop** | 179,993 | 1,428 / 414,864 | −0.069 | +0.056 | 5 / 5 / 5 |
| **loghub_healthapp** | 212,394 | 53,242 / 7,647,907 | +0.044 | −0.106 | 3 / 1 / 2 |
| loghub_zookeeper | 74,273 | 150 / 41,619 | +0.175 | +0.131 | 5 / 4 / 5 |

The two largest logs (bold) give one gain and one loss each; they do not carry the result. L's largest
gains are on the CI logs; its losses are on the lab logs, where the log is small enough that all arms
finish within the budget.

## Checks

- Scorers: agreement 0.916, kappa 0.806 (weighted 0.868).
- Arm guess by the scorers: 53% correct of decided guesses (55% for stopped runs, 52% for unstopped).
- No failed or timed-out run; no lessence call in R or C; every L run called lessence.
- Network scan: 7 runs flagged, all on lab_pushprox_proxy, all `http://` inside a search of the log
  itself; no download command in any run.
- No question dropped, no log excluded.
- Looks at the test set: counted in the private study folder's `looks.md` (the count is in the report).

## Limitation not foreseen by the plan

lessence's default output for loghub_healthapp is 7.6 MB (53,242 lines), far more than an agent's file
read shows at once; for pandas, tensorflow and hadoop it is 0.4–0.5 MB. On such logs the agent reads
only part of the map. The plan did not foresee this; the analysis is as preregistered, with no log
removed.
