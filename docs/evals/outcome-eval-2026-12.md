# Outcome eval, December 2026: lessence for agents

**Question.** Is an agent with lessence right more often than an agent with raw
shell tools, or equally right with clearly fewer tokens?

**Result.** As accurate as raw tools, with about a third fewer tokens. Not more
accurate. The token saving fell just short of the preregistered bar.

## Method

Preregistered before the first scored run:
[preregistration](https://github.com/air-gapped/lessence/blob/eadd652/docs/evals/2026-12-07-preregistration.md)
(commit bd638bf, frozen with the method review in eadd652).

- **Arms.** R: raw shell tools. L: lessence with the ranked default output (now
  on main, not yet in a release) and its skill. L0: lessence 0.9.0 as released. C: raw tools plus a
  log-reading guide as long as the skill, to control for "any guidance helps".
  Every arm had a general shell.
- **Solver.** Sonnet 5.5 at medium effort, in a sandbox with an empty home, 5 runs
  per arm per log. 200 test runs, none failed or timed out.
- **Logs.** A development set of 7 for iterating. A held-out test set of 10, used
  once: 3 public CI failure logs, 3 Loghub logs (Mac, OpenStack, Thunderbird) and
  4 logs from the maintainer's lab.
- **Questions.** 8 per log, 2 of each type: root cause, what changed, counts, rare
  events. Answer keys were written from the raw logs by agents that never saw
  lessence, then re-checked by another blind agent.
- **Scoring.** Two blind scorers (Opus 5.5, Sonnet 5.5), 0, 0.5 or 1 per question.
  Tool names and output shapes were removed from the answers. Agreement 0.95,
  kappa 0.78. The scorers guessed the arm right in 56% of cases (chance: 50%).
- **Statistics.** The mean per-log score difference with a t-interval over the 10
  logs. The token ratio is the geometric mean of the per-log ratios.
  Intention to treat: every run counts.

## Results, held-out test set (10 logs, 5 runs per arm)

| Arm | Score (0-1) | Tokens per run | Tool calls | False claims per run |
|---|---|---|---|---|
| R raw tools | 0.899 | 305k | 10.4 | 0.73 |
| L lessence, ranked | 0.917 | 196k | 7.5 | 1.06 |
| L0 lessence 0.9.0 | 0.921 | 279k | 8.6 | 0.86 |
| C raw tools + guide | 0.928 | 345k | 9.1 | 0.81 |

| Comparison | Score difference [95%] | Token ratio [95%] |
|---|---|---|
| L vs R | +0.018 [-0.034, 0.070] | 0.69 [0.59, 0.81] |
| L0 vs R | +0.022 [-0.018, 0.063] | 0.93 [0.76, 1.13] |
| C vs R | +0.029 [-0.010, 0.069] | 1.07 [0.88, 1.30] |

- "Equally right with clearly fewer tokens" needed the upper bound of the token
  ratio at or below 0.80. It came out at 0.81 (0.808).
- Every arm scored near the ceiling (0.90 to 0.93), which limits what any arm
  could gain. A plain reading guide (C) scored as well as either lessence arm.
- Per log, L minus R ranged from -0.11 to +0.11: 6 logs higher, 3 lower, 1 equal.
- No question type showed a difference between L and R after Holm correction.
