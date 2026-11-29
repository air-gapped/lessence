---
status: in force
---

# The bar for the extended value eval, written before its first run

`make value-eval` (`scripts/value-eval.py`) runs every log of the bank in
`examples/value-eval/` through arms that share one model, budget, harness and
prompt: R (shell only), C (shell plus a short guide to the same map-then-raw
method with sort, uniq -c and sed), S (lessence plus its skill) and D
(lessence installed, no skill), with the S format arms S-json, S-page,
S-clip and S-stream when asked for. The default arms are R, C and S.

The bar, per solver model:

- S beats R and C on mean score per log, and makes no more false claims per
  run than either. S's cost (tokens in and out, cache tokens, tool calls,
  seconds per run) is printed next to that result, never left out.
- If C beats S on mean score, the report says so in one plain line
  (`C BEATS S` in the output, `c_beats_s` in value.json), whatever else
  passes.
- Stage 2 of docs/ROADMAP.md (the map helps) is decided by this bank, not by the four-log
  bank of lessence-q9k0: its earlier check (S over R on four logs) no
  longer decides it.

Why: an eval where lessence only has to beat a solver with no method cannot
tell lessence from the method. C carries the method without the tool, so S
over C is the claim that the tool itself helps. Writing the bar before the
run keeps the result from choosing its own test.

Evidence: none yet; this bar precedes the first run. The run's
target/gate/value.json fields `bar`, `c_beats_s` and `summary` will be it.
