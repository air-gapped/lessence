---
status: in force
---

# A fix for a false map line is not refused on speed

Decided 2026-11-28 by the owner: speed limits protect a product only while
its output is true; a change that removes a false map line is not refused on
speed.

A change that makes the map truer is committed when its speed cost is over
the gate's limit, and the cost is stated in the commit and the report. That
covers an over-fold split, an under-fold join, and a count that becomes the
event's count. It qualifies when all three hold: a new ##CASE fails on the
HEAD build; the fold reviewer passes every changed golden; the value-eval or
a corpus study names the false line it removes. Every other change keeps the
limits (1% per commit, the release budget since the last tag).

## How the gate applies it

`make gate` takes a truth fix when the run names its bead:
`GATE_TRUTH_FIX=<bead> make gate`. A perf limit that the change exceeds
then passes only if `scripts/gate-truth-fix.sh` confirms all three:

1. a new ##CASE fails on the HEAD build (`cases.new_failing_on_base`);
2. the fold reviewer recorded `pass` for this change
   (`target/gate/review.json`, same `staged_diff_sha256`);
3. the bead has a line starting `False line:` that names the line.

The reviewer reads the first gate run, so the flow is: gate fails on perf,
the fold-reviewer agent records its verdict, the gate runs again with
`GATE_TRUTH_FIX`. `gate.json` records `truth_fix`; the commit-msg hook
then requires "slower by X%" in the message.

Evidence: the redis over-fold (lessence-prbk) was in v0.9.0 and no gate
could see it; the eval found it through a wrong count. A speed limit that
holds back such a fix protects nothing a user needs.
