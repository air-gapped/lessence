---
status: in force
---

# A fix for a false map line is not refused on speed

Decided 2026-11-28 by the owner: "the percentage limit is only if we have a
working product. If we have a lying product, what good do the percentage
limits do?"

A change that makes the map truer is committed when its speed cost is over
the gate's limit, and the cost is stated in the commit and the report. That
covers an over-fold split, an under-fold join, and a count that becomes the
event's count. It qualifies when all three hold: a new ##CASE fails on the
HEAD build; the fold reviewer passes every changed golden; the value-eval or
a corpus study names the false line it removes. Every other change keeps the
limits (1% per commit, the release budget since the last tag).

Evidence: the redis over-fold (lessence-prbk) was in v0.9.0 and no gate
could see it; the eval found it through a wrong count. A speed limit that
holds back such a fix protects nothing a user needs.
