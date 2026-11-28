---
status: in force
---

# The default output is the complete map of the log

A default run prints every group, one line each: the briefing first, then
the groups with a fatal or error member, then warn, then the rest, rarest
first within each. Each line holds the count, the level, the first source
line as `L<n>`, the time span, the whole template and the top values of
each slot with their counts. Folding makes the output short; omission never
does. There is no byte budget on the default run and no fixed-length cut of
a template, so two wide events that differ late in the line never read the
same. A short view exists only when asked for: `--overview N`, bounded by
`--overview-bytes`, which is a usage error without it. The saved report is
unchanged.

Why: an agent trusts what it is shown (principle 1, nothing hidden). A
selection under a byte budget hid most of a log's events, and a cut template
hid what told two events apart.

Evidence: the blind tests of 2026-11-28, where agents reading the default
view answered 6.5 of 24 questions and found 5 of 34 rare events; the value
eval on the same 4 logs, 3 runs per group: on daef1d3, before this change,
agents with lessence scored 20.0 of 24 against 19.49 with grep only and found
8.3 of 48 error kinds on kubelet against 14; on 65e8664, with the complete
map, they scored 20.34 against 19.34 and found 19.3 of 48 against 11.3. Test `the_default_run_prints_every_group_on_every_corpus`
and `##CASE lessence-xs1f`.
