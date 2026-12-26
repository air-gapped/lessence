# CONTEXT.md — what to know before changing lessence

Orientation for an agent arriving cold. Everything here is what the code does
*not* say: vocabulary, what the gates actually prove, what is on disk but not in
git. Commands and architecture are in `CLAUDE.md`; the design principles and who
the tool is for follow from the first paragraph of `CLAUDE.md`; gate mechanics in `docs/verification.md`;
the dev flags in `docs/distill.md`. This file does not restate them.

Numbers below were measured on 2026-08-30 at commit `d3fdf21`. They are facts
with a shelf life — re-measure rather than cite.

## Vocabulary

**Event**: one kind of thing that happened, usually every line one log statement writes, where only the values differ (user names, IPs, times). The map shows one line per event, with the event's real count. Two lines that look alike but report different happenings ("+sdown" and "+reboot") are two events. An over-fold shows two events as one line. An under-fold splits one event over several lines, so each line's count is smaller than the event's.

Three words that are easy to blur, and are not the same property:

**Distilled** — a *coverage* property, and what `--distill` produces. The
smallest log that still proves everything the original proved: every
token-type structure, every token type that fires, both kinds of split
(literal and anchor), a group that still folds, a `<VARIES>` slot, and a
capped rollup where the corpus can afford one. The self-checks enforce
exactly that list — `docs/distill.md`, "What a distillation has to prove".

**Complete** — a *fidelity* property: every distinct event of the original
present, the output folding to the same template set. This is what
`--distill` used to mean, and it is no longer produced by anything. It was
abandoned on 2026-09-20 because it is not a useful test asset: a corpus
holding one event in 133 literal spellings became 133 groups of it, and the
eighty corpora came to 57.6 MB, most of what the suite spent its time
folding.

**Miniature** — a *proportion* property. The file still reads like a log:
relative frequencies survive, so a big group keeps more lines than a small
one. This was carried by a log-scaled member sample, which `--distill` no
longer takes. It is deliberately gone: proportion is not something a
distilled corpus claims, and the counts that matter live in the golden,
which is read from the original.

They fail independently, and the one that matters is coverage. A file can
be proportional and missing a rare shape, which is the worst case — a gate
then passes by absence.

**The self-checks enforce coverage. Nothing enforces proportion, and
nothing is meant to.**

Other terms as this repo uses them:

- **corpus** — one log under `examples/`. `originals/` is raw material, read by
  studies and the value eval and never by a gate; `distilled/` is what every gate runs on.
- **golden** — `examples/distilled/<name>.golden`, every template of that corpus
  with its count. See the next section for what it does and does not prove.
- **group** — a cluster of lines the folder considers one event.
- **template** — the single line shown for a group. It is a *claim*: every
  literal word and every placeholder must hold for every member.
- **anchor** — a field matched for equality, never scored, so lines that differ
  there can never join. See below.
- **over-fold** — two distinct events shown as one. The worst failure: the
  reader trusts the summary and never learns the hidden event existed.
- **under-fold** — one event shown as several. Costs tokens, hides nothing.
  When in doubt, split.

## What the gates prove — and what they do not

`scripts/gate.sh` sets its verdict to FAIL on the eight conditions `CLAUDE.md`
lists under `make gate`. Five of them, in more detail:

1. a newly added `##CASE` that is **vacuous** — it passes on the baseline
   binary, so it could never have caught anything (counted but not failed
   when `release-check` compares against the last release);
2. a **perf regression** over +1% (`instructions:u` on distilled kubelet);
3. `--explain` and `--format json` **disagreeing on a corpus where the
   baseline agreed exactly** (the `modes` line; see below);
4. **peak RSS** over the +32 MiB allowance, or not established at all
   (default run and `--overview all`);
5. the **default output size** (stdout/stderr bytes or tokens) over the
   reviewed baseline plus max(128, 1%), or the size check erroring out.

**Vacuity is a per-commit property.** The check runs with `GATE_BASE=HEAD`
before every commit, so a `##CASE` added since the check existed failed on
the build it was committed against (or says `holds-on-base`); cases older
than the rule were never proven that way. `make release-check` runs
the same gate against the last tag, and there a case that passes on the tag
means only that the tag never had the defect: it appeared and was fixed in
between, or the case predates the rule and guards behaviour the tag already
had. On 2026-09-17, 52 of 200 cases were in that state against v0.4.5, every
one of them run by the v0.4.5 binary with exit 0 and satisfied by its output
(`lessence-km2`). release-check therefore counts them and prints the count;
it does not fail on them, and re-running the tag check cannot make a case
vacuous that the commit-time check accepted.

**A golden change never fails the gate.** Changed goldens are printed for a
human or agent to read and judge. So this line:

```
golden: 80 corpora, 0 changed
```

immediately after `BLESS=1 make distill` proves only that the goldens were just
written from the current build. It is not evidence of correctness, and reporting
it as such is a mistake that has been made in this repo.

The golden is a **change detector, not an oracle**. The oracles are:

- a `##CASE` in `tests/fixtures/fold_regressions.log` that demonstrably fails on
  the previous binary (the gate checks this for you);
- an owned-shape test such as those in
  `tests/integration/test_constitutional_compliance.rs`, which assert a property
  rather than a recorded output and so cannot be laundered by a re-bless.

Corollary worth internalising: if a defect is recorded into the goldens by a
re-bless, every later gate run agrees with the defect. That is how a 606-group
explosion in `k8s_traefik` passed green for a day.

**The golden was blind to the mode users get.** It is taken from
`--explain --threads 1`, and until 2026-11-15 the single-threaded default text
output and `--format json` evicted live groups past 1,000 while `--explain`
did not — so the golden never exercised eviction. Eviction is now removed:
every mode and every thread count holds every group to the end of the run.

That was not a theoretical gap. `lessence-940` emitted a recurring event as
several records with its count split across them — 210 duplicated templates in
2,214 on the distilled 7-day journal — and the gate said `golden: 80 corpora, 0
changed` both while the defect was live and after it was fixed. It could
neither catch it nor confirm the repair; a hand-written reproduction had to do
both.

Since `lessence-xoq` the gate covers this without a second golden: for every
corpus it runs both modes on both binaries and counts the inventory rows
(`count<TAB>template`) the two modes do not share. The two modes must report
the same events with the same counts; where they do not, one of them is wrong.
A corpus on which the baseline binary agrees exactly **must still agree
exactly** and a new disagreement there is a FAIL: that is the shape of
`lessence-940`. A corpus that already disagrees on the baseline has its count
printed for reading, not judged, because any normalization change moves it by
a few rows either way. The history of that count is the history of the
streaming path: the `lessence-682` merge took the 7-day journal from 516 to
481, and `lessence-3ck` — indexed similarity matching against retained
founders in their original order — took the three journal corpora (481, 142,
43) to zero. The retained-founder machinery was removed with eviction on
2026-11-15.

**Line order decides how far groups merge.** Clustering is one pass: a line
joins the first group whose founder accepts it, so the same lines in another
order can end in more, smaller groups. Both results are true of their lines.
What is guarded is the dangerous form: the reverse-order test in
`tests/integration/test_fold_regressions.rs` fails when a case's groups are
regrouped crosswise between the two orders, and lists the cases where one
order only merges further (`FOUNDER_ORDER_DECIDES_THE_MERGE`).

## The corpora

`examples/` is gitignored, so **nothing in git records which corpora exist**.
That absence caused a confident claim that no JSON access-log corpus existed
while `k8s_traefik` had been present all along. Check before claiming:

```bash
ls examples/distilled/*.log | wc -l
/usr/bin/grep -l '^\[pod/' examples/distilled/*.log | wc -l
```

As of 2026-11-09: **81 corpora, 12,626 distilled lines, 7.62 MB** (they
were 85,606 lines and 57.6 MB until `--distill` became minimum-sufficient).
By shape:

| shape | count |
|---|---:|
| text | 26 |
| timestamped text | 16 |
| kubectl-prefixed text | 12 |
| kubectl-prefixed klog | 8 |
| kubectl-prefixed JSON per line | 7 |
| syslog / journal | 5 |
| JSON per line | 4 |
| klog | 2 |

Largest by lines: `epyc_7days_journalctl` 1,136 · `cilium_full` 874 ·
`k8s_rook_ceph` 789 · `kubelet` 749 · `host_fedora_journal` 629.

Two facts that matter when judging a diff:

- **27 corpora carry the `[pod/<pod>/<container>]` kubectl prefix** on 100% of
  their lines — every `k8s_*.log`. A change touching that prefix moves 27
  goldens and no others.
- **`kubelet.log` carries no `[pod/` prefix**, and it is the perf corpus. Its
  golden moving during a prefix-only change means the change leaked outside its
  class — a bug to chase, not to bless.

## Anchors: the invariant

`anchor_hash` (`src/normalize.rs`) reads identity fields from the raw line
and folds their hash into the line hash, so two lines whose anchor values differ
can never join one group — matched, never scored. A 200 and a 500 for the same
route are two events however alike the rest of the line reads.

**The invariant: an anchor that separates groups must be visible on the shown
line.** Otherwise the split is real but invisible — many groups print
byte-identical templates, the reader cannot tell them apart, and the output is
worse than either folding or splitting honestly would have been.

Enforcement lives in `tests/integration/test_constitutional_compliance.rs`:

- `a_route_split_is_visible`, `a_pod_prefix_split_is_visible`, and
  `an_http_status_class_split_is_visible` gate the closed route, pod-prefix,
  and HTTP-status classes;
- `call_site_traceback_and_program_splits_are_visible` gates the call-site,
  Python-frame, and program-field classes on their affected corpora;
- `audit_syscall_outcomes_stay_visible_and_separate` checks that raw audit
  syscall records keep `success=yes` and `success=no` separate and visible,
  with all input lines accounted for under their outcome;
- `invisible_anchor_splits` (`#[ignore]`, reports but does not gate) catalogues
  the rest. Run it with:
  `cargo test --release --test integration invisible_anchor_splits -- --ignored --nocapture`

Status identity is shown in place as `<STATUS_2XX>` in structured fields and
`<HTTP_STATUS_2XX>` in quoted HTTP responses, using the same match for hashing
and rendering. Generic fields also cover process exit codes; they retain
their numeric facts without being labelled HTTP. Codes within a class still
agree. A status field inside a protected route query is retained
as a class marker beside the route skeleton. The status gate checks every
distilled corpus containing an HTTP status anchor; the route gate no longer
excludes status-class differences. The historical table below predates this
fix (`lessence-a8t.1`) and the completed streaming fixes.

Exact call-site, Python-frame and program-field identities now stay literal
in the template (`lessence-a8t.2`): a frame keeps its file, line and function,
and `exe=`/`"binary":` fields keep the program path. The hasher and renderer
read the same capture spans. An ordinary path outside these anchored
grammars still becomes `<PATH>`.

CLI option names are no longer erased by the path detector (`lessence-a8t.8`).
Recognized `--long-options` and single-letter `-f` options are matched
identities, with their values left variable. Hashing and rendering use the
same capture; template alignment keeps each name and enclosing quote intact
when arguments vary. Single-dash words such as `-sdown` remain prose.
No command-name vocabulary is involved. `execution_commands_preserve_options_operations_and_counts`
checks every Git execution message and Trace command in the ArgoCD corpus,
including option spelling and per-command input/output counts.

PCI addresses now retain their exact `domain:bus:device.function` text
(`lessence-a8t.3`). Hashing and rendering use the same recognizer. An address
inside a rendered route is shown beside its skeleton, with repeated
addresses kept in order. Template construction treats an address as one
fixed unit, so varying path text around it cannot erase part of the address.
`pci_address_splits_are_visible` gates the two
hardware corpora that carried this invisible-anchor class.

Systemd unit subjects now show the unit skeleton used by the anchor
(`lessence-a8t.4`): `modprobe@loop.service` stays distinct from
`modprobe@fuse.service`, while `session-482.scope` and `session-629.scope`
both show `session-<N>.scope`. Opaque hex/UUID runs show `<ID>`, including
systemd's escaped UUIDs. Exact names whose instances were replaced remain
in the `NAME` facts. Hashing and rendering consume one shared parser;
mount/device units and messages about starting a unit keep their existing
unanchored behavior. `systemd_unit_splits_are_visible` gates this class.

Quoted HTTP requests keep method, route and protocol version as separate
template fields (`lessence-a8t.5`). When methods vary, the template shows
`"<VARIES> /route HTTP/<DECIMAL>"`; the route stays visible and the `VARIES`
facts count the methods themselves. This changes template construction,
not which requests may join. The route visibility gate includes the
rook-ceph corpus that exposed this final request-target class.

Prose HTTP requests also carry method and route identities (`lessence-a8t.10`):
`GET http request: URL` and a method immediately followed by a full HTTP URL
use the same capture for hashing and protection. The authority is variable,
rendered as `<HOST>`; routes use the existing numeric/opaque-ID skeleton and
omit queries. Full targets remain in `PATH` facts. The corpus gate
`prose_http_requests_preserve_methods_routes_and_counts` checks each method
and route's input/output total, so a rare POST cannot hide among GET polling.
A route-shaped field value (`url=https://…/login`, `path=/api/v1/users/42`,
`"uri":"/x"`; key named `…path|uri|url|route`, value a full URL or absolute
path, quoted or after `=`) is anchored and rendered by that same prose-target
helper on any record, with or without a method field (`lessence-oub`). A
segment that is an opaque run plus an extension (`<ID>.wal`) keeps the
extension.

Open classes as of 2026-08-30 — **237 templates / 411 redundant groups across 17
corpora** (down from 370 / 653 / 24 before the kubectl-prefix class was closed):

| class | templates | groups |
|---|---:|---:|
| not anchor debt — streaming eviction (`lessence-940`) | 104 | 129 |
| PCI address | 75 | 204 |
| HTTP status class | 30 | 32 |
| systemd unit | 18 | 32 |
| program field (`exe=`, `"binary":`) | 4 | 4 |
| klog call site | 3 | 4 |
| request target (residual) | 3 | 6 |

Notes on that table:

- The **unexplained** bucket is not anchor debt. Their sharing groups have
  identical anchor values on both sides: this is `lessence-940`, streaming
  eviction re-forming a group under a key it already used. Eviction was
  removed on 2026-11-15, so this class has no mechanism left; the table has
  not been re-measured since. `nearest.anchor_mismatch`
  is therefore not a reliable per-pair signal — `nearest` may point at a third
  group entirely.
- The **request-target residual** is not an unfixed erasure. The route *is*
  rendered, then `<VARIES>` overwrites it: `"GET /route HTTP/<DECIMAL>"` is one
  unit (a quoted run of ≤3 words) and the HTTP verb differs between members, so
  the whole unit varies. The access-log anchor hashes target and status class
  but not the method.

When closing a class, follow the shape of the two already closed: render the
anchor's identity as text, from a helper the hasher and the renderer **share**,
so what is grouped on and what is shown cannot drift.

CPU fields with millicpu values (`lessence-a8t.9`) are recognized before
JSON/key-value and duration detectors erase the field/unit distinction.
They render as `<CPU_QUANTITY>`, retain exact value samples, and contribute
to a separate `cpu_quantities` statistic. Plain and escaped field delimiters
share one recognizer; unrelated minute durations on the same line still
normalize normally. Unitless CPU fields are ambiguous with processor IDs
and retain their existing behavior. The owned corpus gate checks all CPU
fields in the operator's configuration diffs, their samples and hit counts.

Decimal measurements cannot donate a digit-only substring to the timestamp
detector (`lessence-a8t.11`). Numeric epoch candidates touching a preceding decimal
point or an unmatched following fractional part are rejected. Legitimate
fractional-second epochs and whole ms/us/ns epochs retain their existing
recognition policy. `command_timings_remain_decimal_measurements` checks
that every ArgoCD command timing remains a decimal, with all lines accounted
for. The normalizer retains the complete measurement as one duration token.

## The binary archive

`make install` keeps a copy of every binary it puts on PATH, under
`~/.local/share/lessence/installed/`, named `lessence-<version>-<short-sha>`
(plus `-dirty`). This exists because a regression was once bisected only after
restoring a binary from a restic snapshot: the installed build was 51 commits
behind and nothing recorded which commit it was.

Use it to check that a new `##CASE` actually fails on the previous build, and to
compare before/after on a real corpus without guessing what was running.

## Why this file exists

Written after a session in which four confident claims were wrong and each was
overturned by a measurement that took under a minute: two root causes inferred
from a commit message rather than measured, the corpus inventory above, and a
rendering edge case defended in argument that occurs in zero of 120 anchor
identities.

The facts were all in the repo. The failure was asserting from memory instead of
reading, so the useful habit is narrow: **before claiming what a corpus contains,
what a gate proved, or why a fold split, run the command.** The commands are in
this file for that reason.
