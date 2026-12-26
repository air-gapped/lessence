# `--distill`, `--anonymize` (development tooling)

Hidden flags; not on `--help`, not in README or the skill. Code:
`src/distill.rs`, `src/anonymize.rs`; tests: `tests/integration/test_distill.rs`.

```
lessence --distill [--members N] [--anonymize] [--anonymize-words FILE] [--seed N] [FILE]
lessence --anonymize [--anonymize-words FILE] [--seed N] [FILE]
```

Conflicts (usage error naming both flags): `--distill` with `--format`,
`--summary`, `--fit`, `--top`, `--explain`, `--diff`, `--preflight`.
Neither log-writing mode accepts `--sanitize` or `--sanitize-pii`. Use `--anonymize` to invent replacements.
`--anonymize-words` implies `--anonymize`. Other input controls
(`--threads`, `--threshold`, `--min-collapse`, `--disable-patterns`) apply.

## Output contract

Stdout is a log: a subset of the input lines, original order, one line per
input line selected, no headers. Lines are byte-identical to the input
unless `--anonymize`. Exit 0 only when every self-check below passed; a
failed check prints what was lost and exits 1.

## What a distillation has to prove

`--distill` reproduces the input's templates (the `normalized` field of
JSON groups) for every group containing at least one non-record line.
For groups made entirely of JSON object records, it preserves every
record kind and as many templates as the byte budget permits. Counts
and membership may differ. An unexpected template fails the check, except
one that JSON records alone show: a copy with fewer records of a group can
show `<DECIMAL>` where the input showed `<VARIES>`.

A kind is the set of top-level keys, regardless of key order or nested
values. The default text map's parser recognises the records, including
objects after a whitespace-separated metadata prefix. A copy contains
only source lines, so its kinds are a subset of the source's. Comparing
the number of distinct kinds in both logs therefore checks coverage.

What may not be lost, and is checked before exit 0:

- **Every token-type structure.** The sorted token types of a group's
  representative line. Tetragon's 133 groups are twelve structures.
- **Every token type that fires**, anywhere, including one that appears on
  a single late member of one group.
- **Both kinds of split.** A *literal* split is two groups that agree for a
  long way and then say a different word — the pair a widened template
  would swallow first. An *anchor* split is two groups the folder promises
  never to merge whatever they look like, `success=yes` against
  `success=no`.
- **A group that still folds**, with at least `--min-collapse` members:
  below three, no variation is computed at all, so a file of singletons
  proves a template and nothing under it.
- **A `<VARIES>` slot.**
- **A capped rollup**, where the corpus can afford one (see below).

Proportion is deliberately *not* carried. A group of 200 000 occurrences
and a group of six prove the same shapes, so the distilled file shows the
shapes and drops the multiplicity. Counts live in the golden inventory,
which is taken from the original.

## Selection (`--distill`)

Per group formed by the folder (a group re-founded after a flush window is
its own group):

1. every member whose arrival changed the group's template (replay of
   `mark_varying_words`, uncapped — the set cannot outgrow the template's
   own words);
2. one member per distinct normalised form in input order, up to
   `DISTILL_FORMS` (`MAX_EVENT_WORDS + 1`, currently 7). Groups joined
   during folding can store members in a different order.
   For a folded word family, also keep the founders that supplied the
   first seven distinct words counted by the fold. A numeric value or
   another form of the same word does not count toward those seven.
3. one member per token type the members above do not already carry;
4. the earliest remaining members until `--members` (default 3) is reached;
5. every line of a group below `--min-collapse` (unfolded lines) as is.

Then across groups, one bucket per structure. Each bucket keeps the busiest
group, the group nearest it by shared template prefix, one group per
distinct anchor value, and one group per distinct set of literal words (the
busiest; groups that differ only inside placeholders share a set). On long
lines the literal-word sets are handed out after the anchor values, the same
way, from what the anchor values left of the budget. Where the lines are small (mean at most
`DISTILL_CHEAP_LINE_BYTES`, 512) it keeps all of them. Where they are not,
proving an anchor costs another copy of the event, which is nothing on a
syslog line and megabytes on a 23 KB Kubernetes event, so the further values
share one budget for the whole input, `DISTILL_ANCHOR_PROOF_BUDGET_BYTES`
(1 MiB). Every bucket keeps its busiest anchor value outside the budget.
The rest are handed out round-robin over the buckets, in bucket order, one
more value per bucket per round, each bucket's values in first-seen order;
each costs the bytes of the lines its group adds, and the hand-out stops at
the first value that would pass the budget. One value per bucket left a log
of 1.5 KB lines with a tenth of its events; under the budget it keeps all of
them, and a log of 23 KB lines keeps about 45 values more. The
same threshold decides which group may carry the extra members that push a
rollup past `ROLLUP_DISTINCT_CAP`; at most one group per input carries them.

With `--anonymize`, selection runs on the anonymised log.

### Why the selection folds its own output

A distilled corpus is what every later gate reads as correct, so it may
never itself demonstrate an over-fold. Whether two groups stay apart cannot
be predicted — the input often keeps them apart only because thousands of
lines sat between them, and once those are gone they may merge. So the
selection folds its result and checks. Where a chosen pair merged, the
bucket picks its most *distant* group instead, and if that merges too it
keeps its primary alone and claims no split there.

Each selection gets one repair pass before the split check. First add
the earliest record of each missing kind, even beyond the budget. If a template
is missing and its group was skipped, add its first line, or its selected
members for a `<VARIES>` template. This catches different arrangements of
placeholders around the same literal words. If a selected group averaging
at most 512 bytes lost its template, add further distinct forms in input
order up to 64 members. For example, when a name occurs with two versions, dropping
its earlier version can make other names fold together. For groups averaging over
512 bytes, these additions share a quarter of the initial selection's
byte size. Replay the copy once more if any lines were added. A note on
stderr counts JSON-only templates omitted because of this limit. Those
omissions alone leave the exit code at 0. A missing kind, any other
missing template or any other unexpected template causes exit 1.

Selection keeps separate groups as evidence when a widening slot would
absorb an earlier group. If this happens in either log, the template
check folds that log again with normal absorption enabled.

## `--anonymize`

Same original value → same invented value for the whole run; two originals
never share an invention. Mapping is in memory only. `--seed N` makes a run
reproducible; default seed is random.

| Class | Invention |
|---|---|
| IPv4 | random in `10.0.0.0/8`; inputs sharing a /24 share one |
| IPv6 | prefix class kept (`fe80::`, `fd..`); `::1` and `::` unchanged |
| MAC | random, locally-administered bit set |
| UUID / ULID | random of the same kind |
| hex id, hash, `sha256:` digest | random hex, same length and case |
| email | invented local part and domain, TLD kept |
| FQDN, `<HOST>`, hostname labels | invented labels, same count and length class, TLD kept |
| k8s generated tails (template hash, `-x2k9p`, digitless five-char tails, ordinals) | random, same alphabet and length; component words kept; a name of pure words unchanged |
| credential values (`password=`, `token=`, `-p …`, JWTs — `folder::credential_spans`) | random, same length and charset; a value under 6 characters, or a key reached through a `/` (a URL path segment), is prose and is left alone |
| `--anonymize-words FILE` entries (one per line, case-insensitive) | invented word of the same length; matched at word and `%XX` boundaries |
| everything else (timestamps, numbers, paths, program names, levels, prose) | unchanged |

Replacement is boundary-aware: `db` is not rewritten inside `dbus`; `%XX`
counts as a boundary. DNS names are also replaced inside paths and URLs.
Every match from `NetworkDetector::dns_shaped_spans` is replaced, even in
a package name, Java stack frame or Kubernetes API group. If the extended
scan finds a longer name containing a match, it replaces the whole name.

The extended scan allows underscores inside labels and requires a final
alphabetic label of at least two ASCII letters. Only additional matches
can be exempt as files, systemd units, package references, API groups or
syslog priorities. With three or more labels a file suffix needs evidence
such as a preceding directory or a source line number. URL hosts take
precedence over these exceptions. Use the vocabulary file for single-label
names. A name seen only with escaped dots and a directory such as
`/var/www/example-web.service/` that resembles a systemd unit can remain unchanged.

## Self-checks (all run before exit 0)

1. Coverage: every structure, every token type, every kept group's own
   template, and the folded / `<VARIES>` / capped states of the
   (anonymised) input are still present after folding the output. The
   template sets must match except for the budgeted JSON omissions above.
2. Survivors: no value of an invented class from the input remains in the
   output (boundary-aware; classes the table leaves unchanged are not
   checked). Lines containing backslashes or percent signs are also checked
   for replaced names after decoding escaped dots and slashes. If an alias
   survives, the log is withheld. Only the count is printed.
3. Vocabulary: no `--anonymize-words` entry remains — an entry of 6 or more
   characters is checked case-insensitively as a substring anywhere; a
   shorter entry is checked case-insensitively only at token boundaries
   (the same rule `at_token_boundary` uses: whitespace, quotes, brackets,
   `- _ . / : , = %XX`, not inside a run of letters/digits). A long word
   glued to other letters (`epycd`) is not replaced and fails here — add
   the glued form to the file.
4. DNS names: every name found by scanning the output must be an invention
   from this run, even if the input scan missed it. A failure identifies
   the output line and withholds the entire log.

## Measured (2026-09-20, `--distill --anonymize --seed 1`, release build)

The eighty corpora of `examples/originals/` together: 86 057 → 11 463
lines, 57.6 MB → 4.14 MB. `k8s_tetragon.log` 1 629 → 64 lines (37.9 MB →
0.98 MB); it holds 133 groups of twelve structures, and the distillation
keeps the structures. `kubelet.log` 70 548 → 720 lines.

Folding the whole distilled set costs 0.89 s in one process, against 4.25 s
for the same work as eighty subprocesses — which is why the corpus sweeps
in the test suite are bounded-parallel rather than serial.

## Where it is used

`make distill` (`scripts/distill.sh`, `docs/verification.md`): every
original in `examples/originals/` → `examples/distilled/<name>.log`; golden
inventory and acceptance rules there. The gate reads only the distilled set.
A raw log from a device is distilled and anonymised in one step and the raw
file deleted.
