---
name: lessence
description: >-
  Folds a large log into its distinct events, each with count, level, first
  line number and first/last timestamp; nothing hidden. Use it instead of
  tail/head/grep sampling to diagnose a log over ~200 lines: map first, then
  read the raw lines of the events that matter.
when_to_use: >-
  For kubectl or docker logs, journalctl, CI and build logs, test failures,
  crash-looping pods, a wall of log text, "what's actually failing", a root
  cause that happened earlier, or a log to feed an LLM. Not for short output,
  tail -f, or a search for a known keyword alone; if partly exploratory, use
  it.
license: MIT
---

# lessence ("log essence"): the map of a log, then the lines that matter

lessence prints every distinct event of a log on one line, with its count,
level, first line number and the timestamps of its first and last line, so
no `wc`/`head`/`tail` recon pass is needed. The answer is in the raw lines
of the few events that matter; the map says which lines to read.

**Run lessence with no pipe after it.** Never put `| head`, `| tail` or
`| grep` on its output: a cut map hides events. Map too big for the
context? Use `--overview N`, a short view that declares what it leaves out.

**A preview is not the map.** When a tool saves a long output to a file and
shows only its start, read that file to its end in slices (`Read` with
offset and limit, or `sed -n '1,400p'`, `'401,800p'`, ...) before
answering, or rerun with `--overview N`. The first screen misses the events
printed below it.

## The workflow

**1. Map.** Run it on the whole log, once.

```bash
lessence app.log                       # a file
kubectl logs deploy/api | lessence     # or anything on stdin
cargo test 2>&1 | lessence             # stderr too
```

stdout: the briefing, a `map:` line with the event total, then every event
on one line (errors, warnings, the rest; rarest first). `--report DIR` also
keeps the complete folded JSON in a `report.jsonl` named on the `report:`
line.

```
[1x] id=93 error L263 E0909 20:00:10.852784 → E0909 20:00:10.852784  <TIMESTAMP>    <PID> controller.go:195] "Failed to update lease" err="Put \"<PATH>\": unexpected EOF"  variation: not recorded (not computed for this group, or none)
[6x] id=163 info L346 I0909 20:42:35.018774 → I0914 09:34:32.806964  <TIMESTAMP>    <PID> kubelet_network_linux.go:50] "Initialized iptables rules." protocol=<VARIES>  variation: ... VARIES=2 ["IPv4"|"IPv6"]
```

Count, `id`, level, `L<n>` (first line in the source), the stamps of its
first and last line as written, the template, the values per slot.

**2. Pick events:** errors and warnings (at the top); rare events (`[1x]`;
in a test run these are the failures); bursts, an event whose first and last
stamps are seconds apart among events that run all day (JSON
`time_range.bunched` names the run); anything unexpected for this system. A
big count spread over the whole log is usually routine: judge by time, not
count.

**3. Read the raw lines** of each picked event, in the log itself.

```bash
sed -n '263p' app.log                       # the event's first line (L263)
sed -n '255,270p' app.log                   # what happened around it
grep -nF 'Failed to update lease' app.log   # its lines: the template's literal words
jq 'select(.type=="group" and .id==93)' -- '<report path>'   # with --report: its values, line numbers, time_range
```

`grep -F` takes a run of literal words with no placeholder in it. Other
events can share those words (here, the same call with another `err=`): add
a second `grep -F` on more literal words. Search the log, not lessence's
output: the output has placeholders where the values were.

**Confirm every count and every absence in the raw log before stating it.**
One event can sit in several map lines (a variant, a different field), so a
count read off one line can be too low. Report the number `grep -cF` on the
literal words gives; say "never", "none" or "no X" only after a `grep -F` for
X finds nothing. Which value is behind most lines comes from the raw log too:
`grep -F '<literal words>' app.log | grep -oE '<value shape>' | sort | uniq -c | sort -rn | head`.
When a command is refused, rerun it without the refused part.

## Picking the run

| Situation | Command |
|---|---|
| Any large log, cause unknown | `lessence app.log` |
| Only a known keyword ("show the panics") | `grep -n panic app.log` |
| Live source, `tail -f`, no EOF | `... \| lessence --no-report` |
| Only the latest events matter (problem is live now) | `tail -N`: recency is the filter |
| Stack traces (test runs, Java, Python) | `lessence --frame-continuations app.log` |
| Map too big for the context | `lessence --overview 50 app.log` |

JSON output, `--explain`, comparing two logs, masking hosts: the table at
the top of `references/flags.md`. `--top N` and `--summary` rank by count,
so a one-off error is not among them: use them for dominant behaviour
(crash loops, capacity), never to find the cause.

## Reading the map

- **Briefing** (first block): `format:` decides jq or grep for step 3;
  `levels:` how many errors there are to read. More (span, busiest stretch,
  token classes) is in the JSON briefing: `references/flags.md`, "Other jobs".
- **Times are as written**, never given a year or zone the log lacks; in a
  log out of time order they are not the earliest and latest (JSON
  `time_range.first_seen`/`last_seen` are).
- **A template is a claim** about every member. A placeholder replaces a
  value; words, field names and levels stay literal. A slot that holds 6 or
  fewer different words across the log splits into one line per word
  (`Server Busy` and `Server Reject` are two lines). `<VARIES>` marks where
  members differ in a value or in more than 6 words; its values and counts
  are on the line (`VARIES=2 ["IPv4"|"IPv6"]`). `∅` counts members with
  nothing there.
- **JSON records get a key map**, one line per kind of record (same top-level
  keys): `[975x] L1..L1627 {"proc":{"binary":"27 values","status":"255×4|127×2"},"level":"info×960|error×15","cluster":"prod"}`.
  A key with 6 or fewer values shows each with its record count (rare values
  are signal); a key with more says how many values it holds; a value every
  record carries is shown bare. Read the records with jq:
  `sed 's/^[^{]*//' app.log | jq -c 'select(.level=="error")'` (the sed drops
  a prefix such as `[pod/name/container] `).
- **`variation:` counts**: `IPV4=287` is exact, `ip>=64` a lower bound. The
  values shown are the most frequent, each with its line count:
  `[218.92.0.188×1079|107.0.200.227×17|…]`.
- **Nothing is dropped.** The `report:` line says `groups: N total, N
  printed, 0 omitted` and whether the input was complete.

## When the run fails

Exit 1, empty stdout, `report: not written (…)` on stderr: the `--report`
dir is on tmpfs or passed `--report-max-bytes`. Rerun with a dir on disk, or
without `--report`. A `--report` dir is never pruned: delete old `run-*`.

## This skill and the binary

With this skill in context, do not run `lessence --skill`; `lessence --help`
is the authority on flags. After an upgrade, reinstall:

```bash
mkdir -p ~/.claude/skills/lessence/references
lessence --skill > ~/.claude/skills/lessence/SKILL.md
lessence --skill flags > ~/.claude/skills/lessence/references/flags.md
```

## References

- `references/flags.md`: every flag, other jobs, the saved report, templates
  shape by shape, time ranges, CI exit codes (`lessence --skill flags`).
- `references/reading.md` (repo only): the briefing, text mode and JSON
  fields, jq recipes.
- Repo only: `references/sources.md`, `references/trigger-evals.json`,
  `references/choice-evals/`, `docs/format-json-schema.md`.
