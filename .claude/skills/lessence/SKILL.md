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

# lessence ("log essence"): every distinct event of a log, most useful first

lessence prints each distinct event of a log once, with its exact line count,
level, first and last line number, first and last time and a timeline. The
output is ranked, so the top answers most questions:

1. **Headline** (first 2 KB): lines, time span (`time (stamps of N of M
   lines)` when the span covers only some lines), event totals; `dominant:` the
   events with the most lines; `errors:` the main error and warning events;
   `moments:` when behaviour changed (events that start, stop or burst).
2. **Sections**: first every error, warning and rare event, each followed
   by its first raw line and up to 3 raw lines after it (`L<n>| …`, verbatim,
   cut at 300 characters with the cut marked); then changes over time,
   frequent and one-off runs (boot banners, dumps), as many as fit.
3. The whole output is at most 28,000 bytes. When anything is left
   out, the last line says `not shown: N events (M log lines)`; run
   `lessence --overview all app.log` for the full map, every event once.

## The workflow

**1. Run it once on the whole log, with no pipe after it, alone in its own
shell call** (no other command chained before or after it), so its output
arrives whole.

```bash
lessence app.log                   # or: kubectl logs pod | lessence
```

The default output fits in 28,000 bytes, so it is read whole. If its
last line says `not shown:` and the question needs the rest, run
`lessence --overview all app.log` (the full map, every event, no limit):
when that is long, your tool saves it to a file and shows the first ~2 KB,
the headline; read more in slices (`sed -n '1,150p' <file>`), stopping
once you have what the question needs.

**2. Answer from the map where you can.**

```
[450x] id=25 error L206..L18125 Sep 13 17:52:27 → Sep 20 09:53:20 |▂█▁  ▃▁ ▂▁▁| ERROR:Unknown interface index <VARIES> seen even after reload  VARIES=38 values
```

- `[450x]`: exactly 450 lines of the log match this template. One kind of
  happening can be several lines of the map (variants): add them up.
- `L206..L18125`: first and last line in the log. Times are as written.
- `|▂█▁  ▃▁ ▂▁▁|`: where in the log's whole time span the lines fall (12
  slices, same span for every event): a gap is silence, a single block a burst.
- `[new from …]` (its earliest line), `[stopped after …]` (its latest line),
  `[burst 36 of 43 lines in …–…]`: a change in time. A `moments:` time is the
  window (a 24th of the span) the change falls in.
- `<NAME>` placeholders stand for values that differ; `SLOT=a×3|b×2` lists
  them when there are few. Literal words hold for every line of the event.

**3. Read raw lines only for what the map cannot say**: the value behind a
placeholder, the lines around an error, the cause just before a failure.

```bash
sed -n '200,215p' app.log                 # around L206
grep -nF 'Unknown interface index' app.log | head -5   # literal words of a template
```

**Last step, always: check every number, time and absence you will state,
in one batch.** A map line's count is exact for that one template, but the
kind of event a question asks about is often spread over several map lines
(variants, other fields, other pods), so a count read off one line is
often too low. Before answering, put one check per stated fact into a
single command:

```bash
for p in 'connection refused' 'Back-off restarting failed container'; do
  printf '%s\t' "$p"; grep -cF "$p" app.log; done
grep -nF 'Pod already exists' app.log | sed -n '1p;$p'   # first and last time
```

Use the raw log's numbers when they differ from the map's. Say "never",
"none" or "not logged" only after a `grep` for it finds nothing. Do not
re-run lessence with other flags to fish.

**Times:** a `[new from …]` or `[stopped after …]` tag is relative to the
event's own source; in output merged from several pods or files, a source
that starts late was usually cut by the collector, not changed.

## Picking the run

| Situation | Command |
|---|---|
| Any large log, cause unknown | `lessence app.log` |
| Only a known keyword | `grep -n keyword app.log` |
| Live source, `tail -f` | `... \| lessence --no-report` |
| Stack traces (tests, Java, Python) | `lessence --frame-continuations app.log` |
| Every fact as JSON (counts, line numbers, times, sections) | `lessence --format json app.log` |

## This skill and the binary

With this skill in context, do not run `lessence --skill`; `lessence --help`
is the authority on flags. Reinstall after an upgrade:
`lessence --skill > ~/.claude/skills/lessence/SKILL.md`. Every flag:
`references/flags.md` (`lessence --skill flags`).
