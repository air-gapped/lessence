# Reading lessence output

The briefing, the `--no-report` text mode and the JSON records, field by
field. SKILL.md has the workflow; this file is what each part of the output
means. Every JSON field: the repo's `docs/format-json-schema.md`.

## The briefing (read this first, every time)

Every run — text mode, `--explain`, `--preflight` — starts with the facts that decide the
next command. In a default run it is the first block of
the stdout overview; under `--no-report` it is a stderr footer after the folded
output; `--preflight` prints the same facts as its entire JSON document;
`--explain`'s summary record carries it as `briefing`. `-q` drops that rendered
block — on stdout in a default run, on stderr under `--no-report` — and never
touches the JSON. Below as `--overview 5` prints it: only that short view
has the `map:` line; the default run puts `format:` and `levels:` under its
headline and ends the block with a `sections:` line.
```
--- lessence briefing: kubelet.log (1,039 lines)
map: 179 of 358 events below, in group ID order. Errors and warnings are selected first. ...
format:  plain 1,018 (98%), logfmt 21 (2%)
levels:  928 of 1,039 lines carry a level: error 377, warn 19, info 532; the other 111 carry none
---
```

Read it top to bottom, and let it decide the next command:

- **`format:`** decides `jq` vs `grep`/`awk` before the first command is
  written. `format: json 100%` on argocd means every downstream query is a
  `jq` one-liner; a mixed or plain-dominant log means `grep`/`awk`.
- **`levels:`** decides whether to read every error or fold within them.
  `error 31` on argocd means read all 31 directly — no need to
  compress further. `error 8,000` means read the error groups, then grep the raw log.

The text prints no computed time: no duration, rate or chart. The JSON
briefing (`--preflight`, or `briefing` in the `--format json` summary)
holds the rest:

- **`span`** — `first`/`last` are the earliest and latest stamp, as written,
  among the lines whose stamps read on one clock (the clock most stamped lines
  use; `compared_lines` of `stamped_lines`). `first_line`/`last_line` are the
  stamps on the first and last stamped line. `in_time_order: false` says the
  stamps run backwards somewhere (merged pods, threads). `year_known` and
  `zone_known` say whether those stamps state a year and a zone: lessence
  never supplies either, so with `year_known: false` the durations hold and
  no date is absolute; a span of yearless stamps over half a year is `null`,
  since it may cross a year end.
- **`templates.shown[].span_seconds`** separates routine from real: on argocd
  `22,527` over 5h 50m is TLS-config housekeeping, `31` within one second is
  the restart that answers "what happened". Rank by `span_seconds`, not count.
  `first_epoch`/`last_epoch` are given only for stamps with a year and a zone.
- **`histogram`** — line counts per bucket between the earliest and latest
  stamp; `busiest_pct` is out of every input line, stamped or not.
- **`tokens`** — `occurrences`/`distinct` per class decides whether a class is
  a facet or a correlation key:
  - **Low distinct relative to occurrences** (uuids 1,285 / 101, kubelet) is a
    facet: about 101 pods, each recurring. Group by it — `jq` the `K8S_POD` samples,
    or grep one and expect many hits.
  - **Distinct near occurrences** (uuids 46,662 / ~46,001) is a per-request
    correlation key: pull one failing line's id and grep that exact id across
    the file.
  - `distinct_exact: false` marks an HLL estimate (past 2048 distinct values),
    accurate to a few percent.
- **`templates.singletons`** — nonzero means a tail of one-off events; they are
  the `[1x]` lines of the map.

Full field reference (every field, every type, both JSON locations):
`docs/format-json-schema.md`, "`Briefing` schema".

## Text mode (default)

```
2026-09-09T13:00:09Z ERROR [handler-3] Failed to connect to 10.0.1.50:5432 - timeout
[+58 similar | 2026-09-09T13:00:09Z → 2026-09-09T13:59:09Z | ipv4×4, port×2]
2026-09-09T13:59:09Z ERROR [handler-3] Failed to connect to 10.0.1.53:6379 - timeout
WARN [pool-1] slow query took 3ms user=u1
[+38 similar | varies×2 {u0×20, u1×20}]
WARN [pool-1] slow query took 120ms user=u0
INFO [auth] Login succeeded user="admin@corp.com"
```

A folded group prints its first member, the marker, then its last member.

- **`[+N similar]`** = N more members between the two shown lines. High N = repeating problem.
- **`… → …`** = the timestamps on the group's first and last line, exactly as written. In a log out of time order these are not its earliest and latest; the JSON `time_range.first_seen`/`last_seen` are.
- **Bursts** are in the JSON: `time_range.buckets` and `time_range.bunched` (see `references/flags.md`, "Reading a group's time range"). The text marker names no run.
- **`ipv4×4`** = 4 distinct IP addresses in this group. Low count = narrow problem; high count = widespread.
- **`ipv4×2 {10.0.1.50, 10.0.1.51}`** = up to 3 distinct values are listed inline, and the list is then complete; from 4 up only the count shows — the values are in the JSON `samples`.
- **`port×2`** = count-only classes never list values.
- **`varies×2 {u0×20, u1×20}`** = an untokenised word that differs between members, each value with its member count.
- **A template with several `<VARIES>` slots lists one `varies×` per slot, in template order** — the first `varies×` is the first `<VARIES>`. Each slot keeps its own 64-value cap and its own most-frequent-plus-rarest samples, so a rare value in one slot is not crowded out by another:

  ```
  failed to start "db" on node "n1"
  [+2 similar | varies×2 {"db"×3, "cache"×1}, varies×4 {"n1"×1, "n2"×1, "n3"×1, "n4"×1}]
  failed to start "db" on node "n4"
  ```
- **`hash×64+`** = the distinct-value cap (64) was hit. The `+` means "at least 64 and possibly many more."
- **Few groups** = one dominant problem (focused debugging)
- **Many groups** = diverse issues (investigate each group)
- **Lines WITHOUT `[+N similar]`** = unique events — often the actual root cause

## JSON mode (`--format json`)

The final summary and `--preflight` include `schema_version: 1`, structured
`version` (semver/build/target), `input_hash`, and `degraded` with actionable
`code`, `count`, `message`, and `repair`. Check `degraded` before drawing a
conclusion from partial input: it names skipped overlong lines, a line-limit
cutoff, and exact failed-source counts. Empty `degraded` means input was
complete; output/sample limits still live in `completeness`.

`input_hash` identifies the ordered raw source bytes and boundaries, excluding
filenames; it is not a hash of the output or a standalone cache key. Its value
is null for sanitized, failed-source, or truncated runs, with an explicit
`unavailable_reason`. Overlong skipped bytes still contribute when all input
reached EOF. A missing final summary means no completion claim; inspect exit
status too. Library output without recorded ingestion uses `not_recorded`.
See the repo's `docs/format-json-schema.md` for the exact aggregate encoding.

Each folded group is a JSON object on one line (JSONL). The last record
is a `"summary"` with aggregate statistics. Key fields per group:

```json
{
  "type": "group",
  "count": 847,
  "normalized": "<TIMESTAMP> ERROR [handler-3] Failed to connect to <IP>:<PORT> - timeout",
  "time_range": {"first_seen": "2026-09-09T13:07:09Z", "last_seen": "2026-09-09T14:52:33Z", "first_line": "2026-09-09T13:07:09Z", "last_line": "2026-09-09T14:52:33Z"},
  "variation": {
    "IPV4": {"distinct_count": 4, "samples": ["10.0.1.50", "10.0.1.51", "10.0.1.99", "10.0.2.1"], "capped": false},
    "PORT": {"distinct_count": 2, "samples": [], "capped": false}
  }
}
```

- **`time_range.first_seen` / `last_seen`** — the group's earliest and latest stamp, as written; `null` when its members' stamps read on two clocks (a zone on some, none on others) or are yearless and more than half a year apart. **`first_line` / `last_line`** — the stamps on its first and last line, which the text prints.
- **`time_range.buckets`** — the group's timestamped members per time bucket, on the same grid as the briefing's `histogram` (`bucket_seconds` is the same, `buckets[i]` covers the same seconds as `briefing.histogram.buckets[i]`, from the earliest stamp `span.first`; only a group whose stamps read on the briefing's clock has them), so a group's share of any stretch of the log is one division. Present when at least 3 members carry a timestamp and they fall in more than one bucket. `bunched` (only on a bunched group) is the text clause as data: `first_bucket`/`last_bucket`, `members` in that run, `pct`, and `from`/`to` as the clause writes them:

  ```json
  "time_range": {"first_seen":"2026-09-09T09:00:00Z","last_seen":"2026-09-09T16:58:14Z","first_line":"2026-09-09T09:00:00Z","last_line":"2026-09-09T16:58:14Z","bucket_seconds":1198,"buckets":[1,0,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,98],"bunched":{"first_bucket":23,"last_bucket":23,"members":98,"pct":98,"from":"16:55","to":"16:58"}}
  ```
- **`variation`** — per-token-type distinct counts and sample values. This is the key field for triage: agents can answer "which IPs?", "how many distinct UUIDs?", "which namespaces?" from a single invocation. Hostnames appear under their own `FQDN` key since 0.4.4 (older versions mislabeled them `IPV4`). A syslog/journal line's positional host — `<TIMESTAMP> gw-core dnsmasq[<PID>]:` — folds to `<HOST>` and appears under its own `HOST` key, so the same event from several devices is one group.
- **`samples`** — up to 7 values, deterministic (same input = same samples across runs). Empty for count-only types (TIMESTAMP, NUMBER, DURATION, PORT, PID, KEY_VALUE). `samples_complete` says whether the list is every distinct value, and `omitted_sample_values` how many are not listed.
- **`VARIES`** — where a group's members disagree in something no detector tokenised (`Unreachable` vs `Timeout`, `Busy` vs `Reject`, a bare word vs a placeholder); the group's `normalized` shows `<VARIES>` there, keeping a shared field name in front (`msg=<VARIES>`) and treating a quoted value with spaces as one slot. Its `samples` are ordered by `sample_counts` (most frequent first, the rarest last), so a 1-in-7,000 outcome is visible without reading the raw lines; `∅` counts members that have nothing in the slot. A slot can also stand for words only some members have: `+ [ <VARIES> -f <PATH> ]` with `{∅×3, !×1}` means three lines read `+ [ -f …]` and one `+ [ ! -f …]` — a template never hides a word a member holds. Text mode shows the same as `varies×N {word×count, …}`. The entry pools every slot of the template; when `normalized` holds two or more `<VARIES>`, `VARIES.slots` carries one entry per slot in template order (`slots[0]` is the first `<VARIES>`), with the same fields, its own cap and its own `samples_complete` — read `slots` to know which slot a value filled. A line that differs from a group's founder in two or more sentence words (verb and outcome) founds its own group instead.
- **`capped: true`** — distinct_count is a lower bound (`distinct_count_kind: "lower_bound"`; otherwise `"exact"`).
- **`normalized`** — the template with `<TOKEN>` placeholders; this is what lessence groups by.
- **What stays literal** — a placeholder replaces a value, never a field's name or a log level, and fields that identify the event (call site, program, option name, status class, unit, route) stay on the line: two templates that differ in such a word are two different events. Per-shape rules: references/flags.md, "Reading a template".

## jq on a saved `--format json` run

```bash
lessence --format json app.log > /tmp/run.jsonl
# groups with the most distinct IPs (broad vs narrow problem)
jq -r 'select(.type == "group") | "\(.count)x | IPs: \(.variation.IPV4.distinct_count // 0) | \(.normalized[:80])"' /tmp/run.jsonl
# which pods
jq -r 'select(.type == "group" and .count >= 100) | .variation.K8S_POD.samples // [] | .[]' /tmp/run.jsonl
# slots that hit the distinct-value cap (high cardinality)
jq -r 'select(.type == "group") | .variation | to_entries[] | select(.value.capped) | "\(.key): >=\(.value.distinct_count)"' /tmp/run.jsonl
# the hosts of a syslog/journal event
journalctl --since today | lessence --format json \
  | jq -r 'select(.type=="group" and .variation.HOST) | "\(.count)\t\(.variation.HOST.samples|join(","))\t\(.normalized[:80])"'
```

Output is deterministic (same input, same bytes except `elapsed_ms`) and
streams: JSONL parses line by line.

## Other jobs

```bash
# two pods: compare structure, not timestamps
kubectl logs pod-a 2>&1 | lessence --essence --no-report > /tmp/a.txt
kubectl logs pod-b 2>&1 | lessence --essence --no-report > /tmp/b.txt
diff /tmp/a.txt /tmp/b.txt
# several logs: errors and template count per file
for f in /tmp/*.log; do
  echo -n "$(basename "$f"): "
  lessence --preflight "$f" | jq -r '"error \(.levels.error) of \(.lines) lines, \(.templates.total_groups) distinct templates"'
done
# tabular rows (DB stats, vmstat) may group wrongly at the default 83
lessence --threshold 50 tabular.log
# CI gate: exit 1 when a line matches, also behind | head
lessence --fail-on-pattern "ERROR|FATAL" app.log
```
