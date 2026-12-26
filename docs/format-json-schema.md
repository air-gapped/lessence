# `--format json` output schema

Lessence's JSON output mode (selectable via `--format json` or
`--format jsonl`) emits a stream of one JSON object per line
([JSONL](https://jsonlines.org/)), followed by a single terminating
summary record. This is the canonical format for programmatic
consumption — agents, automation, CI pipelines — and is the reason
the structured-folding-output feature exists.

This same schema-1 stream is what a **default run with `--report DIR`
saves to `report.jsonl`** (see `src/report.rs`): the report is produced by this
renderer with the same options, so the report's records and its summary
are the records `--format json` would have printed, byte for byte, except
`elapsed_ms`. `tests/integration/test_report.rs` asserts that equality on
every distilled corpus. Nothing here changes when a run saves a report —
the schema, the record order and the version are the same.

The map a default run prints is read back from the finished report (a
temporary file, removed before exit, when no `--report` was given)
(`src/overview.rs`). The default (`--overview all`) renders every record once,
one line each, and prints them ranked by each record's `section`: errors,
warnings, changes over time, rare, frequent, one-off runs, under a
`## <section> (<n> events)` heading.

`--overview N` uses two passes. The first keeps bounded heaps for severe,
rare and frequent groups. For positive N, the second pass gives errors and
warnings priority in the byte budget and considers up to N other groups.
It prints entries in ascending group ID order. Full entries span multiple lines.
The entry limit and `RECORD_GUARD` (16 MiB per record) bound the short
view's memory use.

## Why JSONL

- **Streaming-friendly.** Consumers can parse records as they arrive
  and stop early when their context budget is exhausted. Truncating
  JSONL at any line boundary leaves a valid partial result.
- **Pipe-native.** Composes cleanly with `jq`, `grep`, `head`, `awk`.
- **Unambiguous.** Each record is a self-contained object. No need
  to track nesting state across lines.

## Record types

Two record types, discriminated by the `type` field:

1. **`"group"`** — one per flushed PatternGroup, in the same order the
   text-mode output would emit them.
2. **`"summary"`** — exactly one, at the end of the stream, carrying
   the aggregate statistics (input lines, compression ratio, timing,
   per-pattern hit counts).

## Group record

```json
{
  "type": "group",
  "id": 3,
  "count": 1273,
  "token_types": [
    "HASH",
    "IPV4",
    "NAME",
    "PATH",
    "QUOTED_STRING",
    "TIMESTAMP",
    "UUID"
  ],
  "normalized": "E<TIMESTAMP> nestedpendingoperations.go:<NUMBER>] Operation for volume <UUID> failed, err: <QUOTED_STRING>",
  "first": {
    "source": "kubelet.log",
    "line": "E0909 13:07:09 ...",
    "line_no": 412
  },
  "last": {
    "source": "kubelet.log",
    "line": "E0909 13:45:17 ...",
    "line_no": 9874
  },
  "time_range": {
    "first_seen": "E0909 13:07:09",
    "last_seen": "E0909 13:45:17",
    "first_line": "E0909 13:07:09",
    "last_line": "E0909 13:45:17"
  },
  "variation": {
    "HASH": {
      "distinct_count": 64,
      "samples": ["a1b2c3d", "e4f5g6h", "i7j8k9l", "m0n1o2p", "q3r4s5t", "u6v7w8x", "y9z0a1b"],
      "capped": true
    },
    "IPV4": {
      "distinct_count": 14,
      "samples": ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6", "10.0.0.7"],
      "capped": false
    },
    "PATH": {
      "distinct_count": 3,
      "samples": ["/var/lib/pods/pod-a", "/var/lib/pods/pod-b", "/var/lib/pods/pod-c"],
      "capped": false
    },
    "TIMESTAMP": {
      "distinct_count": 1273,
      "samples": [],
      "capped": true
    }
  }
}
```

### Field reference

| Field | Type | Description |
|---|---|---|
| `type` | string | Always `"group"` for group records. |
| `id` | integer | Monotonic counter within a run. Stable: 0 for the first group flushed, 1 for the second, and so on. Resets per invocation. |
| `count` | integer | Number of input lines that joined this group. For a group of 1, this is 1 (no folding). |
| `level` | string, optional | The most severe level among the group's members (`fatal`, `error`, `warn`, `info`, `debug`, `trace`), by the same per-line classifier as `briefing.levels`. Absent when no member carries a level. |
| `level_inferred` | boolean, optional | Present with `level`. `true` when every member that carries the group's level got it from the shape of its message rather than from a level the line states: a level word opening the message followed by `:` (`error:`, `Warning:`, `error[E0308]:`, `fatal error:`), a bracketed level or `level=` field past the first bytes, GitHub Actions `##[error]`/`##[warning]`, test-runner `FAILED`, `FAIL:`, `--- FAIL`, Rust `thread '…' panicked at`, Python `Traceback (most recent call last)`, or an exception name (`ValueError:`, `java.io.IOException:`) opening the message. The message starts after leading `[...]` prefixes, a timestamp, a CI log's tab-separated prefix before its timestamp, and after a timestamp a syslog `host tag:` header. A level word inside a sentence never counts. |
| `section` | string | Where the default text map ranks the group, the first that matches: `errors` (level error or fatal), `warnings`, `changes` (a `change` below), `one-off` (a singleton whose first line is within 2 lines of another singleton's, in a run of 4 or more in one source: boot sequences, dumps, banners), `rare` (3 lines or fewer), `frequent`. |
| `change` | object, optional | How the group's activity changes over the log's span (earliest to latest stamp on the briefing's clock), for a group of 5 or more members stamped on that clock. `kind`: `burst` (at least 80% of its stamped members inside a window of 2/24 of the span; `at` and `until` bound the window those members fall in, `members` counts them), else `new` (first member after the first 25% of the span; `at` the earliest member's own stamp, `until` the latest member's when the group also stopped, else `null`), else `stopped` (last member before the last 25%; `at` the latest member's own stamp, `until` `null`). `slice` (0..=23) is the 24th of the span the change falls in, and `moment` / `moment_end` that slice's first and last minute: the window the headline's `moments:` names. Times as `time_range.bunched` prints them: `HH:MM` (a burst's window, a slice) or `HH:MM:SS` (a member's own stamp), with seconds when the log spans under an hour, with the date when the log spans more than one day. Present on a group of any section; a group with no change has none. |
| `token_types` | array of strings | Sorted list of token type discriminant names that appeared in the group's first or last line. UPPERCASE convention. Deterministic across runs. |
| `normalized` | string | The first line's normalized form (variable parts replaced with `<TOKEN>` placeholders). This is the "template" that agents group lines by. A placeholder replaces a field's value and keeps its name (`timeout=<KEY_VALUE>`, `podStartSLOduration=<DURATION_FIELD>`), and a generated name keeps its component (`nginx-<SUFFIX>`); a log level (`[error]`, `level=info`) is never replaced. PII-masked if `--sanitize-pii` is set. |
| `first.source` | string \| null | Explicit input filename exactly as supplied to lessence, or null for stdin. |
| `first.source_label` / `last.source_label` | string | Present for multiple inputs. The map uses the basename, the supplied path for colliding basenames, and numbered suffixes such as `#2` for repeated paths. Stdin uses `-` and its `source` remains null. |
| `first.line` | string | The first input line that created this group, as-is. PII-masked if `--sanitize-pii` is set. |
| `first.line_no` | integer | Exact 1-indexed line number within `first.source`, or within stdin when `source` is null. |
| `last.source` | string \| null | Source of the group's last representative, with the same semantics as `first.source`. A group can span input files. |
| `last.line` | string | The most recent line added to this group (before it flushed). Same semantics as `first.line`. |
| `last.line_no` | integer | Exact 1-indexed line number within `last.source`, or within stdin when `source` is null. |
| `time_range.first_seen` | string \| null | The group's earliest stamp, as written: each member's own stamp (see `first_line`) is read, and the earliest to the second is kept. `null` when no member's stamp can be read, when the members' stamps read on two clocks (one states a zone or a year the other does not), or when yearless stamps lie more than 182 days apart, so that they may cross a year end. |
| `time_range.last_seen` | string \| null | The group's latest stamp, as written; `null` with `first_seen`. |
| `time_range.first_line` | string \| null | The stamp on the group's first line, exactly as written; the text map and the folded text print it. A line with two or more stamps is stamped by the one a time field holds (`time`, `ts`, `timestamp`, `@timestamp`, `@t`, `datetime`, `asctime`, any case), else by its first. `null` when the line has no stamp. |
| `time_range.mixed_clocks` | bool, optional | `true` when the members' stamps read on two clocks (one states a zone or a year the other does not); absent otherwise. The text map then prints no time range for the group: no first-to-last range holds across two clocks. |
| `time_range.last_line` | string \| null | The same for the group's last line. |
| `time_range.bucket_seconds` | integer, optional | Width of a bucket in `time_range.buckets`: always the briefing's `histogram.bucket_seconds`. Present together with `buckets`. |
| `time_range.buckets` | array of integers, optional | The group's timestamped members per bucket, on the briefing histogram's grid: same length, and `buckets[i]` covers the same seconds as `briefing.histogram.buckets[i]` (from the earliest stamp `span.first`). Only a group whose members' stamps all read on the briefing's clock has buckets. Never exceeds the log-wide count in any bucket; sums to the members whose timestamp places on a clock. Absent when fewer than 3 members do, or when they all fall in one bucket. |
| `time_range.bunched` | object, optional | Present only when the group is bunched: at least 10 timestamped members over at least 4 buckets of its own span (first to last non-empty bucket), and the shortest run of consecutive buckets holding ≥ 90% of them covers at most a quarter of that span — in buckets, and in the seconds between the run's first and last member against the group's. Fields: `first_bucket`, `last_bucket` (inclusive indices into `buckets`), `members` (in the run), `pct` (`members` as a percentage of timestamped members, rounded down), `from`, `to` (the run's first and last member's time: `HH:MM` when the group stays on one date, else with the date, the year only when the stamps state one; seconds when the two would otherwise read the same; in UTC when the stamps state a zone, else the log's own wall clock). The text prints no run. |
| `time_range.timeline` | string, optional | The group's stamped members over the log's span (earliest to latest stamp on the briefing's clock) in 12 cells, as the default text map draws it between `|`: a space for a cell with none, else `▁▂▃▄▅▆▇█` scaled to the group's own fullest cell. Absent for a group of fewer than 3 members, when the log has no span, or when the group's stamps read on another clock. |
| `variation` | object | Per-token-type rollup metadata. See below. |

### `variation` sub-schema

CPU resource fields expressed in millicpu use `CPU_QUANTITY` in
`token_types` and `variation`. Their exact textual values (for example
`750m`) are sample-worthy; existing sample caps and completeness fields apply.
The summary's `pattern_hits.cpu_quantities` and briefing token class
`cpu_quantities` count these values separately from durations.

Each key is a token type name (UPPERCASE, matching `token_types`).
Types are sorted alphabetically (BTreeMap iteration order) for
deterministic diffs across runs.

Each value records both the bounded data and how to interpret its counts:

| Field | Type | Description |
|---|---|---|
| `distinct_count` | integer | Number of distinct values seen for this token type across the group's lines. Types that list samples (addresses, paths, ids, names, `VARIES`) count up to 16,384 distinct values; count-only types (TIMESTAMP, NUMBER, PID, ...) stop at `ROLLUP_DISTINCT_CAP`. When `capped: true`, this is a lower bound. |
| `distinct_count_kind` | `"exact"` \| `"lower_bound"` | Explicit interpretation of `distinct_count`. |
| `samples` | array of strings | The most frequent values with `sample_counts`, most frequent first, the rarest value last, ties in byte order (`VARIES`: every distinct word up to `ROLLUP_DISTINCT_CAP`). When the count is capped, the values seen before the cap. Empty for count-only token types (TIMESTAMP, NUMBER, DURATION, SIZE, PORT, PID, ...) — those report distinct_count only. With `--sanitize-pii`, EMAIL samples collapse to `<EMAIL>`, email values embedded in other types' samples are masked as well, and credential-class values in samples are masked (`<SECRET>`/`<JWT>`/`<KEY>`). |
| `capped` | boolean | `true` if the `ROLLUP_DISTINCT_CAP` was hit during accumulation. `distinct_count` is then a lower bound. `false` means `distinct_count` is exact. |
| `sample_counts` | array of integers | How many of the group's lines carried each entry of `samples`, same order. Present when the distinct count is exact. |
| `samples_complete` | boolean | Whether `samples` contains the complete distinct set. |
| `omitted_sample_values` | count object | Distinct values not included in `samples`; lower-bound when capped. |
| `slots` | array of objects | `VARIES` only, and only when `normalized` holds two or more `<VARIES>`: one entry per slot, in template order (`slots[0]` is the first `<VARIES>`), each with the fields above and its own `ROLLUP_DISTINCT_CAP`. The `VARIES` entry itself pools every slot. Absent for a one-slot template, where the entry already is that slot. |

### Sample-worthy vs count-only token types

**`VARIES`** is not a token type. It reports where a group's members
disagree in something no detector tokenised — `Unreachable` folded with
`Timeout` on similarity, a bare `board` folded with `<FQDN>`, `+sdown` with
`<FLAG>` — and the group's `normalized` template shows `<VARIES>` there, so
the shown line never claims a word half the members lack. A placeholder on
one side is a claim the other side breaks, so it varies too. A shared field
name stays in front of the slot (`msg=<VARIES>`, `"NodeName":<VARIES>`), and
a quoted value with spaces in it is one slot (`controller=<VARIES>`). Every
member's value is counted (`sample_counts`), and the samples list every
word up to `ROLLUP_DISTINCT_CAP` (64), most frequent first (the text line
names the six most frequent plus the rarest): `Server Busy` ×7,164 with one `Server Reject`
is visible as `["Busy","Reject"]` / `[7164, 1]`, not as "distinct_count 2".
Members with a different word count are aligned by longest common
subsequence; a template word a member has no counterpart for varies and is
counted as `∅`. The reverse holds too: words a member has where the
template has none open a `<VARIES>` of their own there, one slot for a run
of them, counted as those words for the members that have them and as `∅`
for the rest — `+ [ <VARIES> -f <PATH> ]` with `["∅","!"]`, never a
`+ [ -f <PATH> ]` that hides the `!`. A line whose extra words cannot be
shown as a slot of their own (they touch a neighbouring word with nothing
between) founds its own group. A line that disagrees with a group's founder in two or more
words of the sentence — the verb and the outcome, `Synchronization … succeeded`
beside `Connection … lost.` — is not folded into it at all: one differing
word is a name or a value, two are another event.

A template with several slots reports each one apart. The `VARIES` entry
pools them, as it always has (a value counted in two slots shows the sum),
and `slots` holds each slot's own entry in template order, so a reader can
tell which slot a value filled and a slot with many values cannot crowd a
rare one of another slot out of the cap. Each slot's samples follow the same
rule as the pooled entry: every word, most frequent first. From
`failed to start <VARIES> on node <VARIES>`:

```json
"VARIES": {"distinct_count": 6, "samples": ["\"db\"", "\"cache\"", "\"n1\"", "\"n2\"", "\"n3\"", "\"n4\""], "sample_counts": [3, 1, 1, 1, 1, 1], ...,
  "slots": [
    {"distinct_count": 2, "distinct_count_kind": "exact", "samples": ["\"db\"", "\"cache\""], "sample_counts": [3, 1], "capped": false, "samples_complete": true, "omitted_sample_values": {"value": 0, "kind": "exact"}},
    {"distinct_count": 4, "distinct_count_kind": "exact", "samples": ["\"n1\"", "\"n2\"", "\"n3\"", "\"n4\""], "sample_counts": [1, 1, 1, 1], "capped": false, "samples_complete": true, "omitted_sample_values": {"value": 0, "kind": "exact"}}
  ]}
```

Text mode lists the slots the same way, one `varies×` per slot:
`[+2 similar | varies×2 {"db"×3, "cache"×1}, varies×4 {"n1"×1, "n2"×1, "n3"×1, "n4"×1}]`.

**Sample-worthy** (identity types — samples are useful): `UUID`,
`IPV4`, `IPV6`, `MAC`, `HOST`, `PATH`, `EMAIL`, `HASH`, `K8S_NAMESPACE`, `K8S_NAME`, `K8S_VOLUME`,
`K8S_PLUGIN`, `K8S_POD`, `QUOTED_STRING`, `NAME`, `HTTP_STATUS`,
`HTTP_STATUS_CLASS`, `BRACKET_CONTEXT`, `JSON`.

**Count-only** (measurement types — samples would be noise):
`TIMESTAMP`, `PORT`, `PID`, `THREAD_ID`, `DURATION`, `SIZE`, `NUMBER`,
`KEY_VALUE`, `LOG_WITH_MODULE`, `STRUCTURED_MESSAGE`.

The classification is calibrated against real logs; see
`docs/rollup-calibration.md` for the rationale and evidence.

## Summary record

Exactly one, at the end of the stream.

```json
{
  "type": "summary",
  "input_lines": 73421,
  "output_lines": 2841,
  "compression_ratio": 96.13,
  "collapsed_groups": 312,
  "lines_saved": 70580,
  "patterns_detected": 73421,
  "elapsed_ms": 847,
  "pattern_hits": {
    "timestamps": 70000,
    "ips": 10000,
    "ports": 1000,
    "fqdns": 500,
    "hashes": 8000,
    "uuids": 3000,
    "pids": 400,
    "durations": 2000,
    "cpu_quantities": 0,
    "http_status": 0,
    "sizes": 20,
    "numbers": 5000,
    "paths": 20000,
    "json": 100,
    "quoted_strings": 400,
    "names": 100,
    "brackets": 1000,
    "key_values": 2000,
    "log_modules": 10,
    "structured": 10,
    "kubernetes": 300,
    "emails": 0,
    "macs": 0
  },
  "completeness": {
    "complete": false,
    "input": {
      "complete": true,
      "processed_lines": 73421,
      "skipped_overlong_lines": {"value": 0, "kind": "exact"},
      "unprocessed_after_max_lines": {"value": 0, "kind": "exact"},
      "failed_sources": {"value": 0, "kind": "exact"}
    },
    "groups": {
      "complete": true,
      "emitted": 2841,
      "total": {"value": 2841, "kind": "exact"},
      "omitted_by_top": {"value": 0, "kind": "exact"},
      "omitted_by_summary_cap": {"value": 0, "kind": "exact"},
      "omitted_by_fit": {"value": 0, "kind": "exact"},
      "omitted_error_warn": {"value": 0, "kind": "exact"},
      "fragmented_by_retention_cap": 0
    },
    "variation_values": {
      "complete": false,
      "capped_entries": 3,
      "sampled_entries": 87,
      "uncomputed_groups": 12,
      "omitted_values": {"value": null, "kind": "unknown"}
    }
  }
}
```

### Field reference

| Field | Type | Description |
|---|---|---|
| `type` | string | Always `"summary"`. |
| `input_lines` | integer | Lines accepted for folding. Consult `completeness.input` for skipped or unread input. |
| `output_lines` | integer | Total lines in the formatted output (sum of lines per flushed group record — one line per group in JSON mode). |
| `compression_ratio` | number | `(lines_saved / input_lines) * 100`. Zero if no compression. |
| `collapsed_groups` | integer | Number of groups with `count >= min_collapse`. |
| `lines_saved` | integer | Total lines folded away by grouping. One definition across every output mode: each collapsed group preserves 3 lines (first + marker + last), so it saves `count - 3`. Agrees with the text-mode footer and `--stats-json` for the same input; derive any other measure from per-record `count`. |
| `patterns_detected` | integer | Total number of lines where at least one pattern token was detected. |
| `elapsed_ms` | integer | Wall-clock milliseconds from start of processing. **This is the only intentionally non-deterministic field.** Diff tools should exclude it when comparing runs. |
| `pattern_hits` | object | Per-category token-hit counts, one key per token type (nothing is lumped — ports, json, quoted_strings, names, brackets, key_values, log_modules and structured each have their own counter since v0.5). Keys are lowercase category names shared with `--stats-json`. |
| `completeness` | object | Document-level contract for omitted input, groups, and variation values. `complete` is true only when all three sections are complete. |

### Completeness and count kinds

Every omission count is an object with `value` and `kind`, with one exception,
`groups.fragmented_by_retention_cap`:

1. `exact`: `value` is the complete count.
2. `lower_bound`: at least `value` items were omitted; more may exist.
3. `unknown`: the remainder cannot be counted without consuming data that the selected limit intentionally stopped reading, so `value` is null.

`input` reports exact overlong-line skips, an unknown remainder after
`--max-lines`, and failed input sources. `groups` reports exact omissions from
`--top`, the 30-pattern JSON `--summary` cap, and `--fit`; `omitted_error_warn` is how
many of those omitted groups hold a fatal, error or warn member, and in a
default run's report how many such groups the `--overview N` view left out (0 by default,
where every group prints). `variation_values`
aggregates bounded samples and rollup caps; groups below `--min-collapse` have
no computed rollup and therefore make the omitted-value count unknown.

`groups.fragmented_by_retention_cap` is a bare integer, not a `{value, kind}`
object, and is always `0`: it counted groups emitted early when the
single-threaded fold evicted live groups, and every group is now held to the
end of the run. It stays in the record so the schema does not change.

`--summary --format json` remains JSONL: it emits at most 30 ordinary group
records followed by this summary record. Omit `--summary` when every group
must be emitted.

## Determinism

**The output is byte-identical across runs** on the same input, with
one exception: `summary.elapsed_ms`. All other fields are reproducible:

- Group `id` is a monotonic counter, stable within a run.
- `token_types` is sorted.
- `variation` keys are sorted (BTreeMap).
- `samples` are ordered by count, ties in byte order, so the same input
  gives the same samples on every platform.
- `first_seen` / `last_seen` / `first_line` / `last_line` are strings
  copied from the input. `first_seen` and `last_seen` are chosen by the
  time they state, `first_line` and `last_line` by line order — in a
  multi-source log out of time order the two pairs differ.

To verify determinism:

```bash
lessence --format json my.log > /tmp/run1.jsonl
lessence --format json my.log > /tmp/run2.jsonl
diff <(jq -c 'del(.elapsed_ms)' /tmp/run1.jsonl) \
     <(jq -c 'del(.elapsed_ms)' /tmp/run2.jsonl)
```

Expected output: empty.

## Using this from an agent

The design case for this feature is AI agents that pipe large logs
through lessence to produce a triage-ready summary. Typical queries:

### "Which pods had this error?"

```bash
lessence --format json kubelet.log \
  | jq -r 'select(.type == "group" and .count >= 100)
           | .variation.K8S_POD.samples[]?'
```

### "When did this start?"

```bash
lessence --format json app.log \
  | jq -r 'select(.type == "group" and .count > 50)
           | "\(.normalized): \(.time_range.first_seen)"' \
  | head -20
```

### "How many distinct UUIDs are we seeing?"

```bash
lessence --format json pipeline.log \
  | jq '[.type == "group"
         | select(.)
         | .variation.UUID.distinct_count // 0]
        | add'
```

### "Which patterns hit the cap?"

A capped entry means at least `distinct_count` distinct values; the full
variation was not retained. These patterns are worth investigating:

```bash
lessence --format json prod.log \
  | jq -r 'select(.type == "group")
           | .variation
           | to_entries[]
           | select(.value.capped == true)
           | "\(.key): ≥\(.value.distinct_count)"'
```

## Known limitations

- **`time_range` is not chronologically ordered.** It's based on
  first-line/last-line input positions, not parsed timestamp
  comparison. For most logs this matches chronology; for merged
  multi-source logs it may not.
- **Counts can be off by ≤ cap on the 1% tail.** Groups that hit
  `ROLLUP_DISTINCT_CAP` report `distinct_count` as a lower bound with
  `capped: true`. Consumers should treat these as "many".
- **`pattern_hits` keys in the summary are legacy lowercase** to
  match the pre-feature `--stats-json` output. The `variation` map
  inside group records uses UPPERCASE conventions. The two are
  independent.
- **A saved report's rename is less durable on Windows.** On Unix the
  run directory is fsynced after `report.jsonl.partial` is renamed to
  `report.jsonl`; Windows cannot open a directory as a file, so there the
  rename is `std::fs::rename` without write-through and is as durable as
  NTFS journaling makes it.

## Run metadata (schema version 1)

The final JSONL `summary` record and the top level of `--preflight` add
`schema_version`, `version`, `input_hash`, and `degraded`. Group records,
`summary.briefing`, text/markdown output, and stderr `--stats-json` do not gain
these fields. Preflight keeps its existing top-level briefing fields.

- `schema_version`: integer `1`. Additive fields retain this version;
  incompatible record changes require a new version.
- `version`: `{ "semver": "<package version>", "build": "<build ID>",
  "target": "<target triple>" }`, using the same compiled identity as
  `--version`. Build IDs are non-empty strings and can include `-dirty` or
  be `unknown`; they are not necessarily hexadecimal commits.
- `input_hash`: `{ "algorithm": "sha256", "scope": "ordered-source-bytes-v1",
  "value": "<64 lowercase hex digits or null>",
  "unavailable_reason": "<reason or null>" }`. `value` is a JSON null when
  unavailable, not the string `"null"`. Available digests have a null reason.
- `degraded`: an array of input omissions with stable `code`, `count`
  (`{value, kind}`, as in completeness), `message`, and `repair` fields.
  Repairs are explanatory text, not shell commands.

The degradation codes, in fixed order, are:

| Code | Count | Repair |
|---|---|---|
| `input.overlong_lines_skipped` | Exact skipped physical lines | Increase `--max-line-length` to analyze those lines |
| `input.max_lines_reached` | Unknown unprocessed suffix size | Remove `--max-lines` and rerun the same inputs |
| `input.failed_sources` | Exact failed input opens | Correct paths/access reported on stderr and rerun all requested sources |

`degraded` is empty if and only if `completeness.input.complete` is true in
the JSON summary. It does **not** imply that every group or variation value
was shown: output caps and sample limits still use the other completeness
fields. Preflight derives its degradation from the same ingestion facts.
Missing timestamps, sanitization, and `--fail-on-pattern` matches are not
input degradation. `failed_sources` now reports an exact count, including
multiple failures, instead of the previous lower bound of one.

### Input identity

The digest covers raw bytes, including line terminators, ANSI escapes, and
lines skipped for length. It is published only after all requested sources
were opened and reached EOF. No second pass or suffix read is done to finish
a digest. Hashing uses fixed-size state beyond the existing ingestion buffers.
A skipped overlong line can therefore coexist with an available raw-input
digest: identity is not a claim that every line was analyzed.

The unavailable reasons, in precedence order, are `sanitized`,
`failed_sources`, `max_lines`, and `not_recorded`. Sanitized runs do not
compute or publish raw-input identity. `not_recorded` is for library callers
that did not supply a raw-ingestion digest. A `--max-lines` cutoff may read
ahead, but never publishes that partial hash. Exactly reaching EOF at the
limit leaves the complete digest available.

Each source contributes `L_j`, its raw byte length, and `D_j`, its SHA-256
as 32 binary bytes. With `N` requested sources, the aggregate is SHA-256 of:

```text
ASCII("lessence-input-hash/ordered-source-bytes-v1") || 0x00 || U64LE(N) ||
  (U64LE(L_j) || D_j for each source in argument order)
```

This is an aggregate identity, not `sha256sum` of a file. Source order and
boundaries matter; names do not. One file and stdin with identical bytes
hash equally, including empty input. An empty source participates; two sources
are not equivalent to their concatenation. LF, CRLF, and missing final LF
are different raw inputs. Zero sources hash only the domain and `U64LE(0)`;
CLI input with no filenames means one stdin source, not zero sources.

Do not use this digest alone as an output-cache key: options, source labels,
and binary versions can change results independently. Same-binary comparisons
should compare all metadata and omit only `elapsed_ms`.

One or more failed opens preserve the existing exit-1 behavior while successful
sources still produce their final report. All opens failing, read/UTF-8 errors,
and fatal output errors keep their existing failure paths: no new successful
empty report is synthesized. Require a final summary and inspect exit status;
partial JSONL group output without a final summary makes no completeness claim.
A fail-pattern match can exit 1 with a complete digest and empty `degraded`.

## `Briefing` schema

The orientation block an agent should read before deciding what to run next.
It appears in three places, all from the same struct so they can never drift:

1. **`lessence --preflight <log>`** — the `Briefing` printed directly as the
   entire stdout JSON document, alongside the additive run metadata above
   (not wrapped in a record; there is no other
   `--preflight` output).
2. **The plain `--format json` summary record**, under a `briefing` field
   alongside `input_lines`, `pattern_hits`, etc.
3. **`--explain`'s (`--format json --explain`) summary record**, under the
   same `briefing` field.

`--preflight` used to print a `PreflightReport` — four duplicate
`estimated_compression` figures and an always-empty `sample_patterns` array.
That type and its stderr "# lessence Compression Report" markdown table are
both gone; `Briefing` replaces them everywhere.

```json
{
  "source": "kubelet.log",
  "lines": 3951,
  "span": {
    "first": "E0909 13:07:09.181236",
    "last": "E0920 14:52:55.728948",
    "first_line": "E0909 13:07:09.181236",
    "last_line": "E0920 14:52:55.728948",
    "duration_seconds": 956746,
    "lines_per_second": 0.0041,
    "stamped_lines": 3951,
    "compared_lines": 3930,
    "in_time_order": true,
    "year_known": false,
    "zone_known": false
  },
  "format": {"json": 0, "logfmt": 50, "plain": 3901, "dominant": "plain", "mixed": false},
  "levels": {
    "fatal": 0, "error": 1044, "warn": 48, "info": 2681, "debug": 0, "trace": 0,
    "lines_with_level": 3773
  },
  "templates": {
    "total_groups": 248,
    "shown": [
      {
        "count": 713,
        "pct": 18.046064287522146,
        "template": "<TIMESTAMP>    <PID> reconciler_common.go:<LINE>] \"operationExecutor...\"",
        "first_epoch": null,
        "last_epoch": null,
        "span_seconds": 911443
      }
    ],
    "shown_share_pct": 52.09,
    "truncated": false,
    "singletons": 34,
    "singleton_pct": 0.86
  },
  "tokens": [
    {"class": "uuids", "occurrences": 5352, "distinct": 314, "distinct_exact": true}
  ],
  "histogram": {
    "bucket_seconds": 924398,
    "buckets": [441, 30, 30, 95],
    "lines": 596,
    "busiest_index": 0,
    "busiest_count": 441,
    "busiest_pct": 11.16
  }
}
```

### Field reference

| Field | Type | Description — what to DO with it |
|---|---|---|
| `source` | string \| null | Input basename, or `null` for stdin alone. For multiple inputs, the count and first label, such as `2 files, first first.log` or `2 inputs, first -`. |
| `lines` | integer | Total input lines. |
| `span.first` / `span.last` | string \| null | The earliest and the latest stamp, as written, among the compared lines (to the second). `null` when no stamp could be read, or when the compared stamps carry no year and lie more than 182 days apart (they may cross a year end). |
| `span.first_line` / `span.last_line` | string \| null | The stamp on the first and on the last stamped line, as written, whatever its time. `null` when no line carried a recognised timestamp. |
| `span.stamped_lines` | integer | Lines that carry a stamp of their own (see `time_range.first_line` for which stamp a line with two clocks gets). |
| `span.compared_lines` | integer | The stamped lines the span compares: those whose stamps read on one clock, the one most stamped lines read on. A stamp states a year or not, and a zone or not; stamps that differ in either are never compared, and a stamp with no date at all (`01:11:19.28`) is read on none. |
| `span.in_time_order` | boolean | `false` when a compared stamp is earlier than the one before it. Absent with no compared line. |
| `span.year_known` / `span.zone_known` | boolean | Whether the compared stamps state a year and a zone. lessence supplies neither: with `year_known: false` the durations hold, and no date is absolute. Absent with no compared line. See "Stamps without a year or a zone". |
| `span.other_clocks` | array | Absent when every compared stamp reads on one clock. Otherwise one entry per other clock with stamped lines: `lines`, `first` and `last` (that clock's own earliest and latest stamp, as written; `null` when its stamps do not compare, as for yearless stamps over half a year apart), `year_known`, `zone_known`. These stamps are never compared with the span's; the text time line names them after it. |
| `span.duration_seconds` | integer \| null | `last - first` in seconds. `null` with `first`. |
| `span.lines_per_second` | number \| null | `compared_lines / duration_seconds`. `null` when duration is `null` or 0. A low rate on a long span (kubelet: 0.004 lines/s over 11 days) says this is a sparse control-plane log, not a busy one — don't expect a hot loop. |
| `format.json` / `.logfmt` / `.plain` | integer | Line counts by surface format. |
| `format.dominant` | string | `"json"`, `"logfmt"`, or `"plain"` — the largest of the three. Decide `jq` vs `awk`/`grep` from this before the first command. |
| `format.mixed` | boolean | `true` when more than one format is present in meaningful proportion — a single pipeline won't parse every line uniformly. |
| `levels.fatal`/`error`/`warn`/`info`/`debug`/`trace` | integer | Counts by severity. |
| `levels.lines_with_level` | integer | How many lines carried a recognisable level at all — the denominator for the per-severity percentages, and usually less than `lines`. Compare it to `lines`: a low ratio means most lines are unleveled and a `grep -i error` sweep alone will miss context. |
| `templates.total_groups` | integer | Total distinct templates found, shown or not. |
| `templates.shown` | array | Up to 10 templates, by count descending, each with `count`, `pct` (of all accepted records), `template`, and `span_seconds` (the seconds between its earliest and latest member's stamp; `null` when no member's stamp can be read or its stamps read on two clocks) and `first_epoch`/`last_epoch` (Unix seconds of those two, given only when the stamps state a year and a zone, else `null`). `span_seconds: 0` means every member landed in the same second — read as "in <1s" (an instant, likely one triggering event); a large `span_seconds` means "over &lt;duration&gt;" (routine, recurring). Rank by `span_seconds`, not `count`, to find the one-off among the housekeeping. |
| `templates.shown_share_pct` | number | Percent of all accepted records the shown templates account for together. |
| `templates.truncated` | boolean | `true` once distinct templates exceeded the internal cap (8192) — `total_groups` undercounts past that point. |
| `templates.singletons` | integer | Templates occurring exactly once — the tail the top-10 table can't show. Nonzero means there is rare signal worth a second pass even after reading the top templates. |
| `templates.singleton_pct` | number | Percent of all accepted records the singletons account for. |
| `tokens` | array | One entry per token class with `occurrences > 0`, sorted by occurrences descending. `class` is a lowercase name (`uuids`, `paths`, `ips`, ...). |
| `tokens[].occurrences` | integer | Total times this class appeared across all lines. |
| `tokens[].distinct` | integer | Distinct values seen — exact while `distinct_exact` is `true`; an HLL estimate (accurate to a few percent) once the class crosses 2048 distinct values. |
| `tokens[].distinct_exact` | boolean | `false` marks an HLL estimate (rendered with a `~` in text mode). |
| `histogram` | object \| null | `null` when `span.duration_seconds` is `null` — a histogram needs a clock. Otherwise the compared lines per time bucket, oldest first, at most 24 buckets spanning `span.first..=span.last` (earliest to latest, whatever the line order). |
| `histogram.bucket_seconds` | integer | Width of each bucket in seconds. |
| `histogram.lines` | integer | Lines in the buckets: `span.compared_lines`. |
| `histogram.buckets` | array of integers | Line count per bucket, oldest first. |
| `histogram.busiest_index` | integer | Index into `buckets` of the busiest one. |
| `histogram.busiest_count` | integer | Its line count. |
| `histogram.busiest_pct` | number | That count as a percent of every input line (`lines`), stamped or not. |

### Stamps without a year or a zone

klog/glog (`E0909 13:07:09`), BSD syslog (`Sep  9 13:07:09`) and many
application formats (`2025-09-09 13:07:09,194`) state no year, no zone, or
neither. lessence never supplies one: no current year, no year roll-over, no
assumed zone. Stamps on one clock are compared with each other only, so
durations, ordering, the histogram and a group's buckets hold, and
`span.year_known` / `span.zone_known` say what the stamps did not state.
Unix seconds (`templates.shown[].first_epoch`, `last_epoch`) are given only
for stamps that state both. Yearless stamps more than 182 days apart may cross
a year end; their span is `null`.

## See also

- `docs/rollup-calibration.md` — methodology and evidence for the
  rollup constants (`ROLLUP_K`, `ROLLUP_DISTINCT_CAP`,
  `ROLLUP_TEXT_SAMPLE_THRESHOLD`).
- `docs/bench.md` — how to run the performance benchmarks.
