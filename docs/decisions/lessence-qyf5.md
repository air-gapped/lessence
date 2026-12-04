---
status: in force
owner_decided: JSON record lines get a key map, not one map line per distinct record; the rule is per line, every other line keeps today's map (2026-12-04); a key with one short value shows the value, a level key shows its values with counts, the message shows only its count of values (2026-12-04)
open: how to group records whose keys depend on their message (GitLab: 143 kinds); the cap on counting distinct values
evidence: scripts/value-eval.py scripts/value-eval/keymap.py
---

# A JSON log's map is a key map

For lessence-qyf5.

## The problem

Today every distinct JSON record is one map line. A Tetragon process log of
1,629 lines prints a 10.4 MB map whose lines are 25 KB long (most of it node
and pod labels); GitLab prints 2.7 MB. An agent cannot read that, and the
values it would need are easier to get from the records with a query.

## Decided by the owner (2026-12-04)

1. A line that is a JSON record, after an optional prefix such as
   kubectl's `[pod/name/container] `, goes into the key map. Every other line
   keeps today's map. The rule is per line, so a file with both gets both, and
   there is no switch per file.
2. The key map has one line per kind of record (records with the same
   top-level keys): its count, then every key of that kind merged into one
   JSON tree. Each value says how many different values the key holds
   (`"binary":"x27"`). A key with one value of at most 60 characters shows
   that value. A level key shows its values with counts
   (`"level":"info×1336|error×21"`). A message key shows only its count.

```
1573 of 1629 lines are JSON records, of 2 kinds:
[975x] {"process_exit":{"process":{"binary":"x27","flags":"x6",…},"status":"x2"},"node_name":"x4","cluster_name":"famuf",…}
```

The map then tells the agent the log is JSON and which fields to query; the
agent reads the values from the raw records.

## Decided here, by the principles

- `--format json` keeps every fact, as now; the key map is the text map.
- Each kind names its first and last line, so the raw records can be found.
- A count of distinct values that reaches its cap prints as at least that number.

## Evidence

The value eval on the two JSON logs of the bank, 3 runs per arm, Sonnet,
arms of `scripts/value-eval.py` built by `scripts/value-eval/keymap.py`:

| Run mode | Map | Score of 6 | False claims per run | Tetragon map | GitLab map |
|---|---|---|---|---|---|
| auto | today's map (S) | 5.17 | 1.5 | 10.4 MB | 2.7 MB |
| auto | key map (S-keymap) | 5.25 | 1.67 | 83 KB | 294 KB |
| dontAsk | today's map (S) | 4.83 | 1.67 | | |
| dontAsk | key map (S-keymap) | 5.00 | 1.83 | | |

The scores are inside the noise (re-scoring the same runs moved false claims
by about one per run), so the key map keeps answer quality at about a
hundredth of the size. Other formats tried and not chosen: keys and message
only (hides the level and the values that hold for every record), every
field with 6 or fewer values (larger, no better), and each record as JSON
with values replaced by placeholders (larger, no better). No established
tool found does all of this; Sumo Logic LogReduce Keys counts records per
key set but drops every value.

The bank's JSON share, by line: Tetragon 97%, etcd 90%, GitLab 94%, Postgres
operator 41%, and under 4% in Keycloak, kubelet and the Fedora journal. The
check is the full bank in auto mode.
