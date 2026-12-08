# lessence — extract the essence of your logs

Your pod is crash-looping. `kubectl logs` dumps 70,000 lines. What's actually broken?

<!-- gen:example:begin -->
```
$ lessence kubelet.log
--- lessence: kubelet_2k.log 2,000 lines, time (stamps of 1,172 of 2,000 lines): E0909 13:07:09.181236 → E0909 13:21:46.847407 (14m 37s); 30 lines on another clock (a year and a zone stated), not compared: 0001-01-01 00:00:00 +0000 → 2025-09-07 02:52:07.061394631 +0000, 68 events (56 error, 2 warning)
dominant:
  [261x] L16..L1981 rpc error: code = Unknown desc = failed to setup network for sandbox "<HASH>": plugin type=<QUOTED_STRING> fa…
  [261x] L17..L1982 Is the agent running?
  [174x] L22..L1983 > pod="<NAMESPACE>/<POD_NAME>"
  [139x] L6..L1986 scope.go:117] "RemoveContainer" containerID="<HASH>"
  [102x] L14..L1975 >
errors:
  [88x] error L15..L2000 log.go:32] "RunPodSandbox from runtime service failed" err=<
  [87x] error L19..L1976 kuberuntime_sandbox.go:72] "Failed to create sandbox for pod" err=<
  [87x] error L23..L1980 kuberuntime_manager.go:1170] "CreatePodSandbox for pod failed" err=<
  [71x] error L54..L1932 projected.go:194] Error preparing data for projected volume <VARIES> for pod <NAMESPACE>/<POD_NAME>: failed t…
  [69x] error L1..L1935 nestedpendingoperations.go:348] Operation for "{volumeName:<K8S_NAME> podName:<UUID> nodeName:}" failed. No r…
moments: none (no event of 5 or more lines starts, stops or bursts)
more: below, errors, warnings and rare events with their raw lines, then changes over time, frequent, one-off runs, as many as fit
format:  plain 2,000 (100%)
levels:  1,172 of 2,000 lines carry a level: error 925, warn 68, info 179; the other 828 carry none
sections: errors 56, warnings 2, changes over time 0, rare 0, frequent 10, one-off runs 0 — errors, warnings and rare events follow first, each with its first raw line and up to 3 lines after it, then the rest in this order, within 30000 characters; a last line says what is not shown
---
## errors (56 events)
[69x] id=0 error L1..L1935 E0909 13:07:09.181236 → E0909 13:21:02.461198 |▄▆█▃▃▅▆▂▆▄▆▄| <TIMESTAMP> <PID> nestedpendingoperations.go:348] Operation for "{volumeName:<K8S_NAME> podName:<UUID> nodeName:}" failed. No retries permitted until <TIMESTAMP> UTC m=+<DECIMAL> (durationBeforeRetry <DURATION>). Error: MountVolume.SetUp failed for volume <VARIES> (UniqueName: "<K8S_NAME>") pod <VARIES> (UID: "<UUID>") : failed to fetch token: Post "<PATH>": read tcp <IP>:<PORT>-><IP>:<PORT>: read: connection reset by peer  DURATION>=64 values  IPV4=127.0.0.1  K8S_NAME=15 values, most kubernetes.io/projected/<UUID>-kube-api-access-52r58×10  K8S_VOLUME=oidc-token  NAME=28 values, most csi-rbdplugin-sr56f×8  PATH=14 values, most https://127.0.0.1:6443/api/v1/namespaces/rook-ceph/serviceaccounts/rook-csi-rbd-…×8  PID=1 value  PORT>=64 values  QUOTED_STRING=20 values, most "<K8S_NAME>"×69  UUID=14 values, most 01af48d9-3471-4acf-93aa-689c01b31dff×32  VARIES#1="kube-api-access-<SUFFIX>"×65|"<VOLUME_NAME>"×4  VARIES#2=14 values, most "csi-rbdplugin-<SUFFIX>"×8
    L1| E0909 13:07:09.181236    3116 nestedpendingoperations.go:348] Operation for "{volumeName:kubernetes.io/projected/9c0e2dfe-6623-4cad-bc68-c9bc9bf2f9cc-kube-api-access-52r58 podName:9c0e2dfe-6623-4cad-bc68-c9bc9bf2f9cc nodeName:}" failed. No retries permitted until 2025-09-09 13:09:11.181196845 +0000 [… cut at 300 of 823 characters]
[4x] id=2 error L4..L803 E0909 13:07:12.237519 → E0909 13:12:55.734992 |█ ███       | <TIMESTAMP> <PID> controller.go:145] "Failed to ensure lease exists, will retry" err="Get \"<PATH>\": net/http: request canceled while waiting for connection (Client.Timeout exceeded while awaiting headers)" interval="<DURATION>"  DURATION=1 value  PATH=https://127.0.0.1:6443/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/le…  PID=1 value  QUOTED_STRING="<DURATION>"×4|"Get \"<PATH>\": net/http: request canceled while waiting for connection (Client…×4
    L4| E0909 13:07:12.237519    3116 controller.go:145] "Failed to ensure lease exists, will retry" err="Get \"https://127.0.0.1:6443/apis/coordination.k8s.io/v1/namespaces/kube-node-lease/leases/epyc?timeout=10s\": net/http: request canceled while waiting for connection (Client.Timeout exceeded while awai[… cut at 300 of 328 characters]
[58x] id=3 error L5..L1999 E0909 13:07:13.551706 → E0909 13:21:46.550865 |███ █▇██ █▇█| <TIMESTAMP> <PID> pod_workers.go:1301] "Error syncing pod, skipping" err="failed to \"StartContainer\" for \"config\" with CrashLoopBackOff: \"back-off <DURATION> restarting failed container=config pod=cilium-kh8lj_<NAMESPACE>(<UUID>)\"" pod="<NAMESPACE>/<POD_NAME>" podUID="<UUID>"  DURATION=1 value  K8S_NAMESPACE=kube-system  K8S_POD=cilium-kh8lj  PID=1 value  QUOTED_STRING="<NAMESPACE>/<POD_NAME>"×58|"<UUID>"×58|"failed to \"StartContainer\" for \"config\" with CrashLoopBackOff: \"back-off <…×58  UUID=996e7a82-2090-4744-8791-2d9339162b79
...
```
<!-- gen:example:end -->

That is the committed 2,000-line slice of a production kubelet log, run on
every CI build so the example is always real output.

## What a run gives you

`lessence app.log` prints an **overview** on stdout, the complete map of the
log: the **headline** (the dominant events, the top errors and the moments
where an event starts, stops or bursts), the **briefing** (format, levels and
section counts), and every **group** (one distinct event) on one line, ranked in
sections: errors, warnings, changes over time, rare, frequent, one-off runs. Each line
carries the count, the level, the first source line (`L1234`, ready for
`sed -n 1234p`), the timestamps of its first and last line as written, the whole template and the top values of each
varying slot. Folding makes it short; nothing is left out. A default run saves
no file.

`--report DIR` also keeps the **report**, the complete folded JSON of the run
(one record per distinct event, with its count, its first and last raw lines
and the values that varied), at `DIR/<run>/report.jsonl`; the locator then
names that file and the overview ends with four `jq` recipes that query it by
group id. `--report-max-bytes` caps one run (default 1G). lessence never
deletes a report; `rm -r DIR` when you want the space.

`--overview N` prints a short view of N groups inside `--overview-bytes`
(default 16 KiB), and the locator counts what it left out.

`lessence --no-report app.log` streams the folded text instead of the
overview. **Use `--no-report` for `tail -f` or any source that never ends**:
the overview is printed at end of input. The other modes (`--format json`,
`--summary`, `--top`, `--preflight`) stream already, so `--no-report`
changes nothing there.

## For Coding Agents & LLMs

70,000 log lines burn context and bury the signal. Pipe through lessence first: the agent sees each distinct event once, with its count, and can keep a queryable report with `--report DIR`.

```bash
kubectl logs pod/api | lessence | claude -p "what's wrong?"
kubectl logs pod/api | lessence --preflight | claude -p "analyze this log report"
```

Which output for which need:

- the default run for orientation, plus a queryable report file with `--report DIR`;
- `--format json` for the whole fold as JSONL on stdout, nothing saved;
- `--preflight` for a one-object health summary of the log;
- `--explain` is a developer mode that says why lines folded or split.

### Structured output for agents: `--format json`

`--format json` emits a JSONL stream —
one JSON object per folded group plus a terminating summary record.
Each group record carries per-token-type rollup metadata: distinct
counts, deterministic samples, a capped flag, a raw time range, and exact
per-file locations for its first and last representatives. Stdin records use
`source: null` because no original filename is known.
The terminal summary includes a `completeness` contract with exact,
lower-bound, or unknown counts for input skipped by safety limits, groups
omitted by `--top`/`--summary`/`--fit`, and variation values hidden by sampling
or rollup caps.
Agents can answer "which pods?", "how many distinct UUIDs?", "when did
this start?" from a single invocation without re-reading the log.

```bash
kubectl logs pod/api | lessence --format json \
  | jq -r 'select(.type == "group" and .count >= 100)
           | "\(.normalized): \(.variation.UUID.distinct_count) distinct UUIDs"'
```

Full schema: [`docs/format-json-schema.md`](docs/format-json-schema.md).
Same input gives the same output, except the elapsed-time field; the rollup
parameters are corpus-calibrated, see
[`docs/rollup-calibration.md`](docs/rollup-calibration.md).

## What It Does

lessence finds log lines that say the same thing with different details — different timestamps, IPs, pod names, request IDs — and folds them together. You see every unique message once, with a count of how many times it happened.

```
sort | uniq -c | sort -rn    # can't handle varying timestamps, IPs, UUIDs
grep -c "error"               # counts but doesn't show patterns
lessence                      # normalizes variables, then groups
```

## Install

```bash
cargo install lessence          # from crates.io (requires Rust 1.90+)
cargo binstall lessence         # prebuilt binary via cargo-binstall
```

Or download a binary from [GitHub Releases](https://github.com/air-gapped/lessence/releases/latest) for Linux (x86_64, aarch64), macOS (Intel, Apple Silicon), and Windows.

On macOS, you may need to remove the quarantine flag: `xattr -d com.apple.quarantine lessence`

## Usage

```bash
# Pipe anything with repetitive output
kubectl logs -f pod/api-server | lessence --no-report   # live source: no EOF, no report
journalctl -u nginx --since today | lessence
make build 2>&1 | lessence
docker-compose logs | lessence

# Files or stdin — both work
lessence app.log                          # direct file argument
lessence app.log server.log worker.log    # multiple files
lessence --essence < app.log              # stdin works too

# Markdown report
lessence --format markdown app.log > report.md

# Mask emails and credentials before sharing logs
lessence --sanitize-pii app.log

# Also mask hosts and addresses; pseudonyms keep the fold (same host, same tag)
lessence --sanitize host:pseudonym,ip app.log
```

## Essence Mode

Sometimes you want to see *what* is happening, not *when*. `--essence` replaces every timestamp with `<TIMESTAMP>` so lines that differ only in time fold together:

```
$ lessence --essence --no-report -q app.log
<TIMESTAMP> ERROR: Database connection failed
<TIMESTAMP> INFO: User authenticated successfully
```

Two patterns. The timestamps don't matter — the database is down and auth is working.

## Real-World Compression

<!-- gen:compression:begin -->
<!-- gen:compression:at 8db23d624 -->
Measured on v0.9.0 (commit 8db23d624) on production logs that are not
distributable. Every distinct message is its own event, so these counts are
lower than a looser folder would give.

| Log source | Lines in | Lines out | Reduction |
|-----------|--------:|---------:|----------:|
| Kubernetes kubelet | 70,548 | 939 | 98.7% |
| ArgoCD server | 60,849 | 21 | 99.97% |
| PostgreSQL primary | 54,066 | 96 | 99.8% |
| Cilium networking | 38,145 | 1,452 | 96.2% |
| Rancher | 22,433 | 337 | 98.5% |
| journalctl (7 days) | 655,103 | 3,437 | 99.5% |
<!-- gen:compression:end -->

Measured before each release on production logs that are not distributable;
the release check refuses a table generated on older folding code.

## Flags

<!-- gen:flags:begin -->
```
--skill [TOPIC]    Print the bundled agent skill and exit: `skill` (SKILL.md, the default) or `flags` (the complete flag reference). Install with `lessence --skill > ~/.claude/skills/lessence/SKILL.md` and `lessence --skill flags > ~/.claude/skills/lessence/references/flags.md`
--format <FORMAT>    Output format: text (default), markdown, json (JSONL for agent consumption) [default: text]
--json    Same as --format json [default: false]
--preflight    JSON analysis report to stdout (for automation/CI) [default: false]
--explain    Dev mode: annotate each JSON group record with the existing group it scored highest against before founding its own, the score, and the first token that differed. Implies --format json [default: false]
--stats-json    Emit JSON statistics to stderr (replaces human-readable stats) [default: false]
--threshold <THRESHOLD>    Percent of tokens two lines must share to group (0-100). Lower (e.g. 75) for more folding; raise for stricter, per-message splitting [default: 83]
--min-collapse <MIN_COLLAPSE>    Minimum lines before folding (min: 3) [default: 3]
--disable-patterns <DISABLE_PATTERNS>    Disable specific pattern groups (comma-separated). Valid names: timestamp, hash, network, uuid, email, path, duration, json, kubernetes, http-status, brackets, key-value, process, quoted-string, name
--frame-continuations    Attach indented continuation lines to the record above them, so a stack trace folds as one event instead of one group per frame [default: false]
--essence    Enable essence mode (timestamp removal/tokenization for temporal independence) [default: false]
--quiet (alias: --no-stats) (-q)    Disable statistics output (enabled by default) [default: false]
--summary    One-line-per-pattern frequency summary (use with --top N for compact overview) [default: false]
--top <TOP>    Show only the N most frequent patterns, sorted by count (0 for all)
--fit (alias: --human)    Quick human-readable overview that fits your screen — no scrolling [default: false]
--preserve-color    Preserve ANSI color codes (stripped by default) [default: false]
--report (alias: --report-dir) <DIR>    Save the complete folded JSON report under DIR, in a fresh run-YYYYmmdd-HHMMSS-8hex directory per run that stays until you delete it, and name its path in the map. Without it no report is saved (default text run only)
--report-max-bytes <N>    Per-run cap on the report file (default 1G, supports K/M/G). Nothing bounds accumulated disk use across runs (default text run only)
--no-report    Stream the folded text to stdout and the briefing to stderr instead of the map. Use this for `tail -f` and any live source — the map needs EOF. No run saves a report without --report; every mode other than the default text run streams already, and there it does nothing [default: false]
--overview <N|all>    Groups to show in the stdout overview. Without it the overview prints errors, warnings and rare events first, each with its first raw lines, then the rest, within 30000 characters; `all` prints every group, one line each, with no budget (the full map); N (max 10000) prints a short view of N groups inside --overview-bytes; 0 prints none (default text run only)
--overview-bytes <B>    Byte budget for the short view of --overview N (default 16384); a usage error without --overview N (default text run only)
--sanitize-pii    Enable PII sanitization (mask email addresses and sensitive data, default: disabled) [default: false]
--sanitize <ENTITY[:ACTION]>    Mask an entity: email, credential, host or ip, optionally with an action — redact (default) or pseudonym (a keyed tag such as <HOST:1a2b3c4d5e6f7a8b>, the same for the same value within a run, so masked hosts still fold; set LESSENCE_SANITIZE_KEY to make tags comparable across runs). Repeatable or comma-separated; --sanitize-pii equals --sanitize email,credential
--max-line-length <MAX_LINE_LENGTH>    Maximum line length in bytes (skip lines exceeding this, supports K/M/G suffixes: 10M, 1G, default: 1M)
--max-lines <MAX_LINES>    Maximum number of lines to process (stop after this count, default: no limit)
--fail-on-pattern <FAIL_ON_PATTERN>    Exit 1 if any input line matches this regex (for CI gating)
--threads <THREADS>    Number of threads for parallel processing (1=single-threaded, auto-detect if not specified)
--diff <LESSENCE>    Dev mode: run this other lessence binary on the same input and print only the groups that fold differently. Exit 1 if anything moved, 2 on error. Needs a FILE argument and takes no fold flags
--completions <COMPLETIONS>    Generate shell completion script and exit
--help-human    Short help for people and exit (this --help is written for agents) [default: false]
FILE...    Input files (reads stdin if none given, use - for explicit stdin)
```
<!-- gen:flags:end -->

### Pattern Types

<!-- gen:patterns:begin -->
lessence recognizes 15 pattern groups (the valid `--disable-patterns` names):

```
timestamp, hash, network, uuid, email, path, duration, json, kubernetes, http-status, brackets, key-value, process, quoted-string, name
```
<!-- gen:patterns:end -->

Disable any with `--disable-patterns timestamp,email`.

## How It Works

1. **Normalize** — replace variable parts with tokens (`<IP>`, `<TIMESTAMP>`, `<UUID>`)
2. **Group** — match lines with similar normalized forms
3. **Fold** — collapse groups of 3+ into representative line + count

Parallel by default — uses all CPU cores for normalization.

## Agent Skill

A `SKILL.md` is included at `.claude/skills/lessence/` that teaches AI coding agents when and how to use lessence — triage workflows, flag reference, common pitfalls. The `SKILL.md` format is supported by [Claude Code](https://claude.ai/code), [OpenCode](https://opencode.ai), and other agents that scan `.claude/skills/`.

**If you cloned the repo**, the skill is already active in this project directory.
The canonical skill lives in `.claude/skills/lessence`; the
`.agents/skills/lessence` symlink exposes the same files to Codex and Pi.
OpenCode recognizes both locations.

`lessence --help` opens with a block addressed to agents: skip the skill if it
is already in your context, otherwise `lessence --skill`, then the JSON surface.
People get a short help with `lessence --help-human`.

**To install globally** (available in all projects), from the binary you
have — the skill is embedded at build time, so it always matches the
installed version:

```bash
mkdir -p ~/.claude/skills/lessence/references
lessence --skill > ~/.claude/skills/lessence/SKILL.md
lessence --skill flags > ~/.claude/skills/lessence/references/flags.md
```

Re-run the two lines after upgrading lessence.

Then just mention logs, errors, or "what's not normal" and the skill triggers.

## Development

```bash
cargo build --release
cargo test
```

## Name

Started as "logfold" but that was taken. **lessence** = **l**og **essence**, with a nod to the French *l'essence* — the essential nature of a thing.

## License

MIT
