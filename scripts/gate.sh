#!/usr/bin/env bash
# make gate — see docs/verification.md "scripts/gate.sh".
#
# Exit 0 = PASS, 1 = FAIL, 2 = cannot run (says why).
set -euo pipefail
# A failed command inside $(...) stops the run too, not only one at top level.
shopt -s inherit_errexit

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

GATE_BASE="${GATE_BASE:-HEAD}"
GATE_PERF_MAX="${GATE_PERF_MAX:-1.0}"
# The owner accepted the 16.25% gathered since v0.9.0 until the next
# release (docs/decisions/lessence-perf-since-v0.9.0.md); a newer tag brings
# back the 2% budget by itself.
ACCEPTED_SLOWER_SINCE_TAG="v0.9.0"
release_max_default="2.0"
[ "${RELEASE_BASE:-$(git describe --tags --abbrev=0 2>/dev/null || true)}" = "$ACCEPTED_SLOWER_SINCE_TAG" ] && release_max_default="17.0"
GATE_PERF_RELEASE_MAX="${GATE_PERF_RELEASE_MAX:-$release_max_default}"
GATE_DIR="target/gate"
mkdir -p "$GATE_DIR"
# This run replaces the receipt; until it writes a new one, none is valid.
rm -f "$GATE_DIR/gate.json"

die2() {
    echo "CANNOT RUN: $1" >&2
    exit 2
}

# ── 1. Preconditions ───────────────────────────────────────────────────────

shopt -s nullglob
distilled_corpora=()
missing_golden=()
for f in examples/distilled/*.log; do
    name="$(basename "$f" .log)"
    if [ -f "examples/distilled/${name}.golden" ]; then
        distilled_corpora+=("$name")
    else
        missing_golden+=("$name")
    fi
done
shopt -u nullglob

if [ "${#distilled_corpora[@]}" -eq 0 ]; then
    if [ "${#missing_golden[@]}" -gt 0 ]; then
        die2 "no examples/distilled/*.log has a .golden beside it (missing golden: ${missing_golden[*]})"
    fi
    die2 "no examples/distilled/*.log found — run 'make distill' first"
fi

# The acceptance measurements below only mean something if they fail closed.
# scripts/gate-selftest.sh proves that with stubs, in about a second.
if ! selftest_out="$("$ROOT/scripts/gate-selftest.sh" 2>&1)"; then
    echo "$selftest_out" >&2
    die2 "scripts/gate-selftest.sh fails — the size and RSS checks cannot be trusted"
fi

paranoid="$(cat /proc/sys/kernel/perf_event_paranoid 2>/dev/null || echo 999)"
if [ "$paranoid" -gt 2 ]; then
    die2 "perf_event_paranoid=$paranoid (need <=2) — 'perf stat -e instructions:u' won't work unprivileged"
fi
if ! perf stat -e instructions:u -- true >/dev/null 2>/tmp/gate-perf-check.$$; then
    err="$(cat /tmp/gate-perf-check.$$)"
    rm -f /tmp/gate-perf-check.$$
    die2 "perf stat -e instructions:u does not work unprivileged: $err"
fi
rm -f /tmp/gate-perf-check.$$

# A mutants pin that a line shift left stale is fixed by editing
# .cargo/mutants.toml, which changes the tree this run is about to measure
# and sign. Refuse now, before the minutes are spent.
if ! pins_out="$(scripts/check-mutants-pins.sh 2>&1)"; then
    die2 "$pins_out"
fi

# ── 2. Baseline: build GATE_BASE in a throwaway worktree, cached per commit ─
# Every baseline builds into one shared target dir, so only the first build
# is cold, and the worktree is removed once its binary is copied out: what
# stays per commit is the binary alone.

base_target="$ROOT/$GATE_DIR/base-target"

# baseline_binary, perf_instructions and mutants_outcome live in
# scripts/gate-measure.sh, where scripts/gate-selftest.sh tests them.
# shellcheck source=scripts/gate-measure.sh
. "$ROOT/scripts/gate-measure.sh"

# Thresholds go into awk comparisons and, verbatim, into gate.json.
for v in GATE_PERF_MAX GATE_PERF_RELEASE_MAX; do
    gate_number "${!v}" >/dev/null || die2 "$v=${!v} is not a plain number (like 1.0)"
done

# The identity this run certifies, taken before anything is built; the
# receipt is written only if it is unchanged after the measurements.
# A GATE_BLESS_SIZE=1 run writes the size baseline (step 6c) itself, so its
# identity leaves that one file out; the receipt still hashes the whole tree
# as it stands after the write.
SIZE_BASELINE="tests/fixtures/overview-size-baseline.json"
identity() {
    if [ -n "${GATE_BLESS_SIZE:-}" ]; then "$ROOT/scripts/gate-diff-hash.sh" --except "$SIZE_BASELINE"
    else "$ROOT/scripts/gate-diff-hash.sh"; fi
}
start_head="$(git rev-parse HEAD)"
start_diff_sha256="$(identity)"

base_commit="$(git rev-parse "$GATE_BASE")"
base_bin="$(baseline_binary "$base_commit" "$GATE_BASE")" || die2 "the $GATE_BASE baseline could not be built"

# The last release, for the cumulative speed budget in step 6: the newest
# tag reachable from HEAD, or RELEASE_BASE. No network is used; a clone
# without tags skips that budget and says so.
release_ref="${RELEASE_BASE:-$(git describe --tags --abbrev=0 2>/dev/null || true)}"
release_commit=""
release_bin=""
if [ -n "$release_ref" ]; then
    release_commit="$(git rev-parse "${release_ref}^{commit}")"
    release_bin="$(baseline_binary "$release_commit" "$release_ref")" || die2 "the $release_ref baseline could not be built"
fi

# ── 3. New: build the working tree (uncommitted changes included) ──────────

echo "Building working tree..." >&2
# The new-case harness runs `cargo test` below, which can rebuild the binary
# with dev-dependency feature unification. Measure the release build whose
# hash we record, not whichever executable that harness leaves in target/.
new_bin="$GATE_DIR/working-tree-lessence"
working_tree_binary "$new_bin" || die2 "the working tree could not be built"

base_sha="$(sha256sum "$base_bin" | awk '{print $1}')"
new_sha="$(sha256sum "$new_bin" | awk '{print $1}')"

# `cargo build --release` is not byte-reproducible across build directories
# (the baseline is built in a throwaway worktree at a different path — an
# ELF build-id or similar differs even for identical source), so the sha256
# equality the spec names is a bonus fast-path, not the real test. The real
# test is git: does anything that could change the binary's behaviour —
# including uncommitted changes — actually differ from GATE_BASE? That is
# src/, the manifest and lockfile, build.rs, and the two skill files
# src/skill.rs embeds; .githooks/pre-commit requires a gate for the same set.
binary_inputs=(src Cargo.toml Cargo.lock build.rs
    .claude/skills/lessence/SKILL.md .claude/skills/lessence/references/flags.md)
src_diff="$(git diff "$base_commit" -- "${binary_inputs[@]}")"
if [ "$base_sha" = "$new_sha" ] || [ -z "$src_diff" ]; then
    die2 "nothing to compare — ${binary_inputs[*]} are identical to the $GATE_BASE baseline"
fi

# ── 4. Cases: new ##CASE headers vs the baseline commit's fixture ──────────

fixture="tests/fixtures/fold_regressions.log"
base_fixture="$GATE_DIR/base-${base_commit}-fixture.log"
git show "${base_commit}:${fixture}" > "$base_fixture" 2>/dev/null || : > "$base_fixture"


# Header TEXT repeats across unrelated cases (many share "groups=1"), so set
# membership over-forgives: it would call an appended duplicate header
# "already known". Diff the two ordered sequences instead — a positional
# comparison distinguishes "this many groups=1 headers now" from "this many
# before", and reports the tail as added. Only append ('a') hunks are read;
# a case inserted mid-file or an edited/removed header is the commit-msg
# hook's job (truth-layer check), not gate.sh's.
new_case_list="$(new_case_entries "$fixture" "$base_fixture")" ||
    die2 "the ##CASE headers of $fixture could not be compared with $GATE_BASE"
new_case_lines=()
[ -z "$new_case_list" ] || mapfile -t new_case_lines <<<"$new_case_list"

n_new="${#new_case_lines[@]}"
vacuous=()
# shellcheck source=scripts/gate-vacuity.sh
. "$ROOT/scripts/gate-vacuity.sh"

if [ "$n_new" -gt 0 ]; then
    echo "Checking $n_new new ##CASE block(s) against the baseline binary..." >&2
    total_lines="$(wc -l < "$fixture")"
    for entry in "${new_case_lines[@]}"; do
        lineno="${entry%%:*}"
        header="${entry#*:}"
        # Extract the block: from its header line to the next blank line
        # (or EOF).
        block="$(awk -v start="$lineno" 'NR>=start{print; if (NR>start && $0 ~ /^[[:space:]]*$/) exit}' "$fixture")"
        tmp_fixture="$(mktemp)"
        {
            echo "## gate.sh vacuous-case check"
            echo ""
            echo "$block"
        } > "$tmp_fixture"

        holds_on_base=0
        case "$header" in
            *" holds-on-base"*) holds_on_base=1 ;;
        esac

        vacuity_out="$GATE_DIR/vacuity-check.out"
        set +e
        LESSENCE_BIN="$(pwd)/$base_bin" LESSENCE_FIXTURE="$tmp_fixture" \
            cargo test --release --test integration -- \
            --exact integration::test_fold_regressions::known_fold_regressions \
            >"$vacuity_out" 2>&1
        rc=$?
        set -e
        rm -f "$tmp_fixture"

        # Only a result the test itself reported counts: a non-zero exit from
        # a compile failure is not "fails on the baseline" (scripts/gate-vacuity.sh).
        if ! outcome="$(vacuity_outcome "$rc" "$vacuity_out")"; then
            tail -n 20 "$vacuity_out" >&2
            die2 "the new case '$header' was never judged on the baseline: cargo test exited $rc without a known_fold_regressions result (output kept in $vacuity_out)"
        fi
        if [ "$outcome" = passes ] && [ "$holds_on_base" -eq 0 ]; then
            vacuous+=("$header")
        fi
        rm -f "$vacuity_out"
    done
    unset total_lines
fi

# ── 5. Golden: --explain inventory of the NEW binary vs each corpus's .golden

have_jq=0
command -v jq >/dev/null 2>&1 && have_jq=1

golden_of() {
    local f="$1" mode="${2:---explain}" bin="${3:-$new_bin}"
    if [ "$have_jq" -eq 1 ]; then
        "$(pwd)/$bin" $mode --threads 1 "$f" | jq -r 'select(.type=="group") | "\(.count)\t\(.normalized)"' | sort
    else
        "$(pwd)/$bin" $mode --threads 1 "$f" | python3 -c '
import json, sys
rows = []
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    o = json.loads(line)
    if o.get("type") != "group":
        continue
    rows.append(f"{o[\"count\"]}\t{o[\"normalized\"]}")
rows.sort()
print("\n".join(rows))
'
    fi
}

golden_diff_py='
import json, sys

def load(path):
    rows = {}
    with open(path) as f:
        for line in f:
            line = line.rstrip("\n")
            if not line:
                continue
            count, _, template = line.partition("\t")
            rows[template] = int(count)
    return rows

old = load(sys.argv[1])
new = load(sys.argv[2])
added = sorted(t for t in new if t not in old)
removed = sorted(t for t in old if t not in new)
recounted = [
    {"template": t, "was": old[t], "now": new[t]}
    for t in sorted(old)
    if t in new and old[t] != new[t]
]
# The row and its counts on two lines: the caller reads files, never argv.
# A golden diff runs to hundreds of KB and a single argv argument is capped
# near 128 KB, so passing the diff back in as an argument crashes the gate
# exactly when the change is large enough to matter.
print(json.dumps({"corpus": sys.argv[3], "added": added,
                  "removed": removed, "recounted": recounted}))
print(len(added), len(removed), len(recounted))
'

golden_json_rows=()
golden_table_rows=()
for name in "${distilled_corpora[@]}"; do
    fresh="$(mktemp)"
    golden_of "examples/distilled/${name}.log" > "$fresh"
    golden_file="examples/distilled/${name}.golden"

    diff_result="$(python3 -c "$golden_diff_py" "$golden_file" "$fresh" "$name")"
    golden_json_rows+=("$(printf '%s' "$diff_result" | head -1)")
    read -r n_added n_removed n_recounted <<< "$(printf '%s' "$diff_result" | tail -1)"

    if [ "$n_added" -gt 0 ] || [ "$n_removed" -gt 0 ] || [ "$n_recounted" -gt 0 ]; then
        golden_table_rows+=("$(printf '%-24s added=%s removed=%s recounted=%s' "$name" "$n_added" "$n_removed" "$n_recounted")")
    fi
    rm -f "$fresh"
done

# ── 5b. Modes: --explain and --format json must report the same events with
# the same counts (lessence-xoq); where they do not, one of them is wrong. A
# corpus on which the baseline agrees exactly must still agree exactly; a
# corpus already carrying a residual on the baseline (lessence-3ck) has its
# count printed for reading, not judged, since any normalization change moves
# that residual by a few rows either way.

modes_json_rows=()
modes_table_rows=()
modes_fail=0
# A release-check baseline can predate --explain (v0.4.5 has no such
# flag). Then the baseline side is unknown: the new binary's count is
# printed for reading and nothing is judged.
base_has_modes=1
if ! "$(pwd)/$base_bin" --explain --threads 1 /dev/null >/dev/null 2>&1; then
    base_has_modes=0
fi
for name in "${distilled_corpora[@]}"; do
    f="examples/distilled/${name}.log"
    e_new="$(mktemp)"; j_new="$(mktemp)"; e_base="$(mktemp)"; j_base="$(mktemp)"
    golden_of "$f" --explain "$new_bin" > "$e_new"
    golden_of "$f" --format=json "$new_bin" > "$j_new"
    d_new="$(comm -3 "$e_new" "$j_new" | wc -l | tr -d ' ')"
    if [ "$base_has_modes" -eq 1 ]; then
        golden_of "$f" --explain "$base_bin" > "$e_base"
        golden_of "$f" --format=json "$base_bin" > "$j_base"
        d_base="$(comm -3 "$e_base" "$j_base" | wc -l | tr -d ' ')"
    else
        d_base="null"
    fi
    rm -f "$e_new" "$j_new" "$e_base" "$j_base"
    if [ "$d_new" -ne 0 ] || { [ "$d_base" != "0" ] && [ "$d_base" != "null" ]; }; then
        modes_json_rows+=("{\"corpus\": $(json_str "$name"), \"base\": ${d_base}, \"new\": ${d_new}}")
        modes_table_rows+=("$(printf '%-24s explain/json rows differing: base=%s new=%s' "$name" "$d_base" "$d_new")")
    fi
    if [ "$d_base" = "0" ] && [ "$d_new" -ne 0 ]; then
        modes_fail=1
    fi
done

# ── 6. Perf: instructions:u on distilled kubelet, pinned, two rounds, min ──

GATE_CPU="${GATE_CPU:-$(cut -d- -f1 /sys/devices/cpu_core/cpus 2>/dev/null || echo 0)}"
[[ "$GATE_CPU" =~ ^(0|[1-9][0-9]*)$ ]] || die2 "GATE_CPU=$GATE_CPU is not a CPU number"
PERF_CORPUS="examples/distilled/kubelet.log"
[ -f "$PERF_CORPUS" ] || die2 "$PERF_CORPUS missing — run 'make distill' first"

# The default run writes a report. Measure that — the new default is the
# thing under test — but into a gate-owned directory under target/, never the
# caller's $XDG_STATE_HOME. Everything here is removed after the measurement;
# nothing outside "$GATE_REPORTS" is ever touched.
GATE_REPORTS="$GATE_DIR/reports"
rm -rf "$GATE_REPORTS"
mkdir -p "$GATE_REPORTS"

# A release-check baseline can predate --report-dir (v0.4.5 has no such
# flag). Then its default run writes nothing and takes no flag.
report_args() {
    if "$1" --help 2>/dev/null | grep -q -- '--report-dir'; then
        printf '%s\n%s\n' "--report-dir" "$ROOT/$GATE_REPORTS"
    fi
}

echo "Measuring perf (2+ rounds each, pinned to cpu $GATE_CPU, corpus $PERF_CORPUS)..." >&2
perf_out="$(perf_instructions "$(pwd)/$base_bin")" || die2 "perf could not measure the baseline"
read -r instr_base spread_base <<<"$perf_out"
perf_out="$(perf_instructions "$(pwd)/$new_bin")" || die2 "perf could not measure the working tree"
read -r instr_new spread_new <<<"$perf_out"
spread_pct="$(awk -v a="$spread_base" -v b="$spread_new" 'BEGIN { print (a>b)?a:b }')"

delta_pct="$(awk -v b="$instr_base" -v n="$instr_new" 'BEGIN { if (b==0) { print 0 } else { printf "%.4f", (n-b)/b*100 } }')"
perf_fail=0
if awk -v d="$delta_pct" -v t="$GATE_PERF_MAX" 'BEGIN { exit !(d>t) }'; then
    perf_fail=1
fi

# Small slowdowns each pass the per-change limit and still add up, so the
# working tree is also measured against the last release.
release_delta_pct="null"
release_perf_fail=0
instr_release="null"
if [ -n "$release_bin" ]; then
    if [ "$release_commit" = "$base_commit" ]; then
        instr_release="$instr_base"
    else
        perf_out="$(perf_instructions "$(pwd)/$release_bin")" || die2 "perf could not measure $release_ref"
        read -r instr_release _ <<<"$perf_out"
    fi
    release_delta_pct="$(awk -v b="$instr_release" -v n="$instr_new" 'BEGIN { if (b==0) { print 0 } else { printf "%.4f", (n-b)/b*100 } }')"
    if awk -v d="$release_delta_pct" -v t="$GATE_PERF_RELEASE_MAX" 'BEGIN { exit !(d>t) }'; then
        release_perf_fail=1
    fi
fi

# ── 6b. Peak RSS: the new default and --overview all vs the baseline default
# The contract's allowance is +32 MiB over the baseline's text default, for
# the default run and for --overview all alike. This is a measurement, not
# the bound — the record guard and the N limit are the bound — but a
# regression past the allowance fails the gate.

RSS_ALLOWANCE_KB=$((32 * 1024))
GATE_TIME="${GATE_TIME:-/usr/bin/time}"
# shellcheck source=scripts/gate-rss.sh
. "$ROOT/scripts/gate-rss.sh"

rss_ok=1
rss_reason=""
rss_base=null
rss_new=null
rss_all=null
if [ ! -x "$GATE_TIME" ]; then
    rss_ok=0
    rss_reason="$GATE_TIME is not available, so peak RSS was not measured"
else
    echo "Measuring peak RSS (default and --overview all)..." >&2
    rss_base="$(rss_kb base "$(pwd)/$base_bin")" || rss_ok=0
    rss_new="$(rss_kb new-default "$(pwd)/$new_bin")" || rss_ok=0
    rss_all="$(rss_kb new-overview-all "$(pwd)/$new_bin" --overview all)" || rss_ok=0
    if [ "$rss_ok" -eq 0 ]; then
        rss_reason="a peak-RSS run failed or reported no number (diagnostics in $GATE_DIR/rss-*.stderr)"
        rss_base="${rss_base:-null}"
        rss_new="${rss_new:-null}"
        rss_all="${rss_all:-null}"
    fi
fi

rss_fail=0
if [ "$rss_ok" -eq 1 ]; then
    for r in "$rss_new" "$rss_all"; do
        if [ $((r - rss_base)) -gt "$RSS_ALLOWANCE_KB" ]; then
            rss_fail=1
        fi
    done
fi

# Everything the gate's own runs wrote, and nothing else.
rm -rf "$GATE_REPORTS"

# ── 6c. Size: default stdout/stderr bytes and pinned-tokenizer tokens per
# corpus against the reviewed baseline in tests/fixtures, + max(128, 1%).
# scripts/gate-size.py fails closed — no tokenizer, no baseline, a corpus
# missing from it or a missing field are errors, not skips — and creating the
# baseline is the separate, explicit GATE_BLESS_SIZE=1 operation. The default
# run prints every group, so stdout is compared per group (bytes and tokens
# over the locator's total); the variable locator text (report path, run id,
# byte size) becomes placeholders, so the baseline travels between machines.

size_corpora=()
for name in "${distilled_corpora[@]}"; do
    size_corpora+=("examples/distilled/${name}.log")
done
size_json="$(python3 "$ROOT/scripts/gate-size.py" "$(pwd)/$new_bin" "$SIZE_BASELINE" \
    "${size_corpora[@]}" "${GATE_BLESS_SIZE:+bless}")"
read -r size_over size_errors <<<"$(printf '%s' "$size_json" | python3 -c '
import json, sys
d = json.load(sys.stdin)
print(len(d["over"]), len(d["errors"]))
')"
size_fail=0
[ "$size_over" -gt 0 ] && size_fail=1
size_error_fail=0
[ "$size_errors" -gt 0 ] && size_error_fail=1

# ── 8. Mutants on the change itself ──────────────────────────────────────
# New arithmetic and boundaries without a test that can fail were found
# only at release time. This runs the mutation tool on the changed lines of
# the folder, the normalizer and the detectors (minutes: about 13 s a
# mutant). A missed mutant fails the gate; one that cannot change behaviour
# gets an exclude_re entry in .cargo/mutants.toml with its proof.
# release-check runs its own over the whole release (GATE_BASE is a tag
# there), and GATE_SKIP_MUTANTS=1 is for testing this script.
mutants_line="not run"
mutants_json='{"ran": false}'
mutants_missed=0
mutants_broken=""
if [ "$GATE_BASE" = "HEAD" ] && [ -z "${GATE_SKIP_MUTANTS:-}" ]; then
    mutants_diff="$(mktemp)"
    git diff HEAD -- src/folder src/normalize.rs src/patterns > "$mutants_diff"
    if [ ! -s "$mutants_diff" ]; then
        mutants_line="no change under src/folder, src/normalize.rs or src/patterns"
    else
        echo "Running mutants on the changed lines (progress once a minute)..." >&2
        rm -rf mutants.out
        mutants_rc=0
        scripts/mutants.sh -f 'src/folder/**/*.rs' -f src/normalize.rs -f 'src/patterns/**/*.rs' \
            -C --lib --in-diff "$mutants_diff" >&2 || mutants_rc=$?
        outcome="$(mutants_outcome "$mutants_rc" mutants.out/outcomes.json)"
        case "$outcome" in
            ok\ *)
                read -r _ mutants_total mutants_missed <<<"$outcome"
                mutants_line="${mutants_total} on the change, ${mutants_missed} missed"
                mutants_json="{\"ran\": true, \"total\": ${mutants_total}, \"missed\": ${mutants_missed}}" ;;
            none)
                mutants_line="0 on the change (no mutable code in the changed lines)"
                mutants_json='{"ran": true, "total": 0, "missed": 0}' ;;
            *) mutants_broken="${outcome#broken }" ;;
        esac
    fi
    rm -f "$mutants_diff"
fi

# ── Detector order rules ──────────────────────────────────────────────────
# A change to the normalizer or a detector can make the detector order decide
# a corpus line in a way no `after` entry in DETECTOR_ORDER declares. The test
# that finds it reads every corpus under every pairwise swap (about a minute),
# so it lives in the slow profile; it runs here whenever those files change,
# instead of first surfacing at release time.
order_line="no change under src/normalize.rs or src/patterns"
order_fail=0
if [ "$GATE_BASE" = "HEAD" ] && [ -n "$(git diff HEAD --name-only -- src/normalize.rs src/patterns)" ]; then
    echo "Checking that every detector-order dependence is declared (about a minute)..." >&2
    if cargo nextest run --release --profile slow \
        -E 'test(every_order_dependence_on_a_corpus_line_is_declared)' >"$GATE_DIR/order-rules.log" 2>&1; then
        order_line="every order dependence declared"
    else
        order_line="undeclared order dependence (see $GATE_DIR/order-rules.log)"
        order_fail=1
    fi
fi

# ── Verdict ──────────────────────────────────────────────────────────────

verdict="PASS"
fail_reasons=()
# A vacuous case is a per-commit property: the case must fail on the build
# it was committed against, and that is judged here with GATE_BASE=HEAD.
# Against an older baseline (release-check sets GATE_BASE to the last tag)
# a case that passes only says the tag never had that defect — it was
# introduced and fixed in between, or the case guards behaviour the tag
# already had. release-check sets GATE_VACUOUS_INFORMATIONAL=1 so those
# are counted and printed, not failed (lessence-km2).
if [ "${#vacuous[@]}" -gt 0 ] && [ -z "${GATE_VACUOUS_INFORMATIONAL:-}" ]; then
    verdict="FAIL"
    fail_reasons+=("vacuous new case(s): ${vacuous[*]}")
fi
cases_new_failing_on_base=$((n_new - ${#vacuous[@]}))

# A truth fix (docs/decisions/lessence-3115-truth-over-speed.md): a change
# that removes a false line of output passes the perf limits when the run
# names its bead in GATE_TRUTH_FIX and scripts/gate-truth-fix.sh confirms a
# new ##CASE fails on HEAD, a fold-review pass for this change, and a
# "False line:" marker in the bead. Otherwise the limits apply as before.
truth_fix_json=null
truth_fix_line=""
truth_fix_missing=""
truth_fix_how="if this change removes a false line of output: put 'False line: <the line>' in its bead, spawn the fold-reviewer agent (it records its verdict), then run GATE_TRUTH_FIX=<bead> make gate again"
if [ -n "${GATE_TRUTH_FIX:-}" ]; then
    slower_by="$(awk -v a="$delta_pct" -v pa="$perf_fail" -v b="$release_delta_pct" -v pb="$release_perf_fail" \
        'BEGIN { m = ""; if (pa == 1) m = a; if (pb == 1 && (m == "" || b + 0 > m + 0)) m = b; if (m == "") m = 0; printf "%.2f", m }')"
    tf_rc=0
    tf_conditions="$("$ROOT/scripts/gate-truth-fix.sh" conditions "$GATE_TRUTH_FIX" "$cases_new_failing_on_base" \
        "$("$ROOT/scripts/gate-diff-hash.sh")" 2>"$GATE_DIR/truth-fix.missing")" || tf_rc=$?
    [ "$tf_rc" -le 1 ] || die2 "scripts/gate-truth-fix.sh could not check GATE_TRUTH_FIX=$GATE_TRUTH_FIX: $(cat "$GATE_DIR/truth-fix.missing")"
    truth_fix_missing="$(tr '\n' ';' < "$GATE_DIR/truth-fix.missing" | sed 's/;$//; s/;/; /g')"
    rm -f "$GATE_DIR/truth-fix.missing"
    tf_applied=false
    if [ "$tf_rc" -eq 0 ] && { [ "$perf_fail" -eq 1 ] || [ "$release_perf_fail" -eq 1 ]; }; then
        tf_applied=true
        perf_fail=0
        release_perf_fail=0
        truth_fix_line="truth fix ${GATE_TRUTH_FIX}: over the speed limit and passed; write 'slower by ${slower_by}%' in the commit body"
    elif [ "$tf_rc" -eq 0 ]; then
        truth_fix_line="truth fix ${GATE_TRUTH_FIX}: all three conditions hold; no speed limit was exceeded"
    else
        truth_fix_line="truth fix ${GATE_TRUTH_FIX}: not applied, missing: ${truth_fix_missing}"
    fi
    truth_fix_json="{\"bead\": $(json_str "$GATE_TRUTH_FIX"), \"delta_pct\": ${delta_pct}, \"since_release_delta_pct\": ${release_delta_pct}, \"slower_by_pct\": ${slower_by}, \"conditions\": ${tf_conditions}, \"applied\": ${tf_applied}}"
fi
truth_fix_hint="${truth_fix_how}"
[ -z "$truth_fix_missing" ] || truth_fix_hint="truth fix not applied, missing: ${truth_fix_missing}"
if [ "$perf_fail" -eq 1 ]; then
    verdict="FAIL"
    fail_reasons+=("perf regression: ${delta_pct}% > ${GATE_PERF_MAX}%; ${truth_fix_hint}")
fi
if [ "$release_perf_fail" -eq 1 ]; then
    verdict="FAIL"
    fail_reasons+=("slower than ${release_ref} by ${release_delta_pct}% > ${GATE_PERF_RELEASE_MAX}%: the sum of changes since the release is over the budget; the owner decides whether to accept it (GATE_PERF_RELEASE_MAX) or what to speed up; ${truth_fix_hint}")
fi
if [ "$mutants_missed" -gt 0 ]; then
    verdict="FAIL"
    fail_reasons+=("${mutants_missed} changed line(s) no test can catch a change to; write the test, or prove the mutant equivalent in .cargo/mutants.toml: $(tr '\n' ';' < mutants.out/missed.txt)")
fi
if [ -n "$mutants_broken" ]; then
    verdict="FAIL"
    fail_reasons+=("the mutants run did not complete (${mutants_broken}); see mutants.out/")
fi
if [ "$modes_fail" -eq 1 ]; then
    verdict="FAIL"
    fail_reasons+=("--explain and --format json disagree on a corpus where the baseline agreed")
fi
if [ "$rss_fail" -eq 1 ]; then
    verdict="FAIL"
    fail_reasons+=("peak RSS over the +32 MiB allowance: base=${rss_base}K default=${rss_new}K --overview all=${rss_all}K")
fi
if [ "$rss_ok" -eq 0 ]; then
    verdict="FAIL"
    fail_reasons+=("peak RSS not established: ${rss_reason}")
fi
if [ "$size_error_fail" -eq 1 ]; then
    verdict="FAIL"
    fail_reasons+=("size check could not run cleanly on ${size_errors} count(s) — see size.errors in gate.json")
fi
if [ "$order_fail" -eq 1 ]; then
    verdict="FAIL"
    fail_reasons+=("the detector order decides a corpus line that no \`after\` entry in DETECTOR_ORDER declares: add the entry with an invented probe line; the failing pair is in $GATE_DIR/order-rules.log")
fi
if [ "$size_fail" -eq 1 ]; then
    verdict="FAIL"
    fail_reasons+=("default output grew past the reviewed baseline + max(128, 1%) on ${size_over} corpus/field pair(s)")
fi

# ── Output: table (<=15 lines) ──────────────────────────────────────────────

echo ""
echo "gate: $GATE_BASE ($base_commit) vs working tree"
if [ -n "${GATE_VACUOUS_INFORMATIONAL:-}" ]; then
    echo "cases: ${n_new} new since ${GATE_BASE}, ${#vacuous[@]} already pass on it (informational)"
else
    echo "cases: ${n_new} new, ${#vacuous[@]} vacuous"
fi
echo "golden: ${#distilled_corpora[@]} corpora, ${#golden_table_rows[@]} changed"
echo "order rules: ${order_line}"
for row in "${golden_table_rows[@]}"; do
    echo "  $row"
done
echo "modes: ${#modes_table_rows[@]} corpora where --explain and --format json differ"
for row in "${modes_table_rows[@]}"; do
    echo "  $row"
done
printf "perf(%s): instructions:u base=%s new=%s delta=%s%% (max %s%%) spread=%s%%\n" \
    "$PERF_CORPUS" "$instr_base" "$instr_new" "$delta_pct" "$GATE_PERF_MAX" "$spread_pct"
if [ -n "$release_bin" ]; then
    printf "perf since %s: instructions:u release=%s delta=%s%% (max %s%%)\n" \
        "$release_ref" "$instr_release" "$release_delta_pct" "$GATE_PERF_RELEASE_MAX"
else
    echo "perf since the last release: not measured (no tag in this clone)"
fi
[ -z "$truth_fix_line" ] || echo "$truth_fix_line"
echo "mutants: ${mutants_line}"
if [ "$rss_ok" -eq 1 ]; then
    printf "rss: base=%sK default=%sK overview-all=%sK (allowance +%sK)\n" \
        "$rss_base" "$rss_new" "$rss_all" "$RSS_ALLOWANCE_KB"
else
    echo "rss: NOT MEASURED — ${rss_reason}"
fi
printf "size: %s corpora vs %s, %s over baseline + max(128, 1%%), %s error(s)\n" \
    "${#distilled_corpora[@]}" "$SIZE_BASELINE" "$size_over" "$size_errors"
echo "verdict: $verdict"
for r in "${fail_reasons[@]:-}"; do
    [ -n "$r" ] && echo "  - $r"
done

# ── gate.json ────────────────────────────────────────────────────────────

if [ "$(identity)" != "$start_diff_sha256" ] || [ "$(git rev-parse HEAD)" != "$start_head" ]; then
    die2 "the tree or HEAD changed while the gate ran; nothing recorded, run it again on a still tree"
fi
staged_diff_sha256="$("$ROOT/scripts/gate-diff-hash.sh")"
rustc_version="$(rustc --version)"
git_head="$(git rev-parse HEAD)"
now="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

golden_json="$(IFS=,; echo "${golden_json_rows[*]:-}")"
modes_json="$(IFS=,; echo "${modes_json_rows[*]:-}")"
# Headers are arbitrary text (a case may assert on `\e[`); JSON-escape each
# one, and an empty list is `[]`, not `[""]` (lessence-f1o).
vacuous_json=""
if [ "${#vacuous[@]}" -gt 0 ]; then
    vacuous_json="$(printf '%s\n' "${vacuous[@]}" | python3 -c '
import json, sys
print(",".join(json.dumps(l.rstrip("\n")) for l in sys.stdin))
')"
fi
cat > "$GATE_DIR/gate.json.tmp" <<JSON
{
  "time": "${now}",
  "git_head": "${git_head}",
  "staged_diff_sha256": "${staged_diff_sha256}",
  "base": {"ref": $(json_str "$GATE_BASE"), "commit": "${base_commit}", "sha256": "${base_sha}"},
  "new": {"sha256": "${new_sha}", "rustc": $(json_str "$rustc_version")},
  "cases": {"new": ${n_new}, "new_failing_on_base": ${cases_new_failing_on_base}, "vacuous": [${vacuous_json}]},
  "golden": [${golden_json}],
  "modes": [${modes_json}],
  "perf": {"cpu": ${GATE_CPU}, "instructions_base": ${instr_base}, "instructions_new": ${instr_new},
           "spread_pct": ${spread_pct}, "delta_pct": ${delta_pct}, "threshold_pct": ${GATE_PERF_MAX},
           "since_release": {"ref": $(json_str "$release_ref"), "instructions": ${instr_release},
                             "delta_pct": ${release_delta_pct}, "threshold_pct": ${GATE_PERF_RELEASE_MAX}}},
  "rss_kb": {"base_default": ${rss_base:-null}, "new_default": ${rss_new:-null},
             "new_overview_all": ${rss_all:-null}, "allowance_kb": ${RSS_ALLOWANCE_KB}},
  "size": ${size_json},
  "mutants": ${mutants_json},
  "truth_fix": ${truth_fix_json},
  "order_rules": {"ran": $([ "$order_line" = "no change under src/normalize.rs or src/patterns" ] && echo false || echo true), "failed": $([ "$order_fail" -eq 1 ] && echo true || echo false)},
  "verdict": "${verdict}"
}
JSON
mv "$GATE_DIR/gate.json.tmp" "$GATE_DIR/gate.json"

if [ "$verdict" = "PASS" ]; then
    exit 0
else
    exit 1
fi
