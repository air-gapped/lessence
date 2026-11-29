#!/usr/bin/env bash
# A truth fix and the gate's speed limits (docs/decisions/lessence-3115-truth-over-speed.md).
# A change that removes a false line of output passes the perf limits when
# the gate confirms three things itself; the commit then states the cost.
#
#   gate-truth-fix.sh conditions <bead> <new_failing_on_base> <staged_diff_sha256> [review.json] [bead.json]
#       prints {"case_fails_on_head", "review_pass", "bead_names_false_line"}
#       as one JSON object; exit 0 when all three hold, 1 when one is missing
#       (named on stderr). scripts/gate.sh calls it when a limit is exceeded
#       and GATE_TRUTH_FIX is set.
#   gate-truth-fix.sh message <msg_file> [gate.json] [staged_diff_sha256]
#       exit 1 when the gate run for this change applied a truth fix and the
#       message does not say "slower by <number>%". The commit-msg hook calls it.
#
# The optional paths and the sha are for scripts/hooks-selftest.sh; the
# environment never chooses them.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# The bead's description and every comment, one text per line group:
# bd, then br, then the committed export.
bead_text() {
    local bead="$1" json=""
    if command -v bd >/dev/null 2>&1; then json="$(bd show "$bead" --json 2>/dev/null || true)"; fi
    if ! printf '%s' "$json" | jq -e . >/dev/null 2>&1 && command -v br >/dev/null 2>&1; then
        json="$(br show "$bead" --json 2>/dev/null || true)"
    fi
    if ! printf '%s' "$json" | jq -e . >/dev/null 2>&1 && [ -r .beads/issues.jsonl ]; then
        json="$(jq -c --arg id "$bead" 'select(.id == $id)' .beads/issues.jsonl 2>/dev/null | head -1)"
    fi
    printf '%s' "$json" | bead_json_text "$bead"
}

bead_json_text() {
    jq -r --arg id "$1" '(if type == "array" then .[] else . end) | select(.id == $id)
        | (.description // ""), ((.comments // [])[] | (.text // ""))' 2>/dev/null || true
}

# A marker line: "False line:" (any case) followed by something.
names_false_line() { grep -qiE '^[[:space:]]*false line:[[:space:]]*[^[:space:]]'; }

case "${1:-}" in
    conditions)
        bead="${2:-}"; failing="${3:-0}"; sha="${4:-}"
        review="${5:-target/gate/review.json}"; bead_file="${6:-}"
        [ -n "$bead" ] && [ -n "$sha" ] || { echo "gate-truth-fix: conditions <bead> <new_failing_on_base> <sha> [review.json] [bead.json]" >&2; exit 2; }
        c1=false; c2=false; c3=false
        [[ "$failing" =~ ^[0-9]+$ ]] && [ "$failing" -gt 0 ] && c1=true
        if [ -r "$review" ] && [ "$(jq -r '.staged_diff_sha256' "$review" 2>/dev/null)" = "$sha" ] \
            && [ "$(jq -r '.verdict' "$review" 2>/dev/null)" = "pass" ]; then
            c2=true
        fi
        if [ -n "$bead_file" ]; then text="$(bead_json_text "$bead" < "$bead_file")"
        else text="$(bead_text "$bead")"; fi
        printf '%s\n' "$text" | names_false_line && c3=true
        printf '{"case_fails_on_head": %s, "review_pass": %s, "bead_names_false_line": %s}\n' "$c1" "$c2" "$c3"
        missing=()
        [ "$c1" = true ] || missing+=("no new ##CASE fails on the HEAD build")
        [ "$c2" = true ] || missing+=("no fold-review pass recorded for this change (target/gate/review.json)")
        [ "$c3" = true ] || missing+=("bead $bead has no 'False line: <the line>' in its description or a comment")
        if [ "${#missing[@]}" -gt 0 ]; then
            printf '%s\n' "${missing[@]}" >&2
            exit 1
        fi
        ;;
    message)
        msg="${2:-}"; gate="${3:-target/gate/gate.json}"
        [ -n "$msg" ] || { echo "gate-truth-fix: message <msg_file> [gate.json] [sha]" >&2; exit 2; }
        [ -r "$gate" ] || exit 0
        [ "$(jq -r '.truth_fix.applied // false' "$gate" 2>/dev/null)" = true ] || exit 0
        sha="${4:-$(scripts/gate-diff-hash.sh)}"
        [ "$(jq -r '.staged_diff_sha256' "$gate")" = "$sha" ] || exit 0
        if ! grep -qE 'slower by [0-9]+(\.[0-9]+)?%' "$msg"; then
            echo "" >&2
            echo "The gate passed this change over its speed limit as truth fix $(jq -r '.truth_fix.bead' "$gate")." >&2
            echo "State the cost in the commit body: slower by $(jq -r '.truth_fix.slower_by_pct' "$gate")%" >&2
            exit 1
        fi
        ;;
    *) echo "gate-truth-fix: first argument is conditions or message" >&2; exit 2 ;;
esac
