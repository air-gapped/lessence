#!/usr/bin/env bash
# Everything committed here is published. This refuses the three things
# that must stay private, before they are committed:
#
#   1. a security working document, by file name;
#   2. prose that describes a weakness: added lines in Markdown, the issue
#      export and commit messages are read for the words below;
#   3. a string from the local, untracked `.blocklist` (private host names)
#      in a commit message; the pre-commit hook already reads staged files
#      against that list. And a string from the local, untracked
#      `.private-names` (where private notes live) on any added line or in
#      a commit message.
#
#   scripts/check-public-text.sh --staged          what `git commit` would publish
#   scripts/check-public-text.sh --message FILE    a commit message
#   scripts/check-public-text.sh --commit REV      one existing commit
#   scripts/check-public-text.sh --outgoing [REMOTE]  every commit a push
#                                                  would send (pre-push hook stdin)
#
# What to do when it stops you: write the material in your private notes
# and commit only what the code now does, in neutral words ("mask values
# inside quoted strings"). The owner, and only the owner, can publish such
# text on purpose with OWNER_APPROVED_PUBLIC_SECURITY_TEXT=1.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

# The two lists are untracked, so a linked worktree does not have them: they
# are read from the main checkout, wherever this runs.
MAIN="$(dirname "$(git rev-parse --path-format=absolute --git-common-dir)")"
LISTS=("$MAIN/.blocklist" "$MAIN/.private-names")

if [ "${OWNER_APPROVED_PUBLIC_SECURITY_TEXT:-}" = "1" ]; then
    exit 0
fi

# A list that is absent is optional; a list that is there must be readable.
for list in "${LISTS[@]}"; do
    if [ -e "$list" ] && { [ ! -r "$list" ] || [ -d "$list" ]; }; then
        echo "check-public-text: cannot read $list; make it readable or remove it" >&2
        exit 2
    fi
done

DOCUMENT_NAMES='(^|/)(THREAT[_-]?MODEL|VULN[_-]FINDINGS|TRIAGE)[^/]*$|(^|/)PATCHES/|pentest|audit[_-]report|security[_-]audit|sanitize[_-]audit|crash[_-]input|(^|/)poc[-_./]'
PROSE_PATHS='\.md$|^\.beads/issues\.jsonl$|\.txt$|\.html$'
WEAKNESS_WORDS='vulnerab|exploit|attack surface|threat model|proof[- ]of[- ]concept|\bpoc\b|cve-[0-9]|unfixed|unpatched|not yet fixed|crafted input|malicious input|can be bypassed|bypass(es|ed|ing)? the (mask|sanitiz|redact|scrub)|leaks? (the|a|an) (secret|credential|password|token|key)'

complaints=0
complain() {
    echo "check-public-text: $1" >&2
    complaints=$((complaints + 1))
}

check_names() {
    while IFS= read -r name; do
        [ -n "$name" ] || continue
        if printf '%s\n' "$name" | grep -iE -- "$DOCUMENT_NAMES" >/dev/null; then
            complain "$name is a security working document by name; it stays out of the repo"
        fi
        case "$name" in
            *.proptest-regressions)
                complain "$name: a property-test failure file holds the failing input; move it out of the tree and keep it in the private notes"
                ;;
        esac
    done
}

# stdin: a unified diff. Prints "file<TAB>line" for each added line. A line
# is a file header only between "diff" and the first "@@" of that file, so an
# added line that starts with "++" is read as content. The issue export is
# read bead by bead instead (scripts/beads-added-text.py, between BEADS_OLD
# and BEADS_NEW), because a br flush can rewrite every line of it unchanged.
added_lines() {
    awk '
        /^diff / { in_hunk = 0; file = ""; next }
        /^@@/ { in_hunk = 1; next }
        !in_hunk && /^\+\+\+ / { file = substr($0, 5); sub(/^b\//, "", file); next }
        in_hunk && /^\+/ && file != ".beads/issues.jsonl" { print file "\t" substr($0, 2) }
    '
    if [ -n "${BEADS_NEW:-}" ]; then
        python3 "$ROOT/scripts/beads-added-text.py" "${BEADS_OLD:-}" "$BEADS_NEW"
    fi
}

# stdin: a unified diff. Reports weakness words on added lines of prose files.
check_added_prose() {
    added_lines | PROSE="$PROSE_PATHS" awk -F'\t' '$1 ~ ENVIRON["PROSE"]' | while IFS=$'\t' read -r file line; do
        word=$(printf '%s\n' "$line" | grep -oiE "$WEAKNESS_WORDS" | head -1 || true)
        if [ -n "$word" ]; then
            printf '%s\t%s\n' "$file" "$word"
        fi
    done | sort -u | while IFS=$'\t' read -r file word; do
        echo "check-public-text: $file adds prose containing \"$word\"; describe what the code now does, and keep the weakness in private notes" >&2
        echo x
    done | wc -l
}

# stdin: a unified diff. Counts added lines, in any file, that hold a
# string from .private-names.
check_added_private_names() {
    local patterns
    local list
    patterns=$(for list in "${LISTS[@]}"; do [ -e "$list" ] && cat -- "$list"; done; true)
    patterns=$(printf '%s\n' "$patterns" | grep -vE '^(#|$)' || true)
    if [ -z "$patterns" ]; then
        cat >/dev/null
        echo 0
        return
    fi
    added_lines | cut -f2- | grep -cFf <(printf '%s\n' "$patterns") || true
}

# $1: the message; $2: "scissors" drops what follows git's scissors line,
# which git never commits. Every other line, "#" lines included, is read:
# whether git drops them depends on how the commit was made.
check_message() {
    local text="$1"
    if [ "${2:-}" = scissors ]; then
        text=$(printf '%s\n' "$text" | awk '/^. -+ >8 -+$/ { exit } { print }')
    fi
    local word
    word=$(printf '%s\n' "$text" | grep -oiE "$WEAKNESS_WORDS" | head -1 || true)
    if [ -n "$word" ]; then
        complain "the commit message contains \"$word\"; describe the fix, not the hole"
    fi
    local list
    for list in "${LISTS[@]}"; do
        [ -f "$list" ] || continue
        while IFS= read -r pattern || [ -n "$pattern" ]; do
            case "$pattern" in ""|\#*) continue ;; esac
            if printf '%s\n' "$text" | grep -F -- "$pattern" >/dev/null; then
                complain "the commit message contains a string from $(basename "$list")"
            fi
        done < "$list"
    done
}

# Every staged file's full content, read from the index, against both lists:
# a private string already in a file is refused when the file is next
# committed, so one published before a list grew is taken out, not carried.
check_staged_blobs() {
    local list path pattern
    for list in "${LISTS[@]}"; do
        [ -f "$list" ] || continue
        while IFS= read -r -d '' path; do
            case "$path" in .blocklist|.private-names) continue ;; esac
            while IFS= read -r pattern || [ -n "$pattern" ]; do
                case "$pattern" in ""|\#*) continue ;; esac
                if git cat-file blob ":$path" | grep -F -- "$pattern" >/dev/null; then
                    complain "staged $path holds a string from $(basename "$list"); take the private name or location out"
                fi
            done < "$list"
        done < <(git diff --cached --name-only -z --diff-filter=ACMRT)
    done
}

report_private_names() {
    if [ "$1" -gt 0 ]; then
        complain "$1 added line(s) hold a string from .blocklist or .private-names; take the private name or location out"
    fi
}

case "${1:-}" in
    --staged)
        if git diff --cached --quiet -- .beads/issues.jsonl; then :; else
            BEADS_OLD="HEAD:.beads/issues.jsonl" BEADS_NEW=":.beads/issues.jsonl"
        fi
        check_names < <(git diff --cached --name-only --diff-filter=ACMRT)
        added=$(git diff --cached -U0 --diff-filter=ACMRT | check_added_prose)
        complaints=$((complaints + added))
        report_private_names "$(git diff --cached -U0 --diff-filter=ACMRT | check_added_private_names)"
        check_staged_blobs
        ;;
    --message)
        check_message "$(cat "$2")" scissors
        ;;
    --outgoing)
        # stdin: the lines git gives a pre-push hook; $2: the destination
        # remote's name.
        for rev in $("$ROOT/scripts/outgoing-commits.sh" "${2:-}"); do
            if ! "$0" --commit "$rev"; then
                complain "commit $(git log -1 --format='%h %s' "$rev" | cut -c1-70) must not be pushed"
            fi
        done
        ;;
    --commit)
        # A merge is read against each parent; its issue export against the first.
        if git show --format= --name-only "$2" -- .beads/issues.jsonl | grep -q .; then
            BEADS_OLD="$2^:.beads/issues.jsonl" BEADS_NEW="$2:.beads/issues.jsonl"
        fi
        check_names < <(git show --format= --diff-merges=separate --name-only --diff-filter=ACMRT "$2")
        added=$(git show --format= --diff-merges=separate -U0 --diff-filter=ACMRT "$2" | check_added_prose)
        complaints=$((complaints + added))
        report_private_names "$(git show --format= --diff-merges=separate -U0 --diff-filter=ACMRT "$2" | check_added_private_names)"
        check_message "$(git show -s --format=%B "$2")"
        ;;
    *)
        echo "usage: $0 --staged | --message FILE | --commit REV | --outgoing [REMOTE]" >&2
        exit 2
        ;;
esac

if [ "$complaints" -gt 0 ]; then
    echo "check-public-text: $complaints thing(s) that must not be published. See the top of scripts/check-public-text.sh." >&2
    exit 1
fi
