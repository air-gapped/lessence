#!/usr/bin/env bash
# Everything committed here is published. This refuses the four things
# that must stay private, before they are committed:
#
#   1. a security working document, by file name;
#   2. prose that describes a weakness: added lines in Markdown, the issue
#      export and commit messages are read for the words below;
#   3. a string from the local, untracked `.blocklist` (private host names)
#      in a commit message; the pre-commit hook already reads staged files
#      against that list. And a string from the local, untracked
#      `.private-names` (where private notes live) on any added line or in
#      a commit message;
#   4. a word of the local word list, a MAC address or a private IPv4 address
#      that is not a textbook one, on an added line or in a commit message
#      (scripts/private-strings.py says which made-up addresses pass).
#
#   scripts/check-public-text.sh --staged          what `git commit` would publish
#   scripts/check-public-text.sh --message FILE    a commit message
#   scripts/check-public-text.sh --commit REV      one existing commit
#   scripts/check-public-text.sh --addresses BASE HEAD  the addresses alone, in
#                                                  each commit between the two; needs no local list (CI)
#   scripts/check-public-text.sh --outgoing [REMOTE]  every commit a push
#                                                  would send (pre-push hook stdin)
#
# What to do when it stops you: write the material in your private notes
# and commit only what the code now does, in neutral words ("mask values
# inside quoted strings"). The owner, and only the owner, can publish such
# text on purpose with OWNER_APPROVED_PUBLIC_SECURITY_TEXT=1.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# The shared hooks run a copy from outside the checkout, at the top of the checkout.
[ "${PUBLIC_TEXT_HERE:-}" = 1 ] || cd "$ROOT"

# A user's colour settings would put escape codes into the diffs read here.
git() { command git -c color.ui=false -c color.diff=false -c core.quotePath=false -c diff.mnemonicPrefix=false -c diff.noprefix=false "$@"; }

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

# stdin: "name <address>" lines of who makes a commit. One that origin/main
# already shows is public.
check_identity() {
    local known
    known=$(git log --format='%an <%ae>%n%cn <%ce>' refs/remotes/origin/main 2>/dev/null | sort -u || true)
    check_own_strings "the name or address of who commits" --added < <(grep -vxF -- "$known" || true)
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

# stdin: text. $1 says where it stands, $2 is the mode of
# scripts/private-strings.py. A list that is missing ends the script there.
check_own_strings() {
    local found
    found=$(python3 "$ROOT/scripts/private-strings.py" "$2")
    if [ "$found" -gt 0 ]; then
        complain "$1: $found line(s) hold a private word, a MAC address or a private IP address; put a made-up one there (scripts/private-strings.py lists which pass)"
    fi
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
    check_own_strings "the commit message" --added <<< "$text"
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
        check_own_strings "a file name" --added < <(git diff --cached --name-only --diff-filter=ACMRT)
        check_identity < <({ git var GIT_AUTHOR_IDENT; git var GIT_COMMITTER_IDENT; } | sed 's/ [0-9]* [-+][0-9]*$//')
        added=$(git diff --cached -U0 --text --no-ext-diff --no-textconv --diff-filter=ACMRT | check_added_prose)
        complaints=$((complaints + added))
        report_private_names "$(git diff --cached -U0 --text --no-ext-diff --no-textconv --diff-filter=ACMRT | check_added_private_names)"
        check_own_strings "added" --added < <(git diff --cached -U0 --text --no-ext-diff --no-textconv --diff-filter=ACMRT | added_lines | cut -f2-)
        check_staged_blobs
        while IFS= read -r -d '' path; do
            [ "$path" = .beads/issues.jsonl ] && continue
            check_own_strings "staged $path" --count < <(git cat-file blob ":$path")
        done < <(git diff --cached --name-only -z --diff-filter=ACMRT)
        ;;
    --message)
        check_message "$(cat "$2")" scissors
        ;;
    --outgoing)
        # stdin: the lines git gives a pre-push hook; $2: the destination
        # remote's name.
        refs=$(cat)
        if ! outgoing=$(printf '%s\n' "$refs" | "$ROOT/scripts/outgoing-commits.sh" "${2:-}"); then
            echo "check-public-text: STOPPED. The outgoing commits cannot be listed; fetch from the remote first" >&2
            exit 2
        fi
        # Taking a branch or tag away publishes nothing.
        refs=$(grep -v '^(delete) ' <<< "$refs" || true)
        check_own_strings "a branch or tag name" --added <<< "$refs"
        while read -r _ sha _ _; do
            while [ "$(git cat-file -t "$sha" 2>/dev/null || true)" = tag ]; do
                check_own_strings "a tag message" --added < <(git cat-file tag "$sha" | sed '1,/^$/d')
                sha=$(git cat-file tag "$sha" | sed -n '1s/^object //p')
            done
        done <<< "$refs"
        for rev in $outgoing; do
            if ! "$0" --commit "$rev"; then
                complain "commit $(git log -1 --format='%h %s' "$rev" | cut -c1-70) must not be pushed"
            fi
        done
        ;;
    --commit)
        git rev-parse --verify --quiet "$2^{commit}" > /dev/null || { echo "check-public-text: no commit $2" >&2; exit 2; }
        # A merge is read against each parent; its issue export against the first.
        if git show --format= --name-only "$2" -- .beads/issues.jsonl | grep -q .; then
            BEADS_OLD="$2^:.beads/issues.jsonl" BEADS_NEW="$2:.beads/issues.jsonl"
        fi
        check_names < <(git show --format= --diff-merges=separate --name-only --diff-filter=ACMRT "$2")
        check_own_strings "a file name" --added < <(git show --format= --diff-merges=separate --name-only --diff-filter=ACMRT "$2")
        added=$(git show --format= --diff-merges=separate -U0 --text --no-ext-diff --no-textconv --diff-filter=ACMRT "$2" | check_added_prose)
        complaints=$((complaints + added))
        report_private_names "$(git show --format= --diff-merges=separate -U0 --text --no-ext-diff --no-textconv --diff-filter=ACMRT "$2" | check_added_private_names)"
        check_own_strings "added" --added < <(git show --format= --diff-merges=separate -U0 --text --no-ext-diff --no-textconv --diff-filter=ACMRT "$2" | added_lines | cut -f2-)
        check_message "$(git show -s --format=%B "$2")"
        check_identity < <(git show -s --format='%an <%ae>%n%cn <%ce>' "$2")
        ;;
    --addresses)
        between=$(git rev-list "$2..$3")
        for rev in $between; do
            short=$(git log -1 --format=%h "$rev")
            check_own_strings "commit $short adds" --kinds < <(git show --format= --diff-merges=separate -U0 --text --no-ext-diff --no-textconv --diff-filter=ACMRT "$rev" | awk '/^diff /{h=0} /^@@/{h=1;next} h&&/^\+/{print substr($0,2)}')
            check_own_strings "the message of commit $short" --kinds < <(git show -s --format=%B "$rev")
        done
        ;;
    *)
        echo "usage: $0 --addresses BASE HEAD | --staged | --message FILE | --commit REV | --outgoing [REMOTE]" >&2
        exit 2
        ;;
esac

if [ "$complaints" -gt 0 ]; then
    echo "check-public-text: $complaints thing(s) that must not be published. See the top of scripts/check-public-text.sh." >&2
    exit 1
fi
