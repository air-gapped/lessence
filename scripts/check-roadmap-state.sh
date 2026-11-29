#!/usr/bin/env bash
# Refuses commits that change what lessence does, or the decisions about it,
# while docs/ROADMAP.md's "State YYYY-MM-DD" line is older than they are.
# Run by .githooks/pre-push on every outgoing commit.
#
#   scripts/outgoing-commits.sh REMOTE < pre-push stdin | scripts/check-roadmap-state.sh
set -euo pipefail

state=$(git show HEAD:docs/ROADMAP.md 2>/dev/null | grep -oE '^State [0-9]{4}-[0-9]{2}-[0-9]{2}' | head -1 | cut -d' ' -f2 || true)
stale=()
while read -r c; do
    [ -n "$c" ] || continue
    if git diff-tree --no-commit-id --name-only -r --root "$c" | grep -qE '^(src/|tests/fixtures/fold_regressions\.log$|docs/decisions/)'; then
        day=$(git log -1 --format=%cs "$c")
        if [ -z "$state" ] || [[ "$state" < "$day" ]]; then
            stale+=("$(git log -1 --format='%h %s' "$c")")
        fi
    fi
done
if [ ${#stale[@]} -gt 0 ]; then
    echo "pre-push: docs/ROADMAP.md says 'State ${state:-<missing>}', older than these commits:" >&2
    printf '  %s\n' "${stale[@]}" >&2
    echo "Rewrite its 'State YYYY-MM-DD' paragraph (today's date, what landed, the next briefs, what waits for judging) and commit it, then push." >&2
    exit 1
fi
