#!/usr/bin/env bash
# make ci: a decision in force (docs/decisions/*.md, status: in force) states in its front
# matter what the owner decided and what is only proposed, and names its evidence:
#
#   owner_decided: <what, date>        one line per decision the owner made (none: "none")
#   open: <what is not decided yet>    or "none"
#   evidence: <path> [<path> ...]      files in the repo that hold the numbers
#
# The body may say a thing was decided by the owner only when owner_decided names
# something, and every evidence path must exist. (2026-11-29: a decision file said the
# owner chose a cutoff of 6 and that 6 was checked against a hunt; neither was true.)
# Files from before this check are listed in GRANDFATHERED; the list only shrinks.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
GRANDFATHERED="lessence-0k37.md lessence-3115-truth-over-speed.md lessence-q9k0-report.md lessence-w690.md lessence-xs1f.md"
fail=0
for f in docs/decisions/*.md; do
    b=$(basename "$f")
    [ "$b" = README.md ] && continue
    front=$(awk 'NR==1 && $0=="---"{on=1; next} on && $0=="---"{exit} on' "$f")
    grep -q '^status: in force' <<<"$front" || continue
    case " $GRANDFATHERED " in *" $b "*) continue ;; esac
    for k in owner_decided open evidence; do
        grep -q "^$k:" <<<"$front" || { echo "check-decisions: $f has no '$k:' line in its front matter (see the head of scripts/check-decisions.sh)."; fail=1; }
    done
    for p in $(grep '^evidence:' <<<"$front" | sed 's/^evidence://'); do
        [ -e "$p" ] || { echo "check-decisions: $f names evidence '$p', which does not exist."; fail=1; }
    done
    if grep -qi 'decided.*by the owner\|by the owner.*decided\|owner decided\|owner chose' "$f" && grep -q '^owner_decided: *none' <<<"$front"; then
        echo "check-decisions: $f says the owner decided something, but owner_decided is none."; fail=1
    fi
done
exit $fail
