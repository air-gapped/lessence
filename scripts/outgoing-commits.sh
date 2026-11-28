#!/usr/bin/env bash
# Every commit a push would send, one hash per line.
#
#   scripts/outgoing-commits.sh [REMOTE] < pre-push stdin
#
# A new ref is read back to what that remote's tracking refs already hold
# when the remote fetches from where it pushes; otherwise, or with no named
# remote, all of it.
set -euo pipefail

remote="${1:-}"
zero=0000000000000000000000000000000000000000
while read -r _ local_sha _ remote_sha; do
    [ "$local_sha" = "$zero" ] && continue
    if [ "$remote_sha" = "$zero" ]; then
        if [ -n "$remote" ] && git remote | grep -xF -- "$remote" >/dev/null &&
            [ "$(git remote get-url -- "$remote")" = "$(git remote get-url --push -- "$remote")" ]; then
            git rev-list "$local_sha" --not --remotes="$remote/*"
        else
            git rev-list "$local_sha"
        fi
    else
        git rev-list "$remote_sha..$local_sha"
    fi
done
