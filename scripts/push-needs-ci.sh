#!/usr/bin/env bash
# Exit 0 when a commit read on stdin (one hash per line) touches what
# `make ci` checks: the code, its tests and build, the scripts and hooks,
# the Makefile, or the two skill files the binary embeds. Exit 1 otherwise
# (docs, settings, beads only), so the pre-push hook can skip the build.
#
#   scripts/outgoing-commits.sh REMOTE < stdin | scripts/push-needs-ci.sh
set -euo pipefail

CHECKED='^(src/|tests/|Cargo\.|build\.rs$|scripts/|\.githooks/|Makefile$|\.claude/skills/lessence/SKILL\.md$|\.claude/skills/lessence/references/flags\.md$)'
while read -r rev; do
    [ -n "$rev" ] || continue
    if git show --format= --diff-merges=separate --name-only "$rev" | grep -qE "$CHECKED"; then
        exit 0
    fi
done
exit 1
