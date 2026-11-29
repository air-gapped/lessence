#!/usr/bin/env bash
# Reads the outgoing commits on stdin (one hash per line) and says what make ci
# must check before the push:
#   exit 0  a commit touches the code, its tests or build, or the two skill
#           files the binary embeds: the full make ci
#   exit 2  scripts, hooks or the Makefile only: make ci-light, which runs the
#           checks that read them (no Rust test reads scripts/)
#   exit 1  docs, settings or beads only: nothing
#
#   scripts/outgoing-commits.sh REMOTE < stdin | scripts/push-needs-ci.sh
set -euo pipefail

CODE='^(src/|tests/|benches/|fuzz/|\.config/|Cargo\.|build\.rs$|deny\.toml$|\.cargo/|\.claude/skills/lessence/SKILL\.md$|\.claude/skills/lessence/references/flags\.md$)'
TOOLS='^(scripts/|\.githooks/|\.claude/hooks/|Makefile$)'
light=1
while read -r rev; do
    [ -n "$rev" ] || continue
    files=$(git show --format= --diff-merges=separate --name-only "$rev")
    if printf '%s\n' "$files" | grep -qE "$CODE"; then exit 0; fi
    if printf '%s\n' "$files" | grep -qE "$TOOLS"; then light=2; fi
done
exit $light
