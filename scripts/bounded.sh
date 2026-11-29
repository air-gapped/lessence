#!/usr/bin/env bash
# Run a command in its own memory-capped cgroup (systemd user scope), so a build,
# test run or analysis script that grows too large is stopped by the kernel inside
# that scope alone, and never takes the terminal or other sessions with it
# (2026-11-29: an unbounded script's OOM kill took the whole Ghostty window group).
#
#   scripts/bounded.sh cargo check --all-targets
#   BOUND_MEM=8G scripts/bounded.sh cargo nextest run -E 'test(fold)'
#
# BOUND_MEM (default 16G) caps memory; swap is not used. CARGO_BUILD_JOBS defaults
# to half the cores so a build leaves room for the other sessions.
set -euo pipefail
[ $# -gt 0 ] || { echo "usage: scripts/bounded.sh <command> [args...]" >&2; exit 2; }
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-$(( $(nproc) / 2 ))}"
exec systemd-run --user --scope --quiet --collect \
    -p MemoryMax="${BOUND_MEM:-16G}" -p MemorySwapMax=0 -- "$@"
