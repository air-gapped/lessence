#!/usr/bin/env bash
# make ci: every Python script in scripts/ that starts a command imports script_limits,
# the memory ceiling, directly or through hunt_lib. Without it a script that reads too
# much fills the machine (2026-11-29, 22.7 GiB, the OOM killer took the terminal).
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
fail=0
for f in scripts/*.py; do
    [ "$f" = scripts/script_limits.py ] && continue
    grep -qE 'subprocess|os\.system|Popen' "$f" || continue
    grep -qE '^(import script_limits|from hunt_lib import|import hunt_lib)|^import [a-z_, ]*\bscript_limits\b' "$f" && continue
    [ "$f" = scripts/hunt_lib.py ] && grep -q '^import script_limits' "$f" && continue
    echo "check-script-limits: $f starts commands but has no memory ceiling."
    echo "  Add 'import script_limits' after its other imports (scripts/script_limits.py), or import hunt_lib."
    fail=1
done
exit $fail
