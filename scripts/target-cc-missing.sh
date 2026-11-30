#!/usr/bin/env bash
# Prints why a release target cannot be checked on this machine, and exits 0;
# exits 1, printing nothing, when it can. A musl target builds mimalloc's C
# (Cargo.toml: mimalloc for target_env = "musl"), which needs a musl C
# compiler: CC_<target> or musl-gcc. No other release target builds C for the
# shipped lib and binary. Builtins only, so it runs under any PATH.
#
#   scripts/target-cc-missing.sh TARGET
t="${1:?usage: $0 TARGET}"
case "$t" in
    *-linux-musl*)
        var="CC_${t//-/_}"
        if [ -n "${!var:-}" ] && command -v "${!var}" >/dev/null 2>&1; then exit 1; fi
        if command -v musl-gcc >/dev/null 2>&1; then exit 1; fi
        echo "no musl C compiler (musl-gcc or $var); the release-build workflow builds and tests this target"
        exit 0
        ;;
esac
exit 1
