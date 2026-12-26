#!/usr/bin/env bash
# Make every checkout and worktree of this clone run the publish check of
# origin/main, whatever branch it stands on.
#
#   scripts/install-hooks.sh
#
# Writes pre-commit, commit-msg and pre-push to <git dir>/hooks-any-branch and
# points core.hooksPath there. Each one runs the branch's own .githooks file
# too. The check is read from origin/main at every run, so a mended check
# holds everywhere as soon as it is pushed or fetched. Changes no file of any
# checkout.
set -euo pipefail

common="$(git rev-parse --path-format=absolute --git-common-dir)"
dir="$common/hooks-any-branch"
mkdir -p "$dir"
for name in pre-commit commit-msg pre-push; do
    cat > "$dir/$name.new" <<'HOOK'
#!/usr/bin/env bash
# Written by scripts/install-hooks.sh; edit that file instead.
set -euo pipefail
name="$(basename "$0")"
top="$(git rev-parse --show-toplevel)"
main="$(dirname "$(git rev-parse --path-format=absolute --git-common-dir)")"
own="$top/.githooks/$name"
[ -x "$own" ] || own="$main/.githooks/$name"

check() {
    local copy rc=0
    copy="$(mktemp -d)"
    if ! git archive refs/remotes/origin/main scripts | tar -x -C "$copy" ||
        [ ! -x "$copy/scripts/check-public-text.sh" ]; then
        rm -rf "$copy"
        echo "$name: STOPPED. The publish check cannot be read from origin/main; run git fetch origin" >&2
        exit 2
    fi
    PUBLIC_TEXT_HERE=1 "$copy/scripts/check-public-text.sh" "$@" || rc=$?
    rm -rf "$copy"
    return "$rc"
}

case "$name" in
    pre-commit)
        # The branch's own hook may stage the issue export: the check comes after it.
        if [ -x "$own" ]; then "$own" "$@"; fi
        check --staged ;;
    commit-msg)
        check --message "$1"
        if [ -x "$own" ]; then "$own" "$@"; fi ;;
    pre-push)
        refs="$(cat)"
        check --outgoing "$1" <<< "$refs"
        if [ -x "$own" ]; then "$own" "$@" <<< "$refs"; fi ;;
esac
HOOK
    chmod +x "$dir/$name.new"
    mv "$dir/$name.new" "$dir/$name"
done
git config core.hooksPath "$dir"
echo "hooks of every checkout: $dir"
